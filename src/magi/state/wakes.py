"""What wakes the planner's session, and what a turn shows it of the records that wake nothing. `woken` decides both.

The causes of a wake, none of them by a record of the planner's own:
- `handback`: a record that leaves a row with nothing in course (`ends_stage`);
- `map`: a scout's landing, or the close of a range or a list on its inventory;
- `host`: the record that created a row;
- `stall`: a gate that holds a row, a row's stalled facets, or a "does not apply" while its step waits for a ruling;
- `idle`: the run's standstill, only while the planner directs;
- `access`: an achieved attempt, a credential's first record as working or first login that gave it a right, the accept
  of a finding's own draft, a hop that opens an unmet goal on another target than its session's (`goals.open_targets`);
- `question`: a handler's question about its row;
- `gate`: any other gate that is left to the operator, once a gate pass has judged it.

A wake of a cause in `QUIET` opens no turn while nothing the plan rests on has changed since the planner's last turn
(`quiet`). It stays owed and leaves no record. One of a cause in `WAITS` opens none before `PAUSE_S` passed since that
turn's end, while a worker is in flight, so that one turn reads what comes close together. Every other wake opens one
at once, and so do the operator's messages (`SAID`).

The projection WAKES (`fold/logged.py`) keeps what the log says of the wakes, and `logged` is its reference: the same
read from the events. docs/architecture/sessions.md (The planner's session) tells what a turn is."""
from __future__ import annotations

import hashlib
import json
import sqlite3
from collections.abc import Callable, Collection, Iterable, Iterator, Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime
from types import MappingProxyType
from typing import TYPE_CHECKING, Any, NamedTuple, get_args

from magi.clock import seconds_since
from magi.config.schema import planner_session
from magi.redaction import looks_like_secret

from . import access as AC
from . import db
from . import facets as FC
from . import gates as GT
from . import goals as GL
from . import landing as LD
from . import lifecycle as LC
from . import staged as SG
from . import tracks as TR
from .findings import findings
from .models import ENDED_PARKED, IDLE_REASONS_MAX, ORDER_MAX, SAID_MAX, WakeCause
from .receipts import age_text
from .secret_gate import shown_cred
from .text import one_line

if TYPE_CHECKING:
    from .store import EventStore

TURN = "planner.turn"
RESET = "picture.reset"
PICTURE = "picture.set"
IDLE = "run.idle"
SAID: WakeCause = "said"    # the cause of a turn that the operator's messages open: no ledger record stands for it
OPERATOR = "operator"       # the actor of the operator's own records
DIGEST_MAX = 12_000         # characters
VALUE_MAX = 300             # characters of one field's value in a line
SUMMARY_SHOWN = 400         # … of a hand-back's, its summary the longest
GOAL_ON = "goal open on"    # the field of a hop's line that lists `goals.open_targets`
TARGETS_SHOWN = 20          # the targets it names, the rest counted
GAVE = "got in"             # the field of a login's line that lists the hosts of each right it gave
MORE = "({n} later record(s) follow with your next turn)"
QUIET: frozenset[WakeCause] = frozenset({"gate", "access"})
LOUD: frozenset[WakeCause] = frozenset(get_args(WakeCause)) - QUIET
PAUSE_S = 10.0              # seconds after a turn's end
# the causes that can wait `PAUSE_S`: a hand-back does unless its row begins nothing before the planner read it
WAITS: frozenset[WakeCause] = frozenset({"gate", "access", "handback"})
AT_ONCE: frozenset[WakeCause] = frozenset(get_args(WakeCause)) - WAITS
WOKE = "woke"               # the key under which `waking` gives each event its cause
_ROW_QUEUED = frozenset({"seq", "ts", "kind", "actor", "scope_item", "note"})    # what a row's making sets at most


@dataclass(frozen=True)
class _Shown:
    word: str                       # the word its digest line names it by when it wakes nothing
    subject: str | None             # the field naming what the record is about
    fields: tuple[str, ...]         # the fields its line shows, in order
    cut: int = VALUE_MAX            # characters of one field's value in its line


# What a turn reads. A hand-back's line holds the start of its summary. No line holds its notes, what a lead saw, a dead
# end's failure signature, evidence or job output, and a credential is named by its reference.
SHOWN: Mapping[str, _Shown] = MappingProxyType({
    "coverage.scouted": _Shown("map", "scope_item", ("proposed", "modules", "unmodelled"),
                               cut=LD.MODULES_SHOWN * 80),          # room for the first MODULES_SHOWN modules
    "coverage.tracks": _Shown("rows", "scope_item", ("tracks", "added", "dropped")),
    "coverage.close": _Shown("closed", "scope_item", ("verdict", "note")),        # only one on an inventory
    "target.memory": _Shown("map", "scope_item", ()),                # only a scout's landing
    "handler.return": _Shown("aside", "scope_item", (
        "status", "ending", "coverage_verdict", "drafts", "summary", "next_objective", "next_stop_condition", "blocked_on",
        "waiting_for"), cut=SUMMARY_SHOWN),
    "coverage.review": _Shown("review", "scope_item", ("verdict",)),
    "lead.add": _Shown("lead", "id", ("scope_item", "by", "for_class", "site", "claim")),
    "finding.lead": _Shown("lead", "id", (
        "scope_item", "title", "severity", "root_cause", "fix_site", "preconditions", "lead_from")),
    "deadend.add": _Shown("deadend", "id", (
        "target", "deadend_kind", "generalizes", "objective", "why", "unless", "facet", "severity", "confirms")),
    "finding.review": _Shown("finding", "id", (
        "scope_item", "title", "severity", "root_cause", "fix_site", "preconditions")),
    "attempt": _Shown("attempt", "scope_item", ("facet", "outcome", "access", "goal", "cve", "finding")),
    "chainlink": _Shown("hop", None, ("to", "finding", "reaches", GOAL_ON), cut=TARGETS_SHOWN * 60),
    "cred.set": _Shown("cred", None, ("type", "found_on", "valid_on")),
    "login.seen": _Shown("login", None, (GAVE,)),
    "coverage.seed": _Shown("host", None, ("items",)),
    "coverage.decompose": _Shown("host", "scope_item", ("hosts",)),
    "coverage.set": _Shown("host", "scope_item", ("note",)),
    "gate.open": _Shown("decided", "scope_item", ("gate_kind", "ask", "next_step", "host")),
    "gate.decide": _Shown("answer", "scope_item", ("next_step", "status", "note")),
    "checkpoint": _Shown("checkpoint", None, ()),
    "order.add": _Shown("order", "id", ("text",), cut=ORDER_MAX),
    "order.withdraw": _Shown("withdrawal", "id", ()),
    RESET: _Shown("reset", None, ()),
    "handler.ask": _Shown("question", "scope_item", ("question",), cut=SAID_MAX),
    "helper.return": _Shown("helper", "id", ("ending", "cause", "recorded")),
    "facet.stall": _Shown("stall", "scope_item", ("why", "facets", "stages")),
    "facet.waive": _Shown("stall", "scope_item", ("facet", "why")),
    IDLE: _Shown("idle", None, ("reasons",), cut=IDLE_REASONS_MAX),
})
KINDS = tuple(SHOWN)
MADE = ("coverage.seed", "coverage.decompose", "coverage.set")     # the records that create the coverage rows they name
MEMORY = "target.memory"    # its `rescout` marks that the row waits for its scout
LOGGED = tuple(dict.fromkeys((*KINDS, *GT.EVENTS, PICTURE)))       # the kinds `logged` reads, which move WAKES
WAKES = "wakes"             # the name of the projection
WAKES_VERSION = 12          # its rows' version: bumped with any change of `woken`, of a kind's cause or of `rows_made`
# the kinds of which every record that is not the planner's wakes with one cause
_CAUSE: Mapping[str, WakeCause] = MappingProxyType({
    "coverage.scouted": "map", "coverage.seed": "host", "coverage.decompose": "host",
    "handler.ask": "question", "facet.stall": "stall", "facet.waive": "stall", IDLE: "idle"})


@dataclass(frozen=True)
class Record:
    """One record a turn reads. `cause` is None when it wakes nothing: its line then opens with its kind's `word`."""
    seq: int
    cause: WakeCause | None
    word: str
    line: str

    @property
    def text(self) -> str:
        return f"#{self.seq} {self.cause or self.word}" + (f": {self.line}" if self.line else "")


@dataclass(frozen=True)
class Position:
    """Where the planner stands in the ledger, and the session on `binding` that holds what it read."""
    seen_to: int = 0        # a waking record after this position is a wake
    read_to: int = 0        # the next digest starts after this position
    session_id: str | None = None
    binding: str | None = None
    fixed_prompt: int = 0   # in tokens; 0: not measured


def position(store: EventStore) -> Position:
    return position_of(store, store.log.last(TURN))


def position_of(store: EventStore, turn: Mapping[str, Any] | None) -> Position:
    """The planner's position as `turn`, its newest turn record, left it. A reset of the picture after that record
    closes the session."""
    if turn is None:
        return Position()
    reset = store.log.last(RESET)
    closed = reset is not None and reset["seq"] > turn["seq"]
    return Position(turn["seen_to"], turn["read_to"], None if closed else turn.get("session_id"), turn.get("binding"),
                    turn.get("fixed_prompt") or 0)


def fingerprint(st: dict, mp: Mapping) -> str:
    """A digest of what the plan rests on: the goals, each row's state with its open and waiting facets, and the gates
    that wait for the operator. A gate counts by what it asks, so the same ask opened again changes nothing."""
    goals = sorted((g["id"], g.get("text") or "", GL.standing(st, g)) for g in GL.goals(st)
                   if g["status"] != "withdrawn")
    rows = []
    for r in st.get("coverage") or ():
        si = r["scope_item"]
        owed = [(f.get("id") or f.get("name"), s) for f in FC.subjects(st, si)
                if (s := FC.standing(st, si, f, mp)) in FC.OWES]
        rows.append((si, LC.state(r), owed))
    gates = sorted(json.dumps(g, sort_keys=True, default=str) for g in GT.pending(st))
    text = json.dumps([goals, sorted(rows), gates], sort_keys=True, separators=(",", ":"), default=str)
    return "sha256:" + hashlib.sha256(text.encode()).hexdigest()


def quiet(store: EventStore, turn: Mapping[str, Any] | None) -> bool:
    """Whether a wake of a cause in `QUIET` opens no turn: the newest one, `turn`, answered, read all there was, still
    has its session, what the plan rests on is as it was then, and no hop since opens a goal on another target. The
    caller holds the pin `turn` was read at."""
    if (turn is None or not turn.get("answered") or turn.get("fp") is None
            or turn.get("read_to") != turn["started_at"] or position_of(store, turn).session_id is None):
        return False
    return turn["fp"] == store.read(fingerprint) and not any(
        e.get("gains") and _asks(store, e["seq"]) for e in store.log.tail(turn["read_to"], ("chainlink",)))


def usage_worker(cause: str) -> str:
    """The worker that the usage rows of a turn woken by `cause` name."""
    return f"planner:{cause}"


def _value(name: str, v: object, cut: int) -> str:
    if name == "preconditions" and isinstance(v, list):
        v = [p for p in v if looks_like_secret(p) is None]
    elif name == "modules" and isinstance(v, Mapping):
        v = LD.modules_line(v)
    elif name == "proposed" and isinstance(v, Mapping):
        v = LD.sinks_line(v)
    elif name == "recorded" and isinstance(v, Mapping):
        v = v.get("kinds") or {}                    # the count of what a helper recorded, by kind
    elif name == GOAL_ON and isinstance(v, list):
        v = ", ".join(v[:TARGETS_SHOWN]) + (f" (+{len(v) - TARGETS_SHOWN} more)" if len(v) > TARGETS_SHOWN else "")
    return (" ".join(v.split()) if isinstance(v, str) else json.dumps(v, ensure_ascii=False))[:cut]


def _gave(e: Mapping) -> str:
    """The rights login record `e` gave, each with its hosts and what it stands on, and whether a session says so."""
    given = "; ".join(f"{answer} on {_value(GOAL_ON, [*hosts], VALUE_MAX)}" for answer, hosts in e["answers"].items() if AC.right(answer))
    service = AC.service_label(e.get("service", ""))
    return (given + (f", {service} alone" if e.get("place") == AC.SERVICE else f" over {service}")
            + (", a session says" if e.get("basis") == AC.WORD else ""))


def _line(e: Mapping, st: Mapping, mp: Mapping) -> str:
    """Event `e`'s line; a finding's review shows the finding, and a hop the targets it opens a goal on, as the snapshot
    has them."""
    w = SHOWN[e["kind"]]
    src = next((f for f in findings(dict(st)) if f["id"] == e["id"]), e) if e["kind"] == "finding.review" else (
        {**e, GOAL_ON: GL.open_targets(st, mp, e)} if e["kind"] == "chainlink" else {**e, GAVE: _gave(e)} if e["kind"] == "login.seen" else e)
    subject = "".join(shown_cred(src)) if e["kind"] in ("cred.set", "login.seen") else str(src.get(w.subject) or "") if w.subject else ""
    shown = [n if src[n] is True else f"{n} {_value(n, src[n], w.cut)}" for n in w.fields
             if src.get(n) not in (None, "", [], {}, False)]
    return one_line(": ".join(x for x in (subject, "; ".join(shown)) if x))


def idle_wakes(cfg: Mapping[str, Any]) -> bool:
    """Whether a standstill wakes the planner under harness.yaml `cfg`: only while it directs. Otherwise its record is
    passed over."""
    return planner_session(cfg) == "direct"


_UNREAD: tuple[bool, WakeCause | None] = (False, None)


def gives(e: Mapping[str, Any]) -> bool:
    """Whether `login.seen` record `e` tells of a login that gave a credential a right."""
    return bool(e.get("cred")) and any(map(AC.right, e["answers"]))


def woken(e: Mapping[str, Any], *, named: Callable[[], bool], working: Callable[[], bool],
          asks: Callable[[], bool], landed: Callable[[], bool]) -> tuple[bool, WakeCause | None]:
    """Whether a turn shows event `e`, of a kind in `SHOWN`, and the cause it wakes the planner with, None for none.
    The callables answer for what the log held before `e`, each asked only for the kind it is about."""
    kind = e["kind"]
    if e["actor"] == "planner":
        return _UNREAD
    if kind in _CAUSE:
        return True, _CAUSE[kind]
    match kind:
        case "handler.return" | "coverage.review" if ends_stage(e):
            return True, "handback"
        case "handler.return":
            return True, None
        case "coverage.review":
            return _UNREAD
        case "target.memory":
            return (True, "map") if landed() else _UNREAD
        case "coverage.close":
            return (True, "map") if e.get("verdict") == LC.ENUMERATED else _UNREAD
        case "coverage.set":            # one that sets nothing but a note makes a row that no seed named
            return (True, "host") if not [k for k, v in e.items() if v is not None and k not in _ROW_QUEUED] \
                else _UNREAD
        case "gate.open":
            return True, "stall" if GT.holds(e) else "gate"
        case "gate.decide":             # of a question the planner's session asked
            return (True, None) if e["scope_item"] == "coordinator" and asks() else _UNREAD
        case "cred.set":
            works = bool(e.get("valid_on")) and not working()
            return (True, "access") if works else (not named(), None)
        case "login.seen":
            return (True, "access") if gives(e) and named() and not working() else _UNREAD
        case "finding.review":          # the finding's own draft: no confirmation, no instance (`F-001.2`)
            return ((True, "access") if e.get("verdict") == "accept" and not e.get("confirms")
                    and "." not in str(e.get("id")) else _UNREAD)
        case "chainlink":
            return (True, "access") if e.get("gains") else _UNREAD
        case "attempt":
            return (True, "access") if e.get("outcome") == "achieved" else _UNREAD
    return True, None


def _asked[T](store: EventStore, question: Callable[[Wakes], T]) -> T:
    with store.pinned():
        return question(store.projected(WAKES))


def first(store: EventStore, after: int, *, idle: bool = False, judged: int | None = None,
          causes: Collection[WakeCause] | None = None) -> tuple[int, WakeCause] | None:
    """The position and cause of the oldest waking record after position `after`. A gate's opening counts up to
    `judged`, the head the last gate pass judged, a standstill only with `idle`; `causes` and `judged` are optional."""
    with store.pinned():
        wakes = store.projected(WAKES)
        while (got := wakes.first(after, idle=idle, judged=judged, causes=causes)) is not None and not _asks(store, got[0]):
            after = got[0]
        return got


def _asks(store: EventStore, seq: int) -> bool:
    """Whether the waking record at `seq` still asks something: a "does not apply" does while its step waits for a
    ruling, and only the first since the last ruling; a hop while it opens a goal on another target; any other record
    always does. The caller holds a pin."""
    [e] = store.log.recorded_at((seq,))
    if e["kind"] == "chainlink":
        return bool(GL.open_targets(*store.snapshot(), e))
    if e["kind"] != "facet.waive":
        return True
    st, mp = store.snapshot()
    f = FC.get(FC.row_of(st, e["scope_item"]), e["facet"])
    if f is None or FC.standing(st, e["scope_item"], f, mp) != FC.WAITING:
        return False
    said = store.log.tail(FC.since(f), ("facet.waive",), scope_item=e["scope_item"])
    return next(x["seq"] for x in said if x["facet"] == e["facet"]) == seq


def waking(store: EventStore, after: int, upto: int, *, idle: bool = False, limit: int = db.TAIL_MAX) -> list[dict]:
    """The first `limit` records, `db.TAIL_MAX` at most, that a turn reads after position `after` up to `upto`, oldest
    first, each with its cause under `WOKE`. The page after a full one is asked for after its last event."""
    def page(w: Wakes) -> list[dict]:
        causes = dict(w.page(after, upto, idle=idle, limit=limit))
        return [{**e, WOKE: causes[e["seq"]]} for e in store.log.recorded_at(list(causes))]
    return _asked(store, page)


ENDINGS = ("handler.return", "coverage.review")   # the kinds of the records that may end a row's stage


def ends_stage(e: Mapping[str, Any]) -> bool:
    """Whether event `e`, of a kind in ENDINGS, left its row with nothing in course: the hand-back of a stage of the
    row's own, unless it parks at a gate, or a review that rejects the row's verdict."""
    if e["kind"] == "handler.return":
        return not e.get("aside") and e.get("ending") != ENDED_PARKED
    return e.get("verdict") == "reject"


def left_by(store: EventStore, si: str) -> dict | None:
    """The newest record that left row `si` with nothing in course, else the one that opened it: what the planner reads
    before the row begins anything new."""
    with store.pinned():
        for e in store.log.backward(ENDINGS, scope_item=si):
            if ends_stage(e):
                return e
        return opening(store, si)


def toucher(st: dict) -> Callable[[Mapping[str, Any]], list[str]]:
    """The coverage rows of `st` that a record touches. They are read from the record's own fields, since some kinds
    leave the stored row column empty."""
    held = {r["scope_item"] for r in st.get("coverage") or ()}
    finding_row = {str(f["id"]): f.get("scope_item") for f in findings(st)}

    def rows(e: Mapping[str, Any]) -> list[str]:
        named = [e.get("scope_item"), e.get("target"), e.get("found_on"), *(e.get("valid_on") or ()),
                 *(e.get("rows") or ())]
        if e["kind"] == "finding.review":
            named.append(finding_row.get(str(e.get("id") or "").split(".")[0]))
        if e["kind"] == "login.seen":
            named.extend(host for hosts in e["answers"].values() for host in hosts)
        return [si for si in dict.fromkeys(named) if si in held]
    return rows


# what a host gains while a stage waits on it, and how the stage's line names the record: no text of a worker's
GAINS: Mapping[str, Callable[[Mapping[str, Any]], str]] = MappingProxyType({
    "attempt": lambda e: f"attempt achieved on {e['scope_item']}",
    "finding.add": lambda e: f"finding {e['id']}",
    "deadend.add": lambda e: f"dead end {e['id']}",
    "cred.set": lambda e: "credential " + "".join(shown_cred(e))})
GAINS_SHOWN = 8             # the records a stage's line names, the newest first; the rest are counted


@dataclass(frozen=True)
class Saved:
    """A row's saved stage as it waits. `of` is the record whose default an answer names, and `gained` holds what the
    row's host gained since the stage was written or, after that, answered, oldest first."""
    entry: Mapping[str, Any]
    of: int | None
    gained: tuple[Mapping[str, Any], ...]

    def words(self, now: datetime | None = None) -> str:
        """The stage's age at `now`, the record an answer names, and what its host gained. The operator's stage takes no
        answer."""
        out = [f"written {age_text(seconds_since(self.entry['ts'], now))} ago"]
        if not SG.operators(self.entry):
            out.append(f"answer it `of` #{self.of}")
        if self.gained:
            more = len(self.gained) - GAINS_SHOWN
            out.append("its host gained since: " + ", ".join(
                f"{GAINS[e['kind']](e)} (#{e['seq']})" for e in self.gained[::-1][:GAINS_SHOWN])
                + (f" and {more} earlier" if more > 0 else ""))
        return "; ".join(out)


def saved(store: EventStore, rows: Iterable[str]) -> dict[str, Saved]:
    """The saved stage of each of `rows` that has one. A host's rows are its own and those opened under it."""
    with store.pinned():
        st = store.state
        held = {si: e for si in rows if (e := SG.entry(st, si)) is not None}
        if not held:
            return {}
        since = {si: _spoken(store, e) for si, e in held.items()}
        gained: dict[str, list[dict]] = {si: [] for si in held}
        touched, after = toucher(st), min(since.values())
        anew = _named_anew(store, after)
        for e in store.log.tail(after, GAINS):
            if e["kind"] == "attempt" and e.get("outcome") != "achieved":
                continue
            hosts = {TR.host_of(si) for si in touched(anew(e) if e["kind"] == "cred.set" else e)}
            for si, at in since.items():
                if e["seq"] > at and TR.host_of(si) in hosts:
                    gained[si].append(e)
        return {si: Saved(e, (left_by(store, si) or {}).get("seq"), tuple(gained[si])) for si, e in held.items()}


def _spoken(store: EventStore, e: Mapping[str, Any]) -> int:
    """The position of the last word on saved stage `e`: its writing, which a rewrite by the coordinator does not move,
    or the newest answer. The operator's clear takes an answer back."""
    at = e["after_seq"] if e.get("at") is None else e["at"]
    said = store.log.scoped(e["scope_item"], ("coverage.stage",))
    return at if said is None or said["how"] == "clear" else max(at, said["seq"])


def _named_anew(store: EventStore, after: int) -> Callable[[Mapping[str, Any]], dict[str, Any]]:
    """Reads the credential records after position `after`, oldest first: each keeps only the hosts that no record of the
    credential before it gave it."""
    named = set[tuple[str, str, str]]()

    def anew(e: Mapping[str, Any]) -> dict[str, Any]:
        given = {"found_on": [e.get("found_on")], "valid_on": e.get("valid_on") or []}
        left = {k: [h for h in hosts if (e["cred"], k, h) not in named] for k, hosts in given.items()}
        named.update((e["cred"], k, h) for k, hosts in left.items() for h in hosts)
        return {**e, "found_on": next(iter(left["found_on"]), None), "valid_on": left["valid_on"]}
    for e in store.log.backward(("cred.set",), before=after + 1):
        anew(e)
    return anew


def rows_made(e: Mapping[str, Any]) -> Sequence[str]:
    """The coverage rows that record `e`, of a kind in MADE, names: it creates those the ledger does not hold."""
    return (e["scope_item"],) if e["kind"] == "coverage.set" else e.get("items") or e.get("hosts") or ()


def lands(e: Mapping[str, Any], marked: bool) -> bool:
    """Whether row memory `e` is a scout's landing: it takes down the mark that the row waited for its scout (`marked`).
    The end of an inventory stage is none, since no handler works that row."""
    return marked and not e.get("rescout") and not e.get("inventory_stages")


def opening(store: EventStore, si: str) -> dict | None:
    """The `seq`, `ts` and `kind` of the record that opened row `si` to its first stage: its scout's newest landing,
    else the record that created it."""
    return _asked(store, lambda w: w.opened(si))


def records(found: Sequence[Mapping], st: Mapping, mp: Mapping) -> list[Record]:
    """The events of `waking` as records, their lines read against the snapshot. An event without `WOKE` has the one
    cause of its kind, if the kind has one."""
    return [Record(e["seq"], e.get(WOKE, _CAUSE.get(e["kind"])), SHOWN[e["kind"]].word, _line(e, st, mp))
            for e in found]


def digest(found: Sequence[Record], limit: int = DIGEST_MAX, *, later: int = 0) -> tuple[str, int]:
    """The oldest of `found` that fit `limit` characters, one at least, and how many they are. A last line counts those
    left for the next turn, with the `later` records that the caller did not hand over."""
    lines = [r.text for r in found]
    total = len(lines) + later
    shown, size = 0, 0
    while shown < len(lines):
        left = MORE.format(n=total - shown - 1) if shown < total - 1 else ""
        if shown and size + len(lines[shown]) + 1 + len(left) > limit:
            break
        size, shown = size + len(lines[shown]) + 1, shown + 1
    return "\n".join(lines[:shown] + ([MORE.format(n=total - shown)] if shown < total else [])), shown


# ---------------------------------------------------------------- the projection of the wakes (WAKES)

class Woken(NamedTuple):
    """A record a turn reads, as WAKES keeps it."""
    seq: int
    cause: WakeCause | None
    gate: bool      # a gate's opening, which wakes only once a gate pass judged it
    idle: bool      # a standstill's, read only with `idle_wakes`: no setting is in the rows


def _opening(seq: int, ts: str, kind: str) -> dict:
    return {"seq": seq, "ts": ts, "kind": kind}


@dataclass(frozen=True)
class Logged:
    """What the log holds of the planner's wakes. Its methods answer the questions of the view `Wakes`."""
    records: tuple[Woken, ...]                      # oldest first
    creds: Mapping[str, bool]                       # reference -> whether it was ever recorded as working
    openings: Mapping[str, tuple[int, str, str]]    # row -> position, time and kind of `opening`
    marked: frozenset[str]                          # the rows that wait for their scout
    pictured: tuple[int, ...]                       # the positions of the pictures, oldest first

    def _span(self, after: int, upto: int | None, idle: bool) -> Iterator[Woken]:
        return (w for w in self.records if after < w.seq and (upto is None or w.seq <= upto) and (idle or not w.idle))

    def first(self, after: int, *, idle: bool, judged: int | None = None,
              causes: Collection[WakeCause] | None = None) -> tuple[int, WakeCause] | None:
        """As the module's `first`, which passes over what asks nothing any more."""
        return next(((w.seq, w.cause) for w in self._span(after, None, idle)
                     if w.cause is not None and (causes is None or w.cause in causes)
                     and (judged is None or not w.gate or w.seq <= judged)), None)

    def page(self, after: int, upto: int, *, idle: bool, limit: int) -> list[tuple[int, WakeCause | None]]:
        """The positions and causes of a page of `waking`."""
        got: list[tuple[int, WakeCause | None]] = [(w.seq, w.cause) for w in self._span(after, upto, idle)]
        return got[:limit]

    def left(self, after: int, upto: int, *, idle: bool) -> int:
        """How many records `page` has without its limit."""
        return sum(1 for _ in self._span(after, upto, idle))

    def opened(self, si: str) -> dict | None:
        return None if (at := self.openings.get(si)) is None else _opening(*at)

    def pictures(self, upto: int) -> list[int]:
        """The positions of the pictures up to `upto`, newest first."""
        return [seq for seq in reversed(self.pictured) if seq <= upto]


def logged(events: Iterable[dict]) -> Logged:
    """What `events`, those of a kind in LOGGED, oldest first, hold of the planner's wakes. Each is read against what
    the events before it left: the credentials named, the gates open, the rows that wait for a scout."""
    st, creds, pictured = GT.replay(()), dict[str, bool](), list[int]()
    records, openings, marked = dict[int, Woken](), dict[str, tuple[int, str, str]](), set[str]()

    def read(e: Mapping[str, Any]) -> tuple[bool, WakeCause | None]:
        return woken(e, named=lambda: e["cred"] in creds, working=lambda: creds.get(e["cred"], False),
                     asks=lambda: any(GT.session_question(g) for g in GT.named(st, e)),
                     landed=lambda: lands(e, e["scope_item"] in marked))
    for e in events:
        kind = e["kind"]
        if kind == PICTURE:
            pictured.append(e["seq"])
        elif kind in SHOWN:
            for si in rows_made(e) if kind in MADE else ():
                openings.setdefault(si, (e["seq"], e["ts"], kind))
            shown, cause = read(e)
            if shown:
                records[e["seq"]] = Woken(e["seq"], cause, kind == "gate.open", kind == IDLE)
            if kind == "cred.set":
                creds[e["cred"]] = creds.get(e["cred"], False) or bool(e.get("valid_on"))
            elif kind == "login.seen" and gives(e) and e["cred"] in creds:
                creds[e["cred"]] = True
            if kind == MEMORY:
                if shown:
                    openings[e["scope_item"]] = (e["seq"], e["ts"], kind)
                (marked.add if e.get("rescout") and e["scope_item"] in openings else marked.discard)(e["scope_item"])
        GT.replay((e,), st)
    return Logged(tuple(records.values()), MappingProxyType(creds), MappingProxyType(openings), frozenset(marked),
                  tuple(pictured))


def _after(idle: bool) -> str:
    return "seq > ?" + ("" if idle else " AND NOT idle")


class Wakes:
    """The planner's wakes at one head: the view of WAKES. Each method answers from the tables what `Logged`'s of the
    same name answers from the log."""
    __slots__ = ("ask",)

    def __init__(self, ask: Callable[[Callable[[sqlite3.Connection], Any]], Any]) -> None:
        self.ask = ask

    def _select(self, sql: str, *args: Any) -> list[Any]:
        return self.ask(lambda conn: conn.execute(sql, args).fetchall())

    def first(self, after: int, *, idle: bool, judged: int | None = None,
              causes: Collection[WakeCause] | None = None) -> tuple[int, WakeCause] | None:
        of = " AND cause IS NOT NULL" if causes is None else f" AND cause IN ({', '.join('?' * len(causes))})"
        bound = "" if judged is None else " AND (NOT gate OR seq <= ?)"
        got = self._select(f"SELECT seq, cause FROM p_wakes WHERE {_after(idle)}{of}{bound} ORDER BY seq LIMIT 1",
                           after, *(causes or ()), *(() if judged is None else (judged,)))
        return next(((seq, cause) for seq, cause in got), None)

    def page(self, after: int, upto: int, *, idle: bool, limit: int) -> list[tuple[int, WakeCause | None]]:
        return [(seq, cause) for seq, cause in self._select(
            f"SELECT seq, cause FROM p_wakes WHERE {_after(idle)} AND seq <= ? ORDER BY seq LIMIT ?", after, upto,
            limit)]

    def left(self, after: int, upto: int, *, idle: bool) -> int:
        return self._select(f"SELECT count(*) FROM p_wakes WHERE {_after(idle)} AND seq <= ?", after, upto)[0][0]

    def opened(self, si: str) -> dict | None:
        got = self._select("SELECT seq, ts, kind FROM p_wakes_opened WHERE scope_item = ?", si)
        return next((_opening(seq, ts, kind) for seq, ts, kind in got), None)

    def pictures(self, upto: int) -> list[int]:
        return [seq for (seq,) in self._select("SELECT seq FROM p_wakes_picture WHERE seq <= ? ORDER BY seq DESC", upto)]
