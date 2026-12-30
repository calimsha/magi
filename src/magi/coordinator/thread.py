"""What the planner's session and the coordinator write in the planner's thread: a record of each turn
(`turn_record`), a line for each change of the standing orders and of the picture, and a posting with its cards for
each gate that waits for the operator (`Posts`). docs/architecture/operator.md tells what the thread is for.

- The thread is caught up from the ledger's log, from the last position posted, so the next pass posts what a failed
  write left. A lost file loses no wake, no position and no directive.
- A posting's cards are bound to one opening of its gate. It is settled once the gate is decided, closed or opened
  anew, and an opening that changes nothing of the gate posts nothing.
- On a secret-gated engagement a gate whose words the redaction would change is posted without cards.
- A turn's record is pending only while its turn holds the turn lock. One left pending while nobody does has lost its
  writer: a run's start (`end_left`) and a reader of the thread end it, and its messages wait again."""
from __future__ import annotations

import asyncio
from collections.abc import Callable, Mapping, Sequence
from pathlib import Path
from typing import Any

from magi.engagement import threads as TH
from magi.runtime.base import NotStarted
from magi.state import EventStore
from magi.state import gate_ask as GA
from magi.state import gates as GT
from magi.state.wakes import PICTURE, RESET, SAID

from . import passes as PS
from .answer import Answer
from .lock import TurnLock

INTERRUPTED = "interrupted: the process running this turn stopped while it ran"
STOPPED = "interrupted: the turn was stopped with the run"
DECISIONS = ("approve", "deny")      # the cards of a gate that offers no options
ANSWER = "answer"                    # the card of each option of an ask
ASKED_AGAIN = "asked again"          # how a posting whose gate opened again as a new opening is settled (`Posts._retire`)
CLOSED = "closed"                    # … one whose gate left its row undecided
BY_POLICY = {"approved": "approved by policy", "denied": "denied by policy"}      # … and one the gate policy decided
SETTLED = (*BY_POLICY, *BY_POLICY.values(), CLOSED, ASKED_AGAIN)
_ORDERS = ("order.add", "order.withdraw")
POSTED = (*_ORDERS, RESET, PICTURE, *GT.EVENTS)    # the ledger events the thread follows


def owed(recs: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """The operator's messages that no ended turn took. One that a pending turn names is among them: its writer may be
    gone, and the next turn then gives it back."""
    return TH.waiting([r for r in recs if r.get("state") != "pending"])


def turn_record(eng_dir: Path, cause: str, gates: list[int], *, read: Sequence[str] = (), said: Sequence[str] = (),
                last: str = "", outside: bool = False, questions: Sequence[str] = (),
                admit: Callable[[], None] | None = None) -> Answer:
    """A turn's record, pending in the thread, as the `Answer` that writes it. After a failed write its `mid` is empty
    and it writes nothing. What `admit` raises, under the thread's lock, leaves the thread as it was."""
    answer = Answer(Path(eng_dir), TH.PLANNER)
    fields: dict[str, Any] = {"cause": cause, "read": list(read), "gates": gates, "asked": [], "tools": [],
                              "directives": []}
    if said:
        fields["said"] = list(said)
    if last:
        fields["last"] = last
    if outside:
        fields["outside"] = True
    if questions:
        fields["questions"] = list(questions)
    try:
        rec = (TH.begin(eng_dir, "planner", "", left=INTERRUPTED, admit=admit, **fields) if cause == SAID
               else TH.post(eng_dir, "planner", "", admit=admit, state="pending", **fields))
    except OSError:
        rec = None
    answer.mid = rec["id"] if rec else ""
    return answer


def cut_short(e: BaseException, *, started: bool) -> dict[str, Any]:
    """A turn record's last fields when its turn raised `e`. One interrupted before any of its sessions opened its
    backend (`started` false) takes none of its messages: they wait for the next turn."""
    if isinstance(e, NotStarted | asyncio.CancelledError | KeyboardInterrupt):
        return {"state": "error", "error": STOPPED} | ({} if started else {"said": []})
    return {"state": "error", "error": f"failed: {type(e).__name__}: {e}"[:300]}


def _change(e: Mapping[str, Any]) -> tuple[str, str] | None:
    """(what changed, its line) of a ledger event the thread shows as a change line; None for any other."""
    if e["kind"] == "order.add":
        return "order", f"Standing order {e['id']} recorded: {e['text']}"
    if e["kind"] == "order.withdraw":
        return "withdrawal", f"Standing order {e['id']} withdrawn"
    if e["kind"] == RESET:
        return "reset", f"The operator reset the planner's picture (#{e['seq']}): its next turn is a fresh session"
    if e["kind"] == PICTURE:
        return "picture", f"The planner rewrote its picture (#{e['seq']})"
    return None


async def end_left(eng_dir: Path) -> None:
    """Ends each turn record left pending, unless a turn holds the turn lock, and each card left `running` by an
    approval that is gone."""
    if TH.stamp(eng_dir, TH.PLANNER) is None:
        return
    async with TurnLock(eng_dir) as lock:
        if lock.held:
            TH.interrupt(eng_dir, TH.PLANNER, INTERRUPTED)
    TH.sweep(eng_dir, TH.PLANNER)


def _outcome(e: Mapping[str, Any]) -> dict[str, Any]:
    """How gate event `e`, a decision or a close, settles a posting of a gate it names, as `threads.settle_posting` takes
    it: `decided`, one of SETTLED, with the option picked and the note."""
    if e["kind"] != "gate.decide":
        return {"decided": CLOSED}
    by_policy = GT.by_policy({"note": e.get("note")}, e.get("actor"))
    return {"decided": BY_POLICY[e["status"]] if by_policy else e["status"], "choice": e.get("choice"), "answered": e.get("note")}


def settled(history: GT.History, gates: list[dict], handler: str, step: str, seq: int) -> dict[str, Any]:
    """How the gate events `gates`, oldest first, settle the posting of the opening at `seq`, as `Posts.sync` does: by
    the first one after it that decides, closes or opens anew its gate (`_outcome`). `closed` when none does."""
    for e in gates:
        if e["seq"] <= seq:
            continue
        if e["kind"] == "gate.open":
            named = (e["scope_item"], e["next_step"]) == (handler, step)
            if named and history.opening_at(handler, step, e["seq"]) == e["seq"]:
                return {"decided": ASKED_AGAIN}
        elif GT.gate_match({"handler": handler, "next_step": step}, e["scope_item"], e.get("next_step")):
            return _outcome(e)
    return {"decided": CLOSED}


def cards(store: EventStore, g: Mapping[str, Any], gated: bool) -> list[dict[str, Any]]:
    """The cards of pending gate `g`. An option that takes the operator's text has none. Nor has a gate whose words the
    redaction would change (`gated`): a card holds the step as the gate does, since a masked one decides no gate."""
    handler, step = GT.identity(g)
    options = g.get("options") or ()
    if gated and any(map(store.redacts, (step, *(o["label"] for o in options), *(c["value"] for c in GA.shown(g))))):
        return []
    if options:
        return [TH.opened({"slug": ANSWER, "args": {"target": handler, "option": o["id"], "step": step}, "level": "none"})
                for o in options if not o.get("note")]
    return [TH.opened({"slug": slug, "args": {"target": handler, "step": step}, "level": "none"}) for slug in DECISIONS]


class Posts:
    """The planner's thread, kept caught up with the ledger. `waits`: whether a pending gate waits for the operator."""

    def __init__(self, eng_dir: Path, waits: Callable[[Mapping[str, Any]], bool]):
        self.eng_dir = Path(eng_dir)
        self.waits = waits
        self.after: int | None = None                # the last position posted; None until the file is read
        self.open: dict[int, tuple[str, str]] = {}   # each open posting: its opening's position -> its gate's identity

    def sync(self, steps: PS.Steps) -> None:
        with steps.reading() as read:
            store, st = read.store, read.st
            if self.after is None:
                self.after = self._read(store)
            gated, pending, anew = False, dict[tuple[str, str], int](), set[int]()
            span = read.log(self.after, POSTED)
            if opens := [e for e in span if e["kind"] == "gate.open"]:
                gated, history = store.secret_gated(), store.projected(GT.HISTORY)
                pending = {GT.identity(g): at for g, at in history.openings(st)}
                anew = {e["seq"] for e in opens
                        if history.opening_at(e["scope_item"], e["next_step"], e["seq"]) == e["seq"]}
        for e in span:
            if e["kind"] == "gate.open":
                self._post_gate(store, st, gated, pending, e["seq"] in anew, e)
            elif e["kind"] in GT.EVENTS:
                self._settle(e)
            elif (change := _change(e)) is not None:
                TH.post(self.eng_dir, "change", change[1], seq=e["seq"], change=change[0],
                        **({"order": e["id"]} if e["kind"] in _ORDERS else {}))
            self.after = e["seq"]                   # once posted: a write that fails is tried again next pass

    def _read(self, store: EventStore) -> int:
        """The position posted up to and the open postings as the thread's file holds them."""
        recs = TH.records(self.eng_dir, TH.PLANNER)
        for r in recs:
            if r.get("role") == "gate" and isinstance(r.get("seq"), int) and not r.get("decided"):
                opening = store.log.recorded_at([r["seq"]])
                if opening and opening[0]["kind"] == "gate.open":
                    self.open[r["seq"]] = (opening[0]["scope_item"], opening[0]["next_step"])
        return max((r["seq"] for r in recs if isinstance(r.get("seq"), int)), default=0)

    def _post_gate(self, store: EventStore, st: Mapping[str, Any], gated: bool,
                   pending: Mapping[tuple[str, str], int], new: bool, e: Mapping[str, Any]) -> None:
        """Posts gate opening `e` when it is the one that leaves its gate pending (`pending`) and the gate waits for the
        operator. `new`: it opened the gate anew."""
        self._retire(new, e)
        g = next((g for g in GT.named(st, e) if GT.is_pending(g)), None)
        if g is None or pending.get(GT.identity(g)) != e["seq"] or not self.waits(g):
            return
        shown = cards(store, g, gated)
        TH.post(self.eng_dir, "gate", g["next_step"], seq=e["seq"], target=g["handler"], kind=g["kind"],
                ask=g.get("ask"), proposals=shown, options=g.get("options") if shown else None,
                covers=GA.shown(g) if shown else None,
                note=None if shown else "it reads as holding a secret")
        self.open[e["seq"]] = GT.identity(g)

    def _retire(self, new: bool, e: Mapping[str, Any]) -> None:
        """Settles the open postings of the gate that `e` opened anew (`new`): their cards are bound to an opening no
        longer pending."""
        gate = (e["scope_item"], e["next_step"])
        held = [seq for seq, posted in self.open.items() if posted == gate]
        if held and new:
            for seq in held:
                TH.settle_posting(self.eng_dir, seq, ASKED_AGAIN)
                del self.open[seq]                  # once settled: a write that fails is tried again next pass

    def _settle(self, e: Mapping[str, Any]) -> None:
        for seq, (handler, step) in list(self.open.items()):
            if GT.gate_match({"handler": handler, "next_step": step}, e["scope_item"], e.get("next_step")):
                TH.settle_posting(self.eng_dir, seq, **_outcome(e))
                del self.open[seq]                  # once settled: a write that fails is tried again next pass
