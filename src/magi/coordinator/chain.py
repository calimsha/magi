"""How a role's work walks its binding chain. docs/architecture/sessions.md ("The chain walk") tells what makes each
role move on, and which chain serves a class of stage.

A `ChainWalk` picks the next usable binding and says each move after a failure as one `fallback` hop. Its `run` is the
loop of work that walks within one call. A handler walks across ticks, and `passed_over` reads from the ledger what
its stage's sessions left the next pick.

- A refusal passes over the binding's whole model family, whose siblings share the classifier that refused. Any other
  failure passes over that binding alone.
- A walk cools no provider: whoever ran the session does (`Capacity.provider_failed`).
- The `refused` and `avoided` sets that a caller hands in are updated in place, so they can outlive the walk."""
from __future__ import annotations

from collections.abc import Awaitable, Callable, Mapping, Sequence
from collections.abc import Set as AbstractSet
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any

from magi.config.schema import no_binding
from magi.runtime.ending import Ending, WorkResult, stopped_work
from magi.state import EventStore
from magi.state import gates as GT
from magi.state.holds import Asker
from magi.state.models import Cause

from . import policy as P
from .capacity import Capacity
from .memory import Course, starts_again

if TYPE_CHECKING:
    from .admission import Refusal

# What the next fresh session reads ahead of a stopped session's magi calls. Neither a refusal's wording nor why the
# session stopped is carried.
STOPPED_WORK_INTRO = ("The previous session on this stage stopped before its hand-back. Its last magi calls, as the "
                      "harness recorded them — continue from there and do not redo what already worked:\n")


def carried(base: str, stopped: str | None) -> str:
    """`base` with a stopped session's magi calls (`stopped_work`) appended, when there are some."""
    return "\n\n".join(x for x in (base, STOPPED_WORK_INTRO + stopped if stopped else "") if x)


@dataclass(frozen=True)
class PassedOver:
    """What the sessions of a row's stage left its next pick: the bindings it avoids, and the cause of the last ending
    that moved the stage off its binding, None when none did."""
    avoided: frozenset[str] = frozenset()
    cause: Cause | None = None


def passed_over(store: EventStore, si: str, back: Mapping[str, Any] | None = None) -> PassedOver:
    """What the sessions of row `si`'s stage left its next pick (`back`: a return about to be recorded). A refusal and a
    refused spend avoid no binding here: the row's refusals and the provider's cool-down pass theirs over."""
    runs: list[tuple[str | None, Mapping[str, Any]]] = []
    stage: Course | None = None
    for e in store.log.backward(("handler.spawn", "handler.return", "coverage.set", "gate.decide"), scope_item=si):
        if e["kind"] in ("coverage.set", "gate.decide"):
            if GT.released(e):      # a release starts the stage from the head of its chain again
                break
        elif e["kind"] == "handler.return":
            back = e
        else:
            if e.get("why") != "course":        # else a resume that went on with the stage: its text is a continuation
                stage = stage or (e["objective"], e["stop_condition"], e.get("authored"))
                if not starts_again(e["objective"], e.get("authored"), stage):
                    break
            if back is not None and back.get("ending"):
                runs.append((e.get("binding"), back))
            back = None
    avoided: set[str] = set()
    cause: Cause | None = None
    streak: tuple[str | None, int] = (None, 0)
    for binding, r in reversed(runs):
        ending = Ending(r["ending"])
        if ending.infrastructure or ending is Ending.RATE_LIMITED:
            continue
        if ending.stopped or r.get("guardrail_blocked"):
            cause = r["cause"]
            if ending is Ending.EMPTY_TURN and binding:
                avoided.add(binding)
        elif r["cause"] == "work":
            streak = (None, 0)
        elif r["cause"] in ("provider", "runner") and binding:
            streak = (binding, streak[1] + 1 if streak[0] == binding else 1)
            if P.retries_spent(streak[1]):
                avoided.add(binding)
                cause, streak = r["cause"], (None, 0)
    return PassedOver(frozenset(avoided), cause)


def fallback_event(role: str, from_binding: str, binding: str, why: str = "", *, scope_item: str | None = None) -> dict:
    """The `fallback` hop: `role`'s work moved from `from_binding` to `binding`, another binding of its chain."""
    ev = {"kind": "hop", "hop": "fallback", "from_binding": from_binding, "binding": binding,
          "reason": (f"{role}: {why}" if why else role)[:200]}
    return ev | ({"scope_item": scope_item} if scope_item else {})


@dataclass(frozen=True)
class Failed[R]:
    """A session that did not do the work on its binding. The next one is given its `journal`, and `result` is what the
    walk returns when none follows."""
    status: Ending
    result: R
    why: str | None = None
    journal: Sequence[str] = ()


# One session of a walk's work on a binding (`reserved`: the binding's slot is counted already): the work's result, or
# how the session failed there.
type Session[R] = Callable[[str, bool], Awaitable[R | Failed[R]]]


@dataclass(frozen=True)
class Walked[R]:
    """What a walk came to: its last session's `result` (None: none ran), and why no session followed it when that is
    not the work's: the start was `refused`, or the chain has `no_binding` left."""
    result: R | None
    refused: Refusal | None = None
    no_binding: bool = False


# The causes whose ending moves an asker's work to the chain's next binding, beside the endings by which a binding stops
# a session. An ending of the infrastructure's never does.
_BROKE = frozenset[Cause]({"provider", "runner", "harness"})
MOVES: Mapping[Asker, frozenset[Cause]] = {Asker.SCOUT: _BROKE, Asker.RESCOUT: _BROKE, Asker.HELPER: frozenset(),
                                          Asker.RESEARCH: frozenset()}


def ended(asker: Asker, r: WorkResult) -> WorkResult | Failed[WorkResult]:
    """Session `r` of `asker`'s work as its walk takes it: the work's result, or `Failed` where the work moves on."""
    moves = r.status.stopped or (r.cause in MOVES[asker] and not r.status.infrastructure)
    return Failed(r.status, r, journal=r.journal) if moves else r


class ChainWalk:
    def __init__(self, capacity: Capacity, role: str, say: Callable[[dict[str, Any]], object], *,
                 scope_item: str | None = None, exclude_families: AbstractSet[str] = frozenset(),
                 tried: AbstractSet[str] = frozenset(), refused: set[str] | None = None,
                 avoided: set[str] | None = None, stopped: str | None = None, cls: str | None = None,
                 on: str | None = None):
        self.role = role
        self.scope_item = scope_item
        # the picks' stage class (`policy.stage_class`; default: the role's, with no stage): its `by_class` chain, if
        # the role has one for it, is the chain this walk picks from
        self.cls = cls or P.stage_class(None, None, role)
        self.exclude_families = exclude_families
        self.tried = set(tried)                        # bindings this walk failed on, plus those the caller had tried
        self.refused = set() if refused is None else refused     # every binding of a family that refused this work
        self.avoided = set() if avoided is None else avoided     # those of empty turns, and those the caller avoids
        self.stopped = stopped                         # the newest stopped session's magi calls
        self.on = on                                   # the binding of the conversation the work goes on in, if any
        self.capacity = capacity                       # the run's capacity the walk picks from
        self._say = say                                # takes each hop of the walk (`fallback_event`)
        self._last: tuple[str, str] | None = None      # (binding, why) of the failure the next pick moves away from
        self._moved = False

    @property
    def spent(self) -> set[str]:
        """Every binding the walk passes over."""
        return self.tried | self.refused | self.avoided

    def passed_over(self) -> list[str]:
        """The bindings of the chain that the walk passes over, in chain order."""
        return [b for b in P.pick_order(self.capacity.cfg, self.role, cls=self.cls) if b in self.spent]

    def pick(self, *, stuck: bool = False) -> P.BindingChoice | None:
        """The chain's next usable binding, None when there is none. A pick after a failure says its hop."""
        bc = self.capacity.pick(self.role, tried=self.spent, exclude_families=self.exclude_families, stuck=stuck,
                                cls=self.cls, on=self.on)
        if bc is not None and self._last is not None:
            frm, why = self._last
            self._say(fallback_event(self.role, frm, bc.name, why, scope_item=self.scope_item))
            self._last, self._moved = None, True
        return bc

    def failed(self, binding: str, status: Ending | str, *, why: str | None = None, journal: Sequence[str] = ()) -> str:
        """Takes `binding`, whose session ended with `status`, off the walk. `why` is the hop's reason, by default the
        status. Returns how it failed, for a log line."""
        status = Ending(status)
        if status is Ending.REFUSAL:
            self.refused.update(P.family_bindings(self.capacity.cfg, P.family_of(self.capacity.cfg, binding)))
        elif status is Ending.EMPTY_TURN:
            self.avoided.add(binding)
        self.tried.add(binding)
        self.stopped = stopped_work(journal) or self.stopped
        self._last = (binding, why or status.value)
        return {Ending.REFUSAL: "refused", Ending.EMPTY_TURN: "empty turns",
                Ending.BILLING: "billing refused"}.get(status, status.value)

    def note(self, binding: str, subject: str) -> str | None:
        """The note in the status of a session that the walk moved to `binding`, None before any move. It does not tell
        of a refusal."""
        if not self._moved:
            return None
        if self.avoided:
            return f"empty turns on {', '.join(sorted(self.avoided))}: {subject} runs on {binding}"
        return f"{subject} runs on {binding}"

    def carry(self, base: str = "") -> str:
        """`base` with the stopped session's magi calls appended, once a session stopped."""
        return carried(base, self.stopped)

    def exhausted(self, *, stuck: bool = False) -> str:
        """Why the chain has no binding left: the role names none, or conform took bindings out of it. Else empty."""
        if why := no_binding(self.capacity.cfg, (self.role,)):
            return f" — {why}"
        return P.conform_exhausted(self.capacity.cfg, self.role, tried=self.spent, unfit=self.capacity.unfit(),
                                   stuck=stuck, cls=self.cls)

    async def run[R](self, session: Session[R], *, label: str, log: Callable[[str], None],
                     binding: str | None = None, reserved: bool = False,
                     sessions: int | None = None,
                     refusal: Callable[[], Refusal | None] | None = None) -> Walked[R]:
        """The work run down the chain, one session at a time, `sessions` at most. A first `binding` is the caller's own
        pick, its slot counted when `reserved`. Every other is picked here, once `refusal` gives no reason against."""
        def say(*parts: str) -> None:
            log(f"  {label}: " + " — ".join(p for p in parts if p))

        result: R | None = None
        failure = ""                                   # how the last session failed and where, until its line is logged
        ran = 0
        while True:
            if binding is None:
                no = None
                if (sessions is not None and ran >= sessions) or (refusal is not None and (no := refusal()) is not None):
                    if failure:
                        say(failure)
                    return Walked(result, no)
                bc = self.pick()
                if bc is None:
                    passed = self.passed_over()
                    say(failure, f"no binding left in the {self.role} chain"
                                 + (f" ({', '.join(passed)} passed over)" if passed else "") + self.exhausted())
                    return Walked(result, no_binding=True)
                if failure:
                    say(failure, f"a fresh session on {bc.name}")
                binding, reserved, failure = bc.name, False, ""
            out = await session(binding, reserved)
            ran += 1
            if not isinstance(out, Failed):
                return Walked(out)
            how = self.failed(binding, out.status, why=out.why, journal=out.journal)
            result, failure, binding = out.result, f"{how} on {binding}", None
