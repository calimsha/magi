"""What a handler session reads of its inbox (`state/inbox.py`), how the text that carries it words it, and when the
read is recorded. docs/architecture/sessions.md (Steers) tells how an item reaches a session.

Four texts carry a read: the brief of the first prompt (`brief`), a tool result or a nudge (`poll`), the beat's
interrupt (`urgent`) and the answer of the call that asked a gate (`decision`). A read is recorded only once its text
has reached the session, and that write moves the cursor and ends the gates whose decisions the text told.

Delivery is therefore at least once. After a write that failed, the next read shows the items again, marked repeated.
A restart forgets those marks, and two texts in flight at once carry the same items, both unmarked.

A tool result never carries a session's command (`handler.end`): the beat's interrupt does, so that the cursor does not
pass a retirement or a wrap-up the session's control did not take."""
from __future__ import annotations

import posixpath
from collections.abc import Callable, Iterator, Mapping, Sequence
from datetime import datetime
from typing import TYPE_CHECKING, Any, NamedTuple

from magi.clock import utc_stamp
from magi.mcp import results as R
from magi.skills.service import Open, SkillError, SkillsService
from magi.state import access as AC
from magi.state import gate_ask as GA
from magi.state import gates as GT
from magi.state import holds as HD
from magi.state import inbox as IB
from magi.state import rows as RW
from magi.state import steers as SR
from magi.state.intel import LOCKOUT_MAX, intel_text
from magi.state.triggers import HARNESS

from . import policy as P
from .directives import ACTOR as PLANNER
from .memory import REPEATED, render_steers, stage_start, steer_blocks

if TYPE_CHECKING:
    from magi.state import EventStore

Claimed = tuple[str, Callable[[bool], None]]


class Urgent(NamedTuple):
    """What the beat does to a running session with an unread urgent record: `how` is the strongest the read holds, `by`
    whose word it is, and `settle` records the read once the control took `text`."""
    how: str
    by: str
    reason: str
    text: str
    settle: Callable[[bool], None]


_HOW = {"retire": "retire", "wrap_up": "handback"}     # what a `handler.end` does, by its `how`
# a decision read: its gate's step, the position of its `gate.decide`, its standing and its words (`gate_ask.telling`)
Told = tuple[str, int, GT.Standing, str]

# what a `revise` asks of the session that reads it: naming the draft answers it (`SessionInbox.answered`)
REVISE_NOW = ("Close the gap within the stage you are in, update the draft in place and name it in drafts_pending when "
              "you hand back: it is reviewed again then.")
# what review feedback opens with in a session's brief
FEEDBACK_HEAD = ("Review feedback (a reviewer's verdicts on this row's work: no instruction of the operator's or the "
                 "planner's):")
# a notice's words, by the hold it is about (`inbox.NOTICES`), given that hold's reason as the read finds it in force
_NOTICES: dict[str, Callable[[str], str]] = {
    HD.WINDOW: P.roe_wrap_up,
    HD.GOALS: lambda _why: P.goals_met_notice(),
    HD.STOP: lambda _why: P.stop_wrap_up(),
    HD.FINISH: lambda _why: P.finish_wrap_up(),
}


def verdict_feedback(finding: str, draft: str, verdict: str, reason: str) -> str:
    """What a handler session reads of the `verdict` (revise, reject) a review recorded on `finding`, and for a revise
    what answers it."""
    said = f"the reviewer's verdict on {finding} ({draft}) is {verdict}" + (f": {reason}" if reason else "")
    return f"{said}\n{REVISE_NOW}" if verdict == "revise" else said


def _feedback(e: Mapping, returned: Mapping[int, Mapping]) -> str:
    """The words of review feedback record `e`. `returned` holds the hand-backs by position: the rejection of a carried
    verdict names the verdict its hand-back carried."""
    if e["kind"] == "finding.review":
        draft = e.get("draft") or ""
        return verdict_feedback(e["id"], RW.pod_path(RW.pod_key(draft) or draft), e["verdict"], e.get("note") or "")
    carried = (returned.get(e.get("returned") or 0) or {}).get("coverage_verdict") or "carried"
    return f"the reviewer rejected the {carried} verdict: {e.get('note') or ''}"


class Shown(NamedTuple):
    """One read of a session's inbox as its texts show it. `again` holds the positions shown once more, `urgent` the
    session's commands and, read for the beat alone, the steers that interrupt."""
    read: IB.Read
    steers: list[dict]
    told: list[Told]
    feedback: list[str]
    notices: list[str]
    intel: str | None
    again: frozenset[int]
    urgent: list[dict]


class Brief(NamedTuple):
    """The inbox part of a session's brief, with what the taking of its first prompt records
    (`SessionInbox.brief_sent`). `decisions` is a block apart from `text`."""
    text: str
    read: IB.Read
    steers: list[dict]
    decisions: str = ""
    again: frozenset[int] = frozenset()
    told: tuple[Told, ...] = ()


NO_BRIEF = Brief("", IB.Read([], 0), [])


class SessionInbox:
    """The reads of the handler sessions' inboxes over one ledger, recorded through the coordinator's write path."""

    def __init__(self, store: EventStore, apply: Callable[..., str | None], log: Callable[[str], None],
                 skills: SkillsService, now: Callable[[], datetime]) -> None:
        self._store = store
        self._now = now                 # the clock the holds are read at
        self._apply = apply
        self._log = log
        self._skills = skills
        # by session (row, worker): the positions of the items that reached it while the cursor write failed, shown
        # marked repeated until a write records them
        self._unrecorded: dict[tuple[str, str], set[int]] = {}

    def _worker(self, si: str) -> str | None:
        """The worker of `si`'s running or stored handler session, None for none."""
        return (RW.find(self._store.state.get("handlers") or [], "scope_item", si) or {}).get("worker_id")

    def _read(self, si: str, worker: str | None, *, aside: bool | None = None, beat: bool = False, named: bool = True) -> Shown:
        """What session `worker` on `si` reads, in one pin of the ledger; `named` is `inbox.addressed`'s. No decision is told
        while a hold withholds them. `beat` reads the steers' records too, to find those that interrupt."""
        unrecorded = self._unrecorded.get((si, worker), set()) if worker is not None else set()
        with self._store.pinned():
            now = self._now()
            st, held = self._store.state, HD.held(self._store, now)
            read = IB.addressed(st, self._store, si, IB.session(st, si, worker), held, named=named)
            again = frozenset(it.seq for it in read.items if it.seq in unrecorded)
            steers = st.get("steers") or []
            records = {e["seq"]: e for e in self._store.log.events_at(
                [it.seq for it in read.items if it.kind not in IB.NOTICES and (beat or it.kind != IB.STEER)])}
            returned = {e["seq"]: e for e in self._store.log.events_at(
                [r["returned"] for r in records.values() if r["kind"] == "coverage.review" and r.get("returned")])}

            def mark(it: IB.Item) -> str:
                return f"({REPEATED}) " if it.seq in again else ""
            told = [] if HD.withholds(held) else self._told(st, si, worker, aside)
            logins = any(r["kind"] == "login.seen" for r in records.values())
            intel = intel_text(st, self._store.map, si, [(records[it.seq], it.origin, mark(it)) for it in read.items
                                        if it.kind == IB.INTEL],
                               AC.lockout_lines(AC.lockouts(st, self._store.map, si, now), LOCKOUT_MAX) if logins else ())
        notices = {it.kind: mark(it) + _NOTICES[it.kind](held[it.kind]) for it in read.items if it.kind in IB.NOTICES}
        return Shown(read, [{**steers[it.ref - 1], **({REPEATED: True} if it.seq in again else {})}
                            for it in read.items if it.kind == IB.STEER],
                     told,
                     [mark(it) + _feedback(records[it.seq], returned) for it in read.items if it.kind == IB.FEEDBACK],
                     list(notices.values()),
                     intel, again,
                     [records[it.seq] for it in read.items if it.kind == IB.END]
                     + [records[it.seq] for it in read.items if beat and it.kind == IB.STEER
                        and records[it.seq].get("interrupt")])

    def _told(self, st: Mapping, si: str, worker: str | None, aside: bool | None) -> list[Told]:
        """Each untold decision of `si` for session `worker`, worded as the ledger `st` reads it. `aside`: whether the
        session runs the row aside. Called inside the read's pin."""
        history = self._store.projected(GT.HISTORY)
        return [(g["next_step"], at, *GA.telling(st, history, g, outcome=g.get("outcome")))
                for g, at in IB.decisions(st, history, si, worker, aside)]

    def _record(self, si: str, worker: str, read: IB.Read, steers: list[dict], told: Sequence[Told] = ()) -> None:
        """The text that carried `read` reached session `worker`: move its cursor, which ends the gates of the decisions
        `told`. A write that raises or is refused leaves the items to be shown again, marked repeated."""
        self._note_delivery(si, steers, worker)
        key, done = (si, worker), False
        try:
            done = self._apply({"kind": "session.read", "scope_item": si, "worker_id": worker, "upto": read.upto,
                                **({"told": {step: at for step, at, _, _ in told}} if told else {})}) is not None
        finally:
            if not done:
                self._unrecorded.setdefault(key, set()).update(it.seq for it in read.items)
            elif kept := {p for p in self._unrecorded.pop(key, ()) if p > read.upto}:
                self._unrecorded[key] = kept

    def brief(self, si: str, worker: str, *, blocks: bool = False, aside: bool = False) -> Brief:
        """The inbox part of the brief of session `worker` on `si`, whose start is recorded. `blocks` sets the planner's
        steers apart; `aside`: the session runs the row aside, so the decisions of the row's own stage are not its."""
        shown = self._read(si, worker, aside=aside)
        if not shown.read.items and not shown.told:
            return NO_BRIEF
        steers = (steer_blocks if blocks else render_steers)(self._material(si, worker, shown.steers)) if shown.steers else ""
        feedback = R.unmarked("\n".join([FEEDBACK_HEAD, *(f"- {t}" for t in shown.feedback)])) if shown.feedback else ""
        text = "\n\n".join(x for x in (steers, feedback, "\n".join(shown.notices), shown.intel) if x)
        return Brief(text, shown.read, shown.steers, GA.decisions(words for *_, words in shown.told), shown.again,
                     tuple(shown.told))

    def scout(self, si: str) -> Brief:
        """The brief of the scout that maps `si`: the decisions of the row's own stage and the steers no session was
        told. The other items addressed to the row stay its handler's, unread."""
        steers = self.unread(si)
        with self._store.pinned():
            told = ([] if HD.withholds(HD.held(self._store, self._now())) else self._told(self._store.state, si, None, False))
        read = IB.Read([], max((s["at"] for s in steers), default=0))
        return Brief(render_steers(self._material(si, None, steers)) if steers else "", read, steers,
                     GA.decisions(words for *_, words in told), told=tuple(told))

    def brief_sent(self, si: str, worker_id: str, sent: bool, brief: Brief) -> None:
        """Whether the backend took the first prompt of session `worker_id`, whose brief is `brief`. The read is
        recorded even when it held nothing: a session's first read says why it started (`state/inbox.py::cause`)."""
        if sent:
            self._record(si, f"worker:{worker_id}", brief.read, brief.steers, told=brief.told)

    def _claim(self, si: str, beat: bool = False) -> tuple[Shown, str, Callable[[bool], None]] | None:
        """What `si`'s running session reads, the text that carries it, and the settle that records the read once sent.
        None with nothing to read, for a tool result with a command in it, and for the beat with nothing urgent."""
        worker = self._worker(si)
        with self._store.pinned():
            # nothing addressed to a realm or a target interrupts: the beat reads the names of the row's host once a word does
            shown = self._read(si, worker, beat=beat, named=not beat)
            if beat and shown.urgent:
                shown = self._read(si, worker, beat=True)
        ends = any(e["kind"] == "handler.end" for e in shown.urgent)
        if not (shown.read.items or shown.told) or (not shown.urgent if beat else ends):
            return None
        # before the settle: a rendering that raises records nothing
        planner, rest = R.planner_part(steer_blocks(self._material(si, worker, shown.steers)) if shown.steers else "")
        text = "\n".join(x for x in (*(e["reason"] for e in shown.urgent if e["kind"] == "handler.end"), planner,
                                     R.feedback_block("\n".join(shown.feedback)) if shown.feedback else "",
                                     *shown.notices, rest, GA.decisions(words for *_, words in shown.told),
                                     shown.intel) if x)

        def settle(sent: bool) -> None:
            if sent and worker is not None:
                self._record(si, worker, shown.read, shown.steers, shown.told)
        return shown, text, settle

    def decision(self, si: str, worker: str, gate: tuple[str, str]) -> tuple[GT.Standing, str, Callable[[bool], None]] \
            | None:
        """The decision of `gate` (its handler and step) for the call that asked it: its standing, its words, and the
        settle that records it told. None while it is pending or a hold withholds it."""
        if gate[0] != si:
            return None
        hit = next((t for t in self._read(si, worker).told if t[0] == gate[1]), None)
        if hit is None:
            return None
        _, _, form, words = hit
        return form, words, lambda sent: self._record(si, worker, IB.Read([], 0), [], told=(hit,)) if sent else None

    def answered(self, si: str, worker: str) -> set[str]:
        """The draft files, by name, whose `revise` session `worker` on `si` read. Its hand-back answers each of them
        that it names."""
        with self._store.pinned():
            items = IB.read_by(self._store.state, self._store.projected(IB.INBOX), si, worker, IB.FEEDBACK)
            records = self._store.log.events_at([it.seq for it in items])
        return {posixpath.basename(RW.pod_key(e["draft"]) or e["draft"]) for e in records
                if e["kind"] == "finding.review" and e["verdict"] == "revise" and e.get("draft")}

    def poll(self, si: str) -> Callable[[], Claimed | None]:
        """The read of `si`'s running session at a tool result or a nudge, which its reader settles."""
        def read() -> Claimed | None:
            claimed = self._claim(si)
            return None if claimed is None else (claimed[1], claimed[2])
        return read

    def urgent(self, si: str) -> Urgent | None:
        """What the beat does to `si`'s running session, None when its read holds nothing urgent. A command goes before
        a steer, a retirement before a wrap-up."""
        if (claimed := self._claim(si, beat=True)) is None:
            return None
        shown, text, settle = claimed
        ends = sorted((e for e in shown.urgent if e["kind"] == "handler.end"), key=lambda e: e["how"] != "retire")
        first = ends[0] if ends else shown.urgent[-1]
        return Urgent(_HOW[first["how"]] if ends else "steer", str(first["actor"]),
                      str(first["reason"] if ends else first["text"])[:120], text, settle)

    def unread(self, si: str) -> list[dict]:
        """The steers no session of `si` was told that a session of its stage would read, oldest first."""
        with self._store.pinned():
            st = self._store.state
            items = IB.untold(st, self._store, si, SR.marker(st, si))
            steers = st.get("steers") or []
        return [dict(steers[it.ref - 1]) for it in items if it.kind == IB.STEER]

    def pending(self, si: str) -> bool:
        """Whether a steer other than the planner's waits unread for `si`. The planner's neither keeps an exhausted row
        open nor reopens it."""
        return any(s["actor"] != PLANNER for s in self.unread(si))

    def _began_with(self, si: str, worker: str | None) -> frozenset[Open]:
        """The skill material that session `worker` of row `si` began its stage with. None for a session that took the
        stage up from another: its first message has the stage's skill and not its references."""
        start = stage_start(self._store, SR.handler(self._store.state, si))
        if start.get("worker_id") != worker or not (skill := start.get("skill")):
            return frozenset()
        return frozenset((Open(skill), *self._skills.opens(skill, start.get("refs") or ())[0]))

    def _sent(self, si: str, worker: str | None, steers: Sequence[Mapping[str, Any]]) -> Iterator[tuple[list[Open], str]]:
        """Per steer of one read by session `worker`, the material its text carries and why what it names does not
        resolve. A file goes once per read, not once per session: a later steer may send it again on purpose. The
        harness's sends none that the session's stage began with."""
        began = self._began_with(si, worker) if any(s["actor"] == HARNESS for s in steers) else frozenset[Open]()
        seen: set[Open] = set()
        for s in steers:
            try:
                named = self._skills.select(s.get("skill"), s.get("refs") or ())
            except (SkillError, OSError) as e:
                yield [], str(e)
                continue
            new = [o for o in named if o not in seen and not (s["actor"] == HARNESS and o in began)]
            seen.update(new)
            yield new, ""

    def _material(self, si: str, worker: str | None, steers: list[dict]) -> list[dict]:
        """`steers` with the material each carries to session `worker` in its text. One whose material does not resolve
        carries why in its place."""
        out = []
        for s, (opens, why) in zip(steers, self._sent(si, worker, steers), strict=True):
            parts = [s["text"], *([f"{R.UNAVAILABLE}{why}"] if why else [])]
            try:
                for o in opens:
                    parts.append(self._attachment(o))
            except (SkillError, OSError) as e:
                parts.append(f"{R.UNAVAILABLE}{e}")
            out.append({**s, "text": "\n\n".join(parts)} if len(parts) > 1 else s)
        return out

    def _attachment(self, o: Open) -> str:
        """Material `o` as a steer carries it. Material that is no UTF-8 text is named as such in its place."""
        try:
            return R.skill_attachment(o.call, self._skills.read(o))
        except UnicodeDecodeError:
            return f"{R.UNAVAILABLE}{o.call} is no UTF-8 text"

    def _note_delivery(self, si: str, steers: Sequence[Mapping[str, Any]], worker: str) -> None:
        """Log the material that each of `steers` brought `worker`'s session. `scripts/skillmeasure` parses these lines to
        measure whether the material was opened later."""
        for s, (opens, why) in zip(steers, self._sent(si, worker, steers), strict=True):
            if not (opens or why):
                continue
            names = ", ".join([str(s.get("skill") or ""), *(s.get("refs") or ())] if why else [o.call for o in opens])
            self._log(f"  skill attachment delivered: {worker} on {si}: {names} "
                      f"(trigger {s.get('trigger') or 'steer'}) at {utc_stamp()}")
