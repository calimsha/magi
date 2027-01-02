"""The coordinator: a deterministic loop over the ledger that starts workers through the runtime. This module decides
when a pass, a wait and the run end, and holds the run's configuration, its ledger writes and its works in flight.
docs/architecture/run.md follows a run from its start to its documents.

The flows are functions over `Coordinator`, each in the module of its decisions. It runs:
- before the first pass: `startup` (brief, goals, credentials), `preflight`, `seeding.seed`, `endpoints.read`;
- in each pass, in this order: `stages` (planned stages, drains), `tracking` (tracks set aside), `accounts`, `gates`
  with `gate_kinds`, `reviews`, `checklists`, `targets` (map placement), `skill_triggers`, `seeding` (scouts, audit
  surfaces, lead rows), `endpoints`, `driver` (pipelines), `helpers`, `turns` (the planner), `stages.allocate`;
- at the end: `closeout`.

The run ends on its goals, or asks the operator about a standstill, only once a pass over the whole ledger left
nothing to do (`Coordinator._settled`, ADR-0034)."""
from __future__ import annotations

import asyncio
import contextlib
import math
import threading
import time
from collections.abc import Awaitable, Callable, Mapping, Sequence
from dataclasses import dataclass, replace
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from magi.clock import parse_stamp, seconds_since, utc_stamp
from magi.config import defaults as D
from magi.config.schema import HarnessConfigError, no_binding, planner_session, unbound
from magi.engagement import threads as TH
from magi.engagement.layout import RunPhase
from magi.engagement.loader import EngagementError, read_doc, recorded_pair, scope_drifted, sync_ledger
from magi.engagement.profile import scan_in_force, unknown_hosts_in_force
from magi.engagement.settings import Effective, effective_of
from magi.exec import gateway
from magi.exec.ratebucket import rate_bucket
from magi.exec.scope import auto_scopable
from magi.exec.service import ExecService, reaped
from magi.exec.side import in_side
from magi.mcp import datarefresh as DRF
from magi.mcp.worker import DRIVER, GateAnswer, make_aside, make_exec
from magi.pods.manager import PodManager
from magi.runtime import health
from magi.runtime.base import RunnerUnavailable, Usage
from magi.runtime.conform import conform_binding
from magi.runtime.control import WorkerControl
from magi.runtime.ending import Ending, WorkResult
from magi.runtime.prompt import ContentFault, check_content, content_stamp
from magi.runtime.request import SessionRequest
from magi.runtime.worker_run import Runtime
from magi.state import EventStore, Refused, db
from magi.state import changes as CH
from magi.state import facets as FC
from magi.state import gates as GT
from magi.state import goals as GL
from magi.state import helpers as HS
from magi.state import holds as HD
from magi.state import kinds as K
from magi.state import lifecycle as LC
from magi.state import models as M
from magi.state import reactions as RX
from magi.state import receipts as RC
from magi.state import steers as SR
from magi.state import tracks as TR
from magi.state import waits as WT
from magi.state import wakes as W
from magi.state.access import ACCESS
from magi.state.allocation import skipped_words
from magi.state.fold.control import recorded_settings
from magi.state.fold.handlers import NO_PLANNER
from magi.state.fold.map import CVES
from magi.state.modes import MODES, undeclared, withdrawn
from magi.state.runs import WORKING
from magi.state.store import Written
from magi.state.supports import Look
from magi.state.triggers import HARNESS

from . import accounts as AC
from . import admission as AD
from . import checklists as CHK
from . import cracks as CK
from . import directives as DR
from . import driver as DV
from . import endpoints as EP
from . import gate_kinds as GK
from . import gates as G
from . import helpers as H
from . import live_commands as LV
from . import ordering as OR
from . import passes as PS
from . import policy as P
from . import preflight as PF
from . import seeding as SD
from . import setup as SE
from . import skill_triggers as SKT
from . import stages as ST
from . import startup as SU
from . import targets as T
from . import thread as PT
from . import tracking as TK
from . import turns as TU
from .capacity import Capacity
from .closeout import End, closeout, debrief_parked, journal_gateway, stop_before_closeout
from .commands import Commands, Ran
from .driver import CUT_TRIES, RECUT_S
from .inbox import SessionInbox
from .installs import ToolInstaller
from .lock import CoordinatorLock
from .memory import Memory
from .planner import LlmPlanner, NoPlanner, Planner
from .reconcile import PLANNER, REAP, Drain, Effects, Work, cuts, drain_cause, failure, given_up, stands
from .reviews import Reviews
from .telemetry import Telemetry

Log = Callable[[str], None]
# how long a stop, the window's close or the run's end leaves what is in flight before it is cut
DRAIN_S = 300.0
RUNNER_DOWN_PAUSE_S = 600.0   # a runner down this long, while the run can only wait for it, ends the run `paused`
RECONCILE_S = 300.0           # the passes over the whole ledger read every row again within this, changed or not
SLICED = 5                    # the slices of such a pass come to the last row within this part of `RECONCILE_S`
MORE_ROWS = "and {n} more rows"     # what a standstill's reasons say of the rows past their bound (`run.idle`)
# a stage's end alone leaves a facet stalled; the rest says which facets it named and what was recorded on them
STALLS = PS.Declared(frozenset({"handler.return"}),
                     aside=dict.fromkeys(("handlers", "coverage", "attempts", "dead_ends", "findings", "hosts", "helpers", "host_addresses", "scope",
                                          "facet.stall", *FC.STAGE_KINDS), "what the stage that ended named and left"))
QUIET = PS.Declared(frozenset(K.KINDS))       # any event may move the planner's fingerprint, or its newest turn
# what can meet a condition of a dead end (`state/waits.py`)
MEETINGS = PS.Declared(WT.MOVED_BY, aside={**dict.fromkeys((ACCESS, "cred_approvals"), "a use of a credential, which gives no right"),
                                           "accounts": "a lease of an account, which gives none"})
# what makes a reaction due (`state/reactions.py`), and the terms a counted host is added to scope under
REACTIONS = PS.Declared(frozenset({"coverage", db.GATES, "cred_approvals", "dead_ends", "accounts", "helpers", "findings",
                                   "attempts", "scope", "scope_rules", "scope_counted", "hosts", "host_addresses", CVES}),
                        inputs=lambda c: unknown_hosts_in_force(c.eng, c.owner))


def execute_live(c: Coordinator, cmd: dict[str, Any]) -> Ran:
    """Run one named ask (`budget`) on the worker's running session and say what it came to. One bound to another
    session than the running one lapses."""
    kind, target = str(cmd.get("cmd")), str(cmd.get("target") or "")
    lc, si = LV.COMMANDS[kind], LV.scope_item(target)

    def no(outcome: M.ActOutcome, reason: M.ReceiptReason, why: str) -> Ran:
        c.log(f"  operator: /{kind} {target}: {why}")
        return outcome, reason, why

    key = target if target in c.controls else f"handler:{si}"
    ctl = c.controls.get(key)
    if ctl is None or ctl.done:
        return no("refused", "no-session", "no running session")
    if "spawn" in cmd and ctl.spawn != cmd["spawn"]:
        return no("lapsed", "session-ended", "the session it was taken for is not the one this run holds")
    if why := lc.live_refusal(cmd):
        return no("refused", "row-refuses", why)
    assert lc.act is not None, f"/{kind} is a request for its event, not a named ask"
    taken, what = lc.act(ctl, cmd)
    if not taken:
        return no("lapsed", "session-ended", "the worker already ended")
    line = f"/{kind} {key}: {what}"
    c.log(f"  operator: {line}")
    c.journal("operator", line)
    return "applied", None, ""


@dataclass(frozen=True)
class _Whole:
    """A pass over the whole ledger: the head it started `at`, when it `ran` (monotonic time), the `fault` that kept it
    from deciding for every unit, and what its placement `left`. `sliced`: the rows whose checklists the ticks after it read
    in slices, `read` of them so far; None where the pass read them all itself."""
    at: CH.Cursor
    ran: float
    fault: str | None = None
    left: T.Left = T.Left()  # noqa: RUF009 - frozen
    sliced: Sequence[str] | None = None
    read: int = 0

    def due(self) -> int:
        """How many of `sliced` are to be read by now, at an even pace."""
        rows, span, gone = len(self.sliced or ()), RECONCILE_S / SLICED, time.monotonic() - self.ran
        return rows if gone >= span else math.ceil(rows * gone / span)

    def over(self) -> bool:
        """Whether the next pass over the whole ledger begins: in time for its slices to come within `RECONCILE_S` seconds to
        a row added just after this one took its rows."""
        return time.monotonic() - self.ran >= RECONCILE_S * (1 - 1 / SLICED)


class Coordinator:
    def __init__(self, eng_dir: Path, runtime: Runtime, *, log: Log = print, max_spawns: int | None = None,
                 row: str | None = None, wait_for_operator: bool = True, poll_seconds: float = 2.0,
                 planner: Planner | None = None,
                 beat_seconds: float = 3.0, clock: Callable[[], datetime] | None = None,
                 installer: Callable[[], ToolInstaller] | None = None,
                 heal_probe: Callable[[str], Awaitable[bool]] | None = None):
        """The refusals that need no ledger come before the lock is taken. The lock is taken before the ledger opens,
        and held until `run` ends, `close` is called or the construction fails."""
        self.eng_dir = Path(eng_dir)
        self.rt = runtime
        if why := no_binding(runtime.cfg):
            raise ValueError(why)
        self._doc = read_doc(self.eng_dir)                 # engagement.yaml as parsed when `settings` were read from it
        self.settings: Effective = effective_of(self.eng_dir, self._doc, runtime.cfg, recorded_pair(self.eng_dir))
        self.cfg = self.settings.cfg                      # harness.yaml + this engagement's role overrides
        self.max_spawns = max_spawns
        self.row = row                                    # the one row the run works (`admission.bound`); None: every row
        self._wait_requested = wait_for_operator          # `magi run --no-wait` clears it
        self.poll = poll_seconds
        self.beat = beat_seconds                          # heartbeat and coordinator.cmd poll interval
        self.planner: Planner = planner or NoPlanner()
        self.eng, self.work, self.owner = self.settings.eng, self.settings.work, self.settings.owner
        if why := self.settings.refusal():
            raise ValueError(why)
        check_content(Path(runtime.content_dir))         # ContentFault: a run starts no session on content that does not read
        self.content_stamp = content_stamp(Path(runtime.content_dir))    # the content files as last checked (`_watch_content`)
        self._lock = CoordinatorLock(self.eng_dir)
        self._settings_error: str | None = None            # why engagement.yaml was last not applied (logged once)
        self._harness_reloaded = False                     # a harness.yaml reload not yet applied to self.cfg (`_admits`)
        self.gate_state = GK.GateState(installer=installer)   # the gate flow's run state; `installer`: the host agent's client
        self.target_state = T.TargetState()               # the map-placement flow's run state
        self.ranking = ST.Ranking(self.work.order.facets)   # allocation's ranking, kept while only observations land
        self.checklist_scan = CHK.ChecklistState()         # the declarations in force the checklist scan last read
        self.steps = PS.Steps(self)                        # the pass's read of the ledger and what each declared step is owed
        self._whole: _Whole | None = None                  # the last pass over the whole ledger (`reconcile`)
        self._ticked = 0.0                                 # when the last tick's placement step ran (`place_tick`)
        self._failing: float | None = None                 # since when the whole passes a run's end asked for raised (`_settled`)
        self._loop: asyncio.AbstractEventLoop | None = None   # the running loop: a worker thread's map hook calls into it
        self._drain: Drain | None = None                   # the run's end in flight: it drains, answering nothing
        # the coordinator's clock: the RoE window's, the planner's rest's, a failed review's backoff's
        self.now: Callable[[], datetime] = clock or (lambda: datetime.now(UTC))
        self.began = utc_stamp()                           # no wait for the planner's reading counts from before it
        self._roe_paused = ""                              # the RoE hold's pause as journaled, said once per hold
        # the time the gateway's record is read up to (`ask_refused`): an hour covers what a run cut short left unasked
        self._refusals_read = time.time() - 3600
        self.drain_told: set[tuple[str, ...]] = set()      # a row a running job keeps on a drain, told once a run
        self.looked = ((0, 0, False), 0.0)                 # what the last look at the pod followed (`stages.pod_at`), and when it began
        self.looked_from = 0                               # the ledger's position as the last look that told anything began, 0: none yet
        self.pod_container = PodManager.container_for(self.eng)
        self.pod_as_created = self.eng.pod                 # the container's ports are those it was created with
        # a failed binding's heal probe (`health.HEAL_FACETS` through the runtime): a real model call
        self._heal_probe: Callable[[str], Awaitable[bool]] = heal_probe or self._conform_probe
        self._unread: int | None = None                    # the ledger's last position as a turn ended that left no record
        self._planner_fault: str | None = None             # why this run starts no further planner turn (said once)
        self._said_seen: TH.Stamp | None = None            # the thread's stamp when `answer_operator` last found none
        self._phase = "starting"                           # the heartbeat's status: starting until the first pass
        self.posts = PT.Posts(self.eng_dir, lambda g: G.waits(self, g))    # the planner's thread, kept caught up

        self._lock.acquire()                              # a live coordinator owns this ledger: fail before anything touches it
        try:
            self.store = EventStore(self.eng_dir)
            self.grant = self.store.grant()                # the pass's grant: held with the lock, voided as it is released
            self.at = self.store.head()                    # the head the pass decides at (`gates.process_gates`)
            # collaborators, each owning its state; the flow modules use them directly
            self.telemetry = Telemetry(self.eng_dir, log, planner_name=type(self.planner).__name__,
                                       redact_secrets=self.owner.secret_gate)
            self.commands = Commands(self.eng_dir, self.store, self.telemetry.log)
            self.run_id = self._lock.run                   # this run, as the commands bound to it name it
            client = getattr(self.rt, "client", None)
            self.capacity = Capacity(self.cfg, self.telemetry.log,
                                     read_conform=lambda: health.read_for_selection(client, self.rt.cfg),
                                     save_cooling=None if client is None else
                                     (lambda items: health.record_cooling(client, self.rt.cfg, items)))
            self.effects = Effects(self.capacity, self.telemetry.log, lambda: self.store.head()[1])
            if isinstance(self.planner, LlmPlanner):
                self.planner.capacity = self.capacity                  # the engagement's planner chain over this run's capacity
                self.planner.say = self.apply                          # takes the hops of the intake's walk
                self.planner.log = self.telemetry.log                  # the planner's lines are coordinator.log's
                self.planner.on_event = self.telemetry.sink("planner")
                self.planner.admit = lambda: self.rt.cfg if self._admits else None     # the guard (`turns.turn`)
                self.planner.stopping = self.operator_stopped     # read before each pick and as its sessions launch
            self.memory = Memory(self.store, self.decide, self.telemetry.log)
            # the handler sessions' inbox reads and their cursors (`coordinator/inbox.py`)
            self.inbox = SessionInbox(self.store, self.apply, self.telemetry.log, self.rt.skills, self.now)
            self.reviews = Reviews(self)
            self.log = self.telemetry.log
            SU.check_row(self)
            SU.rehydrate(self)
            for why in self.settings.ignored:
                self.log(f"  {why}")
            self._record_planner(self.cfg)
            if self._sync_settings(self.settings):
                self._receipt_settings()
        except BaseException:
            self._lock.release()
            raise

    def close(self) -> None:
        """Release the engagement lock of a coordinator that will not run (run() releases its own when it ends)."""
        self.store.revoke()
        self._lock.release()

    # ---------------------------------------------------------------- the flow modules' interface

    @property
    def running(self) -> Mapping[str, asyncio.Task]:
        """The handler tasks by scope item, each until it is settled (`Effects.running`)."""
        return self.effects.running

    @property
    def workers(self) -> dict[str, asyncio.Task]:
        """Every worker task in flight by its worker key (`Effects.workers`)."""
        return self.effects.workers

    @property
    def reviewing(self) -> Mapping[str, asyncio.Task]:
        """The review tasks by scope item (`Effects.reviewing`): a row has one at most, beside its handler or none."""
        return self.effects.reviewing

    @property
    def controls(self) -> dict[str, WorkerControl]:
        """The WorkerControl of each running session by worker key (`Effects.controls`)."""
        return self.effects.controls

    def notify(self) -> str | None:
        """Record the wrap-up notices that are due, once per hold: the closed rules-of-engagement window, the goals met.
        Returns since when the window's notice stands, None while testing is allowed or when it was recorded now."""
        st, now = self.store.state, self.now()
        roe, settles = HD.window(st, now), GL.phase(st) == GL.SETTLING
        if roe is None and not settles:
            return None
        told, new = {e["about"]: e for e in self.store.log.tail(0, ("notice",))}, []
        if settles and ((e := told.get(HD.GOALS)) is None or e["seq"] < self.store.log.last_position(GL.KINDS)):
            new.append({"kind": "notice", "about": HD.GOALS})
        closed = told.get(HD.WINDOW) if roe is not None else None
        if roe is not None and (closed is None or not HD.stood(
                self.store.log.tail(0, ("setting.set",)), closed["seq"], parse_stamp(closed["ts"]) or now, now)):
            new.append({"kind": "notice", "about": HD.WINDOW})
            closed = None
        if new:
            self.apply_many(new)
        return closed["ts"] if closed is not None else None

    @property
    def wait_for_operator(self) -> bool:
        """Whether the run waits at a gate that only the operator can answer. Else it ends paused there. Read live,
        since the mode can change."""
        return self._wait_requested and not MODES[self.eng.mode].unattended

    def heartbeat(self, status: str = "running") -> None:
        """Write the run's state for the surfaces, all it says of the ledger read at one head."""
        with self.store.pinned():
            hold = self.roe_hold()
            notices = (([f"RoE hold: {hold.why}"] if hold else []) + self.capacity.conform_notices()
                       + self.capacity.cooling_notices()
                       + (self.planner.notices(self.capacity.cfg) if isinstance(self.planner, LlmPlanner) else []))
            phase, why = self._phase_now()
            self.telemetry.heartbeat(status, **self.effects.snapshot(),
                                     helpers=[b["id"] for b in HS.running(self.store.state)],
                                     wait_for_operator=self.wait_for_operator,
                                     spawns_this_run=self.memory.spawns,
                                     resumes_this_run=self.memory.resumes, max_spawns=self.max_spawns,
                                     notices=notices, answers=self.answers, phase=phase, phase_why=why,
                                     run=self.run_id, settings_kept=self._settings_error,
                                     awaiting=ST.awaiting(self), starts=ST.running_starts(self),
                                     **self.capacity.snapshot())

    def _phase_now(self) -> tuple[GL.Phase | RunPhase, str | None]:
        """The heartbeat's phase and why the run entered it. The start, the drain and close-out come before the phase
        that the ledger gives."""
        if self._phase == "starting":
            return "starting", None
        if self._drain is not None:
            return ("closing" if self._drain.closing else "draining"), self._drain.end.why
        st = self.store.state
        phase = GL.phase(st)
        if phase == GL.FINISHING:
            return phase, "finish"
        if phase == GL.SETTLING:
            return phase, "goals met: " + ", ".join(g["id"] for g in GL.deciding(st))
        return phase, None

    def poll_commands(self) -> None:
        """Admit the operator's requests, cut what the ledger and the clock no longer let run, interrupt the sessions
        with an unread urgent record, and answer the operator's messages."""
        self.commands.poll(run=self.run_id, execute=lambda cmd: execute_live(self, cmd),
                           decision=lambda g, ev: GK.decision(self, g, ev), grant=self.grant)
        self.effects.stop(cuts(self.store, self.effects.works, self.notify(), self._grace, self._drain))
        LV.interrupt_sessions(self)
        self.answer_operator()

    @property
    def _grace(self) -> float:
        """How long what is in flight has to end by itself once the run holds or ends, in seconds."""
        return DRAIN_S

    def operator_stopped(self) -> bool:
        """Whether a stop stands in the ledger, by the operator's word or because content does not read: no further
        session starts and the run does not close out."""
        return GL.stop(self.store.state) is not None

    def spawns_spent(self) -> bool:
        """Whether the run began as many stages and fresh handler sessions as `magi run --max-spawns` allows."""
        return self.max_spawns is not None and self.memory.spawns >= self.max_spawns

    def content_fault(self, why: str) -> None:
        """Stop the run because a content file does not read; `why` names the file and the line. No row and no binding
        is charged."""
        if self.operator_stopped():
            return
        self.log(f"!! CONTENT INVALID — stopping the run: {why}")
        # a write of its own: the secret gate may refuse the journal entry, which quotes the file
        self.apply({"kind": "run.stop", "why": "content"})
        self.journal("run", f"stopped: {why} — correct the file, then start the run again")

    def _watch_content(self) -> None:
        """Check the content again once a file of it changed, so that a fault stops the run before a session meets
        it."""
        stamp = content_stamp(Path(self.rt.content_dir))
        if stamp == self.content_stamp:
            return
        self.content_stamp = stamp                         # an input of the two scans: each reads every row next
        try:
            check_content(Path(self.rt.content_dir))
        except ContentFault as e:
            self.content_fault(str(e))

    def unavailable(self, r: WorkResult) -> None:
        """Record session `r` when the infrastructure ended it or kept it from opening: content that does not read stops
        the run, a lost runner is journaled. Nothing is charged to the target."""
        if r.status is Ending.UNAVAILABLE and r.cause == "harness":
            self.content_fault(r.error or "content invalid")
        elif r.status is Ending.UNAVAILABLE and r.binding:
            self.journal("infra", f"runner unavailable under {r.binding}: {(r.error or '')[:200]} — its bindings cool, "
                                  "retried later (no worker error counted)")

    def _runner_down_too_long(self) -> bool:
        """Whether a runner is down past `RUNNER_DOWN_PAUSE_S` and the run can only wait for it: no session runs on
        another runner, no pipeline run goes and no gate is awaited."""
        if G.awaited(self) or DV.driving(self):
            return False
        late = self.capacity.stalled_runners(RUNNER_DOWN_PAUSE_S)
        if not late:
            return False
        what = "; ".join(f"{r['runner']} ({', '.join(r['bindings'])}) down since {r['since']}: {r['error']}" for r in late)
        self.log(f"!! RUNNER DOWN for over {RUNNER_DOWN_PAUSE_S:.0f}s — pausing the run: {what}")
        self.journal("run", f"paused: runner down for over {RUNNER_DOWN_PAUSE_S:.0f}s ({what}); restore the runner, then start the run "
                            "again")
        return True

    def exec(self):
        return make_exec(self.store, self.pod_container, soft_limit=float(self.cfg["exec"]["soft_limit_seconds"]), client=self.rt.client,
                         scan=lambda: scan_in_force(self.eng, self.owner), gateway=self.eng.pod.gateway)

    def aside(self) -> ExecService | None:
        """The side container's exec service (`exec/side.py`); None for a kind of work that has none."""
        return make_aside(self.store, self.work.contact, self.eng.slug, soft_limit=float(self.cfg["exec"]["soft_limit_seconds"]),
                          client=self.rt.client)

    def gate_answer(self, si: str, gate: tuple[str, str], worker: str) -> GateAnswer | None:
        """The answer to gate `gate`, which a call of worker `worker`'s session on row `si` opened or found
        asking (`gates.answer`). Called from the call's thread."""
        return G.answer(self, si, gate, worker)

    def pass_due(self) -> None:
        """End the tick's wait, so that the next pass comes at once and acts on what a worker's call recorded. Callable
        from any thread."""
        loop = self._loop
        if loop is None:
            return
        with contextlib.suppress(RuntimeError):            # the loop closed: the wait runs out
            loop.call_soon_threadsafe(self.effects.nudge)

    def place_map(self, *, whole: bool = False) -> tuple[str | None, T.Left]:
        """Place the map, then scan the skill triggers, which read what just arrived. Returns why a step failed, None
        when none did, and what the placement left. The next pass retries a failed step."""
        left = T.Left()

        def place() -> None:
            nonlocal left
            left = T.place_mapped(self)
        faults = (self._attempt("map placement", place),
                  self._attempt("skill trigger pass", lambda: SKT.scan(self)),
                  self.scan_checklists() if whole else None)
        return "; ".join(why for why in faults if why) or None, left

    def _settle(self) -> None:
        """Scan the checklists, then close the settled rows: a row takes its declared facets before its verdict closes
        it."""
        self.scan_checklists()
        ST.close_settled(self)

    def scan_checklists(self) -> str | None:
        return self._attempt("checklist scan", lambda: CHK.scan(self))

    def _attempt(self, what: str, run: Callable[[], object]) -> str | None:
        try:
            run()
        except Exception as e:  # noqa: BLE001 - what a pass did not decide, the next pass decides
            why = f"{what} failed ({type(e).__name__}: {e})"
            self.log(f"  {why}; the next pass retries")
            return why
        return None

    def place_tick(self) -> None:
        """A tick's placement step: over the whole ledger at the run's first tick, and again so that each row is read every
        `RECONCILE_S` seconds. The checklist scan of a later one goes in slices, unless the ticks come too seldom for them."""
        whole, before, self._ticked = self._whole, self._ticked, time.monotonic()
        if whole is None or whole.over():
            self.reconcile(sliced=whole is not None and self._ticked - before < RECONCILE_S / SLICED)
        else:
            self.place_map()
        self._read_slice()

    def reconcile(self, *, sliced: bool = False) -> None:
        """The pass over the whole ledger (ADR-0034): each declared step reads all of it when it runs next, `sliced` the
        checklist scan by the slices of the ticks (`_read_slice`). What it makes although nothing had moved is what the
        passes over the changes missed, and is logged."""
        quiet = self.steps.quiet(T.PLACEMENT), self.steps.quiet(SKT.SCAN), not sliced and self.steps.quiet(CHK.SCAN)
        self.steps.whole(but=(CHK.SCAN,) if sliced else ())
        at = self.store.head()
        rows = tuple(r["scope_item"] for r in self.store.state["coverage"]) if sliced else None
        fault, left = self.place_map(whole=not sliced)
        self._whole = _Whole(at, time.monotonic(), fault, left, rows)
        if any(quiet):
            self._said_missed(at, *quiet)

    def _read_slice(self) -> None:
        """Have the checklist scan read the next rows of a sliced pass, as many as keep an even pace. The scan is owed them
        until it read them, so a slice that failed is read again at the next pass."""
        whole = self._whole
        if whole is not None and whole.sliced and (due := whole.due()) > whole.read:
            quiet, at = self.steps.quiet(CHK.SCAN), self.store.head()
            self.steps.again(CHK.SCAN, whole.sliced[whole.read:due])
            self._whole = replace(whole, read=due)
            self.scan_checklists()
            if quiet:
                self._said_missed(at, placed=False, scanned=False, stepped=True)

    def _said_missed(self, at: CH.Cursor, placed: bool, scanned: bool, stepped: bool) -> None:
        """Log what the whole pass begun at head `at` recorded, for the steps that were to find nothing: the placement
        (`placed`), the skill-trigger scan (`scanned`) and the checklist scan after them (`stepped`)."""
        made: list[str] = []
        attached: list[str] = []
        steps: list[str] = []
        total = 0
        for e in self.store.log.tail(at[1], None):
            if e["kind"] in CHK.RECORDS or e["kind"] == "steer" and str(e.get("trigger")).startswith(CHK.OPENED):
                steps.append(f"{e['kind']} on {e['scope_item']}")
                continue
            total += 1
            if e["kind"] == "steer" and e["actor"] == HARNESS:
                attached.append(f"{e['scope_item']} ({e.get('trigger')})")
            elif e["actor"] != "coordinator":
                continue
            elif e["kind"] == "steer":
                made.append(f"a steer to {e['scope_item']}")
            elif e["kind"] in ("coverage.seed", "coverage.set"):
                made.extend(f"target {x}" for x in e.get("items") or (e["scope_item"],))
            elif e["kind"] == "gate.open" and e.get("gate_kind") == GK.NEW_HOST.policy:
                made.append(f"a new-host gate for {e.get('host')}")
        scanned = scanned and len(attached) == total       # else a steer may be owed to a record of this pass
        for units, what in ((made if placed else (), "the map placement"),
                            (attached if scanned else (), "the skill-trigger scan"),
                            (dict.fromkeys(steps) if stepped and not total else (), "the checklist scan")):
            if units:
                self.telemetry.log_once(f"  reconcile: {what} over the whole ledger made what its passes over the "
                                        f"changes had left: {', '.join(units)}")

    # ---------------------------------------------------------------- config

    def refresh_cfg(self) -> None:
        """Reload harness.yaml and engagement.yaml, then check the content."""
        self._read_harness()
        self.reload_engagement()
        self._watch_content()

    def refresh_harness(self) -> None:
        """Reload harness.yaml alone, applied over the engagement.yaml last applied."""
        self._read_harness()
        self._harness_alone()

    def _read_harness(self) -> None:
        """Read harness.yaml if it changed. A reload waits in `_harness_reloaded` until it is applied, and a rejected
        one keeps the previous configuration."""
        self._harness_reloaded |= bool(hasattr(self.rt, "reload_if_changed") and self.rt.reload_if_changed())
        if err := self.rt.take_config_error():
            self.log(f"  harness.yaml REJECTED, previous config kept: {err}")

    def reload_engagement(self) -> None:
        """Read engagement.yaml, record its settings and scope in the ledger, then make them the run's. A file that does
        not validate, could not run or is refused by the ledger leaves the previous settings and scope in force."""
        try:
            doc = read_doc(self.eng_dir)
            eff = effective_of(self.eng_dir, doc, self.rt.cfg, self.eng.pair)
            if why := eff.refusal():
                raise EngagementError(why)
        except (EngagementError, HarnessConfigError, OSError) as e:
            if str(e) != self._settings_error:
                self._settings_error = str(e)
                self.log(f"  engagement.yaml not applied, previous settings kept: {e}")
            self._harness_alone()
            return
        if not self._sync_settings(eff):
            return
        self._settings_error = None
        self._doc = doc
        self._apply_settings(eff)
        self._receipt_settings()

    def _receipt_settings(self) -> None:
        """Receipt the settings and scope recorded so far as applied, once per position."""
        at, applied = self.store.log.receipted(RC.SETTING_KINDS, "settings")
        if at > applied:
            with contextlib.suppress(Refused):
                self.store.apply(RC.receipt(at, of="settings"), grant=self.grant)

    def _harness_alone(self) -> None:
        """Apply a waiting harness.yaml reload over the engagement.yaml last applied, settings and scope untouched. One
        the run could not go on with stays unapplied, and the planner's turns wait for it (`_admits`)."""
        if not self._harness_reloaded:
            return
        try:
            eff = effective_of(self.eng_dir, self._doc, self.rt.cfg, self.eng.pair)
            if why := eff.refusal():
                raise EngagementError(why)
        except (EngagementError, HarnessConfigError, OSError) as e:
            self.telemetry.log_once(f"  harness.yaml reload not applied, previous config kept: {e}")
            return
        self._take_cfg(eff, "harness.yaml, over the engagement.yaml last applied")

    def _apply_settings(self, eff: Effective) -> None:
        old = self.settings
        if eff.eng.roe != self.eng.roe:
            self.log("  rules of engagement reloaded (engagement.yaml roe)")
        rate_bucket(self.eng_dir, eff.eng.roe.rate_limit_rps)        # every holder of the bucket draws at this rate
        if eff.mode != self.eng.mode:
            self.log(f"  mode {self.eng.mode} → {eff.mode} ({eff.get('mode').origin})")
        if eff.eng.scope != self.eng.scope:
            self.log("  scope reloaded (engagement.yaml scope)")
        self.eng = eff.eng
        self.settings = eff
        if self._harness_reloaded or eff.eng.roles != old.eng.roles:
            self._take_cfg(eff, "harness.yaml / engagement roles")

    def _take_cfg(self, eff: Effective, source: str) -> None:
        """Make `eff`'s configuration the run's, and log the overrides it ignores and its `source`."""
        self._record_planner(eff.cfg)
        self._harness_reloaded = False
        self.cfg = eff.cfg
        self.capacity.refresh_cfg(self.cfg)
        for why in eff.ignored:
            self.log(f"  {why}")
        self.log(f"  config reloaded ({source})")

    def _sync_settings(self, eff: Effective) -> bool:
        """Record the settings and scope the ledger does not hold yet, before the run applies them: a running session
        reads them from the ledger at its next call. False when the ledger refused them."""
        with self.store.pinned():
            st, recorded = self.store.state, recorded_settings(self.store)
        if not eff.drift(st, recorded) and not scope_drifted(eff.eng, st):
            return True
        try:
            for dl in sync_ledger(self.eng_dir, self.store, cfg=self.rt.cfg):
                self.log(f"  ledger: {dl}")
        except (Refused, EngagementError, ValueError, OSError) as e:
            why = f"the ledger refused the settings and scope: {e}"
            if why != self._settings_error:
                self._settings_error = why
                self.log(f"  settings and scope not recorded in the ledger, previous ones kept: {e}")
            return False
        return True

    # ---------------------------------------------------------------- ledger

    def apply(self, ev: dict | M.Journal, *, wait: bool = True) -> str | None:
        """Write one event and return its delta, None when the store refused it; either is logged. With `wait` False a
        write that another writer holds up raises at once."""
        got = self.apply_many([ev], wait=wait)
        return None if got is None else got[0]

    def apply_many(self, evs: Sequence[dict | M.Journal], *, reraise: tuple[type[Refused], ...] = (),
                   wait: bool = True) -> list[str] | None:
        """`apply` for events that stand or fall together. A refusal of a `reraise` type is raised, unlogged."""
        try:
            done = self.store.apply_many(evs, wait=wait, grant=self.grant)
            deltas = done.deltas
            if done.at is not None and done.positions and done.positions[0] == self.at[1] + 1:
                self.at = done.at                     # nothing but this write since the pass's head (`decide`)
        except Refused as e:
            if isinstance(e, reraise):
                raise
            kinds = dict.fromkeys(str(ev.get("kind")) if isinstance(ev, dict) else ev.kind for ev in evs)
            self.log(f"  ledger REFUSED {', '.join(kinds)}: {e}")
            return None
        for d in deltas:
            self.log(f"  ledger: {d}")
        return deltas

    def decide(self, evs: Sequence[dict | M.Journal], at: CH.Cursor | None = None) -> Written | None:
        """Write one decision at the head it was taken at (`at`, by default the pass's). When a record since touched one
        of its rows it comes back unapplied, and the next pass decides again. None when the store refused it."""
        try:
            done = self.store.apply_decided([list(evs)], self.at if at is None else at, grant=self.grant)
        except Refused as e:
            kinds = dict.fromkeys(str(ev.get("kind")) if isinstance(ev, dict) else ev.kind for ev in evs)
            self.log(f"  ledger REFUSED {', '.join(kinds)}: {e}")
            return None
        if done.at is not None and (at is None or at == self.at):
            self.at = done.at
        for d in done.deltas:
            self.log(f"  ledger: {d}")
        if done.returned:
            self.log(f"  {', '.join(dict.fromkeys(ev.kind for ev in done.returned))} on "
                     f"{getattr(done.returned[0], 'scope_item', None)}: a record since the pass read it touched it — "
                     "decided again at the next pass")
        return done

    def react(self) -> None:
        """Make the records that are due, each a decision of its own: the meetings of conditions that the ledger shows
        (`state/waits.py`), then what follows from the snapshot (`state/reactions.py`), where a dead end just met reopens its
        row. One that is returned or refused is due again at the next pass."""
        def read(lent: PS.Read, _moved: CH.Changes) -> list[dict[str, Any]]:
            policy, gone = unknown_hosts_in_force(self.eng, self.owner), withdrawn(lent.store.log)
            return [*RX.due(lent.st, lent.mp, lent.store.projected(CVES)),
                    *RX.scopes(lent.st, lambda h: undeclared(policy, h, gone, lab_host=auto_scopable(h)) == "add")]

        def act(due: list[dict[str, Any]]) -> bool:
            made = [self.decide([ev]) for ev in due]
            return all(done is not None and not done.returned for done in made)
        if not self.steps.still(MEETINGS, REACTIONS):
            self.steps.run(MEETINGS, lambda lent, moved: WT.due(lent.st, lent.mp, moved, lent.log), act)
            self.steps.run(REACTIONS, read, act)

    def ask_refused(self) -> None:
        """Open the `scope` gates due for what the gateway refused since the last pass, under the unknown-host policy
        `gate` alone."""
        # the last seconds are the next pass's: the gateway may still be writing them
        since, self._refusals_read = self._refusals_read, time.time() - gateway.NOTED_S
        if unknown_hosts_in_force(self.eng, self.owner) != "gate":
            return
        if refused := gateway.refusals(self.eng_dir, since, self._refusals_read):
            with self.store.pinned():
                asked = {g.get("host") for g in self.store.projected(GT.HISTORY).opened_as("scope")}
                due = RX.refusals(self.store.state, refused, asked)
            for ev in due:
                self.apply(ev)

    def journal(self, category: M.JournalCategory, text: str, *, scope_item: str | None = None) -> None:
        self.apply(M.Journal(category=category, scope_item=scope_item or None, text=text))

    # ---------------------------------------------------------------- worker plumbing

    async def run_worker(self, request: SessionRequest, binding: str, *, reserved: bool = False,
                         note: str | None = None, asker: HD.Asker | None = None) -> WorkResult:
        """Run one worker session, which holds its binding's slot for its whole life (`reserved`: its work counted it).
        A start no longer admitted, a lost runner and unreadable content come back as the result's status."""
        role, handler = request.role, request.handler
        if (no := AD.launching(self, asker)) is not None:
            return WorkResult("", role, binding, "", Ending.NOT_STARTED, None, Usage(), 0,
                              error=f"{no}: no session starts")
        if reserved:
            self.effects.take_slot()
        else:
            self.capacity.reserve(binding)
        try:
            with self.effects.control(note) as ctl:
                if handler is not None:
                    ctl.spawned(handler.spawn)
                r = await self.rt.run_worker(self.eng_dir, request, binding, control=ctl, pass_due=self.pass_due,
                                             stopping=self.operator_stopped)
        except (RunnerUnavailable, ContentFault) as e:
            r = failure(handler.worker_id if handler is not None else "", role, binding, e)
        finally:
            self.capacity.release(binding)
        if r.status is not Ending.UNAVAILABLE:
            self.capacity.runner_up(binding)
        elif r.cause == "runner":
            self.capacity.runner_failed(binding, r.error or str(r.status))
        self.capacity.provider_failed(binding, r.status, r.error)
        return r

    async def _conform_probe(self, binding: str) -> bool:
        """The heal probe through the runtime: `health.HEAL_FACETS` of `conform`, all passed."""
        return (await conform_binding(self.rt, binding, facets=health.HEAL_FACETS)).ok

    def _heal(self) -> None:
        """Start the heal probe of each failed binding that a pick needed, once its wait is over."""
        for b in self.capacity.heal_wanted():
            if self.operator_stopped():
                return
            self.effects.start(Work(f"heal:{b}", lambda b=b: self._probe(b), slot=b,
                                    settle=lambda work, b=b: self._probed(b, work)))

    async def _probe(self, binding: str) -> bool:
        """One heal probe of `binding`: whether it passed."""
        self.log(f"  heal probe: {binding} ({', '.join(health.HEAL_FACETS)}) — its failed conform waited out its "
                 "cool-down")
        try:
            return await self._heal_probe(binding)
        except Exception as e:  # noqa: BLE001 - a probe that raises failed
            self.log(f"  heal probe: {binding} raised {type(e).__name__}: {str(e)[:160]}")
            return False

    def _probed(self, binding: str, work: Work) -> None:
        """Give the ended heal probe's outcome to binding selection and save it on the runner. The binding counts as
        probing until the save is done. A cancelled probe has no outcome."""
        if work.task.cancelled():
            return self.capacity.probe_ended(binding)
        ok, client, cfg = work.task.result(), getattr(self.rt, "client", None), self.rt.cfg
        self.log(f"  heal probe: {binding} {self.capacity.healed(binding, ok)}")

        def saved(errors: list[str]) -> None:
            self.capacity.probe_ended(binding)
            for line in errors:
                self.log(f"  heal probe: {line}")
        if client is None:
            return saved([])
        self.effects.background(lambda: health.record_conform(client, cfg, [health.ProbeResult(binding, ok)]),
                                name=f"heal:{binding}", then=saved)

    @property
    def _session_on(self) -> bool:
        """Whether this run runs the planner's session: `coordinator.planner_session` on in the settings in force
        (`refresh_cfg`), and a planner that has one."""
        return planner_session(self.cfg) != "off" and not isinstance(self.planner, NoPlanner)

    @property
    def planner_on(self) -> bool:
        """Whether the planner's session takes turns: it is on, its role names a binding, no turn of it failed and no
        stop was read. Nothing waits for the planner's reading while it does not."""
        return (self._session_on and not unbound(self.cfg, ("planner",)) and not self._planner_fault
                and not self.operator_stopped())

    def _record_planner(self, cfg: dict) -> None:
        """Record the planner's session as `cfg` has it, before the run takes `cfg`: whether a planner directs, and
        since when, is read from that record alone."""
        if self.row is not None:                 # what the planner asked of the other rows stands
            return
        value = "off" if isinstance(self.planner, NoPlanner) else planner_session(cfg)
        if value != recorded_settings(self.store).get(SR.PLANNER_SESSION, SR.DIRECT):
            self.apply({"kind": "setting.set", "key": SR.PLANNER_SESSION, "value": value, "origin": "harness",
                        "source": "harness.yaml"})

    @property
    def _admits(self) -> bool:
        """Whether a turn of the planner's may start now. A harness.yaml reload still to be applied holds it: the turn
        would run under the new file while its chain picks from the old one."""
        return self.planner_on and not self._harness_reloaded

    @property
    def answers(self) -> bool:
        """Whether the run answers the operator's messages to the planner. While it does, which the heartbeat tells,
        nobody else answers them."""
        return self.planner_on and self._drain is None

    def planner_reads(self) -> str | None:
        """Why no planner answers a handler's question now, None while one does: its answer is a steer, which has to
        take effect. Called from a session's tool thread."""
        return None if DR.directs("steer", self.cfg) and self.planner_on else NO_PLANNER

    def post_thread(self) -> None:
        """Catch the planner's thread up with the ledger. One that cannot be written is said once and ends nothing."""
        if not self._session_on:
            return
        try:
            self.posts.sync(self.steps)
        except Exception as e:  # noqa: BLE001 - the thread is no ledger: what it misses is said, the run goes on
            self.telemetry.log_once(f"  planner thread not written: {type(e).__name__}: {e}")

    def answer_operator(self) -> bool:
        """Start a turn for the operator's messages that no turn took yet, unless one is in flight; whether it did.
        Neither the rules of engagement nor the spend hold such a turn."""
        if not (self.answers and self._admits) or "planner" in self.effects.works:
            return False
        if AD.refusal(self, AD.Start(HD.Asker.MESSAGE)) is not None:
            return False
        stamp = TH.stamp(self.eng_dir, TH.PLANNER)
        if stamp is None or stamp == self._said_seen:
            return False
        if not TH.waiting(TH.records(self.eng_dir, TH.PLANNER)):
            self._said_seen = stamp
            return False
        self._said_seen = None
        self._turn(TU.Said())
        return True

    def wake_planner(self, judged: int | None = None) -> None:
        """Start the turn the planner is owed, for the operator's messages first, else for the ledger's oldest wake. Of
        the gates' openings only those up to `judged` count. A fault here ends the planner's turns, never the run."""
        if self._session_on and (why := no_binding(self.cfg, ("planner",))):
            self.telemetry.log_once(f"  planner's session: {why}")
        if not self._admits:
            return
        self.stalls()
        if "planner" in self.effects.works or self.answer_operator() or TK.surveying(self):
            return
        try:
            idle = W.idle_wakes(self.cfg)
            wake = TU.pending(self.store, idle=idle, judged=judged, quiet=None)
        except Exception as e:  # noqa: BLE001 - the planner's fault is never the run's
            return self._planner_failed(e)
        if wake is None or AD.refusal(self, AD.Start(HD.Asker.TURN)) is not None:
            return
        try:
            if self._pauses(wake, idle):
                return
            if wake.cause in W.QUIET:                  # asked last: it takes a fingerprint of the ledger
                wake = TU.pending(self.store, idle=idle, judged=judged, quiet=self._quiet)
        except Exception as e:  # noqa: BLE001 - the planner's fault is never the run's
            return self._planner_failed(e)
        if wake is not None:
            self._turn(wake)

    def _pauses(self, wake: TU.Wake, idle: bool) -> bool:
        """Whether the turn that `wake` asks for waits for what else comes: the last one ended less than `wakes.PAUSE_S`
        ago, a worker is in flight, and every unread record can wait."""
        if (turn := self.store.log.last(W.TURN)) is None or not (self.running or self.reviewing or self.effects.scouting):
            return False
        since, after = seconds_since(turn["ts"], self.now()), turn["seen_to"]
        if since is None or not 0 <= since < W.PAUSE_S:
            return False
        if W.first(self.store, after, idle=idle, judged=wake.judged, causes=W.AT_ONCE) is not None:
            return False
        return not ST.read_first(self, {e["scope_item"] for e in self.store.log.tail(after, W.ENDINGS) if W.ends_stage(e)})

    def _quiet(self, _store: EventStore, turn: Mapping[str, Any] | None) -> bool:
        """`wakes.quiet` of the planner's newest turn. A planner found quiet stays so until the ledger records
        something."""
        return self.steps.run(QUIET, lambda read, _moved: W.quiet(read.store, turn), bool) is not False

    def stalls(self) -> None:
        """Record the facets a row's last stage named that `stages.STALL_STAGES` stages or more left without a record,
        once per facet. The record wakes the planner and holds nothing."""
        def stalled(read: PS.Read, moved: CH.Changes) -> list[dict]:
            st, log, out = read.st, read.store.log, []
            for si in [h["scope_item"] for h in st["handlers"]] if moved.whole else moved.parts["handlers"] or ():
                counts, last = FC.stages_on(log.tail(0, FC.STAGE_KINDS, scope_item=si))
                if not (hit := {f for f in last if counts.get(f, 0) >= ST.STALL_STAGES}):
                    continue
                hit -= {f for e in log.tail(0, ("facet.stall",), scope_item=si) for f in e["facets"]}
                if hit := sorted(f["id"] for f, s in FC.states(st, si, read.mp)
                                 if s in FC.OWES and f.get("id") in hit):
                    out.append({"kind": "facet.stall", "scope_item": si, "why": "stages",
                                "facets": hit[:M.FACET_IDS_MAX], "stages": max(counts[f] for f in hit)})
            return out
        self.steps.run(STALLS, stalled, lambda evs: not evs or self.apply_many(evs) is not None)

    def _turn(self, cause: TU.Wake | TU.Said) -> None:
        self.effects.start(Work(PLANNER, lambda: self.planner.turn(cause), settle=self._turned))

    def _turned(self, work: Work) -> None:
        """Record what the ended turn came to, in one write. A cancelled one records nothing and its wake stays owed.
        One that raised, or whose record the ledger refuses, is the run's last."""
        if work.task.cancelled():
            return
        try:
            events = (turned := work.task.result()).events
        except Exception as e:  # noqa: BLE001 - a turn that fails leaves the run as it is
            return self._planner_failed(e)
        self._unread = self.store.state["last_seq"] if turned.free and not events else None
        if events and self.apply_many(events) is None:
            self._planner_failed(RuntimeError("the ledger refused its record"))

    def _planner_failed(self, e: Exception) -> None:
        self._planner_fault = f"{type(e).__name__}: {e}"
        self.log(f"  planner turn failed ({self._planner_fault}): no further turn this run, its wake stays in the ledger")

    def wall_cap(self, role: str) -> float | None:
        """The wall-time cap in seconds of an inline worker of `role`, None for no cap."""
        own = (self.cfg.get("coordinator") or {}).get("inline_wall_seconds") or {}
        secs = float({**D.COORDINATOR["inline_wall_seconds"], **own}.get(role, 0))
        return secs if secs > 0 else None

    def reap_left(self, *, moved: bool = False) -> None:
        """End the pod work that nothing keeps (`_reap`), one reap at a time beside the pass: when a row gave some up
        (`reconcile.given_up`), when a look at the pod is due (`stages.look_due`), and once a reap `moved` what the last
        look saw. A failed one is sent again at each pass, `CUT_TRIES` times, then every `RECUT_S` seconds."""
        if REAP in self.effects.works:
            return
        workers = [w for ws in given_up(self.store, self.effects.works).values() for w in ws
                   if self.effects.due(w, CUT_TRIES, RECUT_S)]
        if workers:
            self._reap("no row keeps it", workers, lambda ex, _shared: ex.reap_owner(*workers))
        elif moved or ST.look_due(self):
            self._reap("no row keeps it", ())

    async def reap_start(self) -> None:
        """End the pod work nothing keeps, before the run contacts anything. Kept is that of working sessions, handlers
        whose row did not give it up, started pipeline runs, the supports of other rows and the operator, and work with no
        owner."""
        given = given_up(self.store, self.effects.works)
        keep = [s["worker_id"] for s in self.store.runs.sessions()
                if s["status"] == WORKING or (s["role"] == "handler" and s["scope_item"] not in given)]
        jobs = [jid for _run, jid in DV.started_jobs(self)]
        self._reap("run start", [w for ws in given.values() for w in ws],
                   lambda ex, shared: ex.reap_unkept(keep, [*jobs, *shared]), journal=True)
        await self.effects.reaped()

    async def reap_pod(self, why: str) -> None:
        """End the pod work of every worker, pipeline jobs included. A pipeline run ended so stays recorded as started,
        and the next run's driver records its end."""
        self._reap(why, [s["worker_id"] for s in self.store.runs.unreaped()], lambda ex, _shared: ex.reap_workers(),
                   journal=True)
        await self.effects.reaped()

    def _reap(self, why: str, workers: Sequence[str], act: Callable[[ExecService, Sequence[str]], list[str]] | None = None,
              *, journal: bool = False) -> None:
        """One look at the pod and the reap it leads to, in one effect. The supports are told apart by what the look
        shows (`stages.parted`): the harness takes those jobs from `workers` that other rows work through, `act` ends what
        it names but those (none: nothing else is to end), and the jobs that no support keeps end last. A look that fails
        holds no reap back: the supports stand as last recorded.

        What the look showed is recorded (`stages.looked`), then the sessions of `workers` are marked once the reap left
        nothing alive. A failure, or a job that outlives the kill, is logged at its first try, and journaled with
        `journal`."""
        shut, idle, at = ST.shut(self), ST.idle_ports(self), self.store.head()[1]
        self.looked = ST.pod_at(self), time.monotonic()
        pod, side = self.exec(), self.aside()
        seen: Look | str = ""
        jobs: Sequence[str] = ()

        def end() -> list[str]:
            nonlocal seen, jobs
            try:
                seen = pod.look()
            except Exception as e:  # noqa: BLE001 - told as the reap settles
                seen = f"{type(e).__name__}: {str(e)[:160]}"
            shared, jobs = ST.parted(self, None if isinstance(seen, str) else seen, shut=shut)
            pod.take_over(workers, DRIVER, jobs=shared)
            return [*(act(pod, shared) if act is not None else ()), *pod.reap_jobs(*jobs)]

        def settled(work: Work) -> None:
            if isinstance(seen, str):
                self.telemetry.log_once(f"  the pod could not be asked what it carries and listens on ({seen}): every port "
                                        "stays booked")
                self.effects.count(REAP)
            else:
                self.effects.tried.pop(REAP, None)
                ST.looked(self, seen, idle, at, self.looked_from or at)
                self.looked_from = at
            try:
                ended, left = reaped(work.task.result())
            except Exception as e:  # noqa: BLE001 - a pod that cannot be asked fails no run
                ended, left = [], []
                bad = f"failed, so it ended nothing of the workers' pod work: {type(e).__name__}: {str(e)[:240]}"
            else:
                bad = (f"{', '.join(left)} still running, its session outliving the kill; it ends only by a hand kill in "
                       "the pod" if left else "")
            if ended:
                self.log(f"  pod reap ({why}): ended {', '.join(ended)}")
            if not bad:
                self.store.runs.mark_reaped(workers)
                for key in (*workers, *jobs):
                    self.effects.tried.pop(key, None)
            elif 1 in [self.effects.count(key) for key in (*workers, *jobs)] or journal:
                self.log(f"  pod reap ({why}): {bad}")
            if bad and journal:
                self.journal("infra", f"pod reap ({why}): {bad}")
            if ended:
                self.reap_left(moved=True)
        if act is not None:
            # nobody waits for what runs apart: it holds no account and no way out, and the shell that would answer is the target's
            threading.Thread(target=in_side, args=(side, lambda ex: act(ex, ())), daemon=True).start()
        self.effects.reap(end, settled)

    # ---------------------------------------------------------------- main loop

    def pulse(self) -> None:
        """One beat. harness.yaml comes first, so that the operator's messages are answered on the binding it names now.
        A start-up flow that keeps the loop busy calls this itself."""
        self.refresh_harness()
        self.heartbeat(self._phase)
        self.poll_commands()                     # also between ticks: a cancel must not wait for a long turn

    async def _beat(self) -> None:
        while True:
            self.pulse()
            await asyncio.sleep(self.beat)

    def roe_hold(self) -> HD.RoeHold | None:
        """The rules-of-engagement hold in force now (window closed or a blackout: `holds.window`); None while testing
        is allowed."""
        return HD.window(self.store.state, self.now())

    async def _roe_gate(self) -> str | None:
        """None while the rules of engagement allow testing, or once a stop was read. Else 'continue', after a wait for
        the sessions in flight or for the window, and 'paused' when the window never reopens."""
        hold = self.roe_hold()
        if hold is None:
            if self._roe_paused:
                self.log("  RoE window open — resuming")
                self.journal("run", "resumed: the RoE testing window is open")
                self._roe_paused = ""
            return None
        if self.operator_stopped():
            return None
        self.telemetry.log_once(f"!! RoE hold: {hold.why} — no new workers, the sessions in flight told to wrap up")
        self.poll_commands()
        if self.running or self.reviewing or self.effects.scouting:
            await self.effects.drain(self.poll)
            return "continue"
        if (text := P.roe_pause_text(hold)) != self._roe_paused:
            self._roe_paused = text
            self.log(f"  {text}")
            self.journal("run", text)
        if hold.until is None:
            return End("paused", "roe window")
        await self.effects.drain(max(0.01, min(self.poll, (hold.until - self.now()).total_seconds())))
        return "continue"

    async def tick(self) -> str:
        """One pass: 'continue', or the end it gives the run. The first phase that ends the pass decides which. A
        session queued before a stop was read does not start (`run_worker`)."""
        self.steps.begin()
        self.reap_left()                                # before a hold of the pass: the window's cut ends pod work too
        held = await self._prepare()
        self.post_thread()                              # after the reload, before the gate phase: a held pass's too
        if held:
            return held
        ST.plan_stages(self)                          # the planner's stages, before the gate phase starts anything
        TK.set_aside_tracks(self)                       # a container row's tracks under `admission: inventory`
        await AC.given(self)                            # the accounts given since, before an answer tells the hosts of them
        judged = int(self.store.state["last_seq"])     # the gate phase judges every gate opened by now
        if held := await self._gate_phase():
            self.post_thread()                          # what the gate phase opened or a decision since, before the end
            return held
        if AC.moved(self):
            await AC.given(self)                        # those an approval of the pass says are right now, before a session reads it
            # after the pass's answers: a host that joins makes none stale, and one a yes left short is named before it closes
            self._attempt("accounts ask", lambda: AC.ask(self))
        self.react()                                    # the reopens and login turns knowledge made due
        self.ask_refused()                              # the hosts of the client's the pod's gateway refused
        self.notify()                                   # the handlers in flight are told the goals met
        if GL.phase(st := self.store.state) == GL.FINISHING:
            return await self._finishing()
        ST.compare(self, st)                            # before anything of the pass takes a slot
        self.reviews.start()
        self._settle()
        self.place_tick()
        # the scouts, the repositories' surfaces and the hosts' lead rows, before the done check and allocation
        scouting = await SD.track_stage(self)
        self.scan_checklists()                          # the steps of a row made since the last scan, or while a census was awaited
        self._attempt("known endpoints", lambda: EP.step(self))     # a closed repository's routes, before a run reads them
        DV.sweep(self)                                  # a started pipeline run no task follows is followed to its end
        self._attempt("row pipelines", lambda: DV.step(self))    # those the declared steps the scan opened ask for
        self._attempt("helpers", lambda: H.step(self))   # those booked since, and the products the map now holds
        self.wake_planner(judged)
        if done := await self._finish_or_consolidate():
            return done
        return await self._allocate_and_wait(scouting=scouting, began=judged)

    async def _prepare(self) -> str | None:
        """Reload the configuration, bring the bindings' health and cool-downs up to date, then apply the rules of
        engagement: None while they allow testing."""
        self.refresh_cfg()
        await self.capacity.refresh_conform()
        self.capacity.expire()
        await self.capacity.flush()
        self._heal()
        return await self._roe_gate()

    async def _gate_phase(self) -> str | None:
        """Decide the pass's gates: None when the pass goes on, else how it ends. A stop skips the gate pass, so that no
        decided gate starts a session after it, and outranks every other hold."""
        await ST.sweep_drains(self)              # before the gate pass and allocation lease anything
        self.poll_commands()                     # nothing awaited after it: the operator decides before the gate policy
        if not self.operator_stopped() and not await G.process_gates(self):
            if held := self._stopping():
                return held
            # both opened here too, so that the operator finds them beside the gates the run paused at
            G.open_cost_gate(self)
            if self._closes_out():
                G.inventory_checkpoint(self)
            return End("paused", "ask")
        if held := self._stopping():
            return held
        if not await G.checkpoint(self) or not await G.cost_gate(self):
            return self._stopping() or End("paused", "ask")
        held = await self._roe_gate()            # again: the window may have closed while the pass ran
        return self._stopping() or held

    def _stopping(self) -> End | None:
        """How a pass ends once a stop was read, the settled rows closed first; None while none was."""
        if not self.operator_stopped():
            return None
        self._settle()
        self.log(f"  stopping: {self._stop_why()}")
        return End("stopped", self._stop_why())

    def _stop_why(self) -> M.RunEndWhy:
        stop = GL.stop(self.store.state)
        assert stop is not None
        return stop["why"]

    def _closes_out(self) -> bool:
        """Whether the run closes out: its goals are met or the operator's finish stands, no handler is started and
        nothing holds its end. A run bound to a row never does."""
        return (self.row is None and GL.closes_out(st := self.store.state) and not ST.started(self, st)
                and G.end_hold(self) is None)

    async def _finishing(self) -> str:
        """A pass under the operator's finish: it starts nothing and waits for no gate but the inventory checkpoint. A
        run bound to a row ends 'paused', and the next run closes out."""
        self._settle()
        if self.row is not None:
            self.log(f"  the operator's finish stands: {self.row} starts nothing — the next run closes out")
            return End("paused", "finish")
        if G.inventory_checkpoint(self):
            await self.effects.drain(self.poll)
            return "continue"
        self.log("  the operator's finish stands: nothing more starts — the run closes out")
        return End("done", "finish", closes=True)

    def _settling_starts(self) -> bool:
        """Allocate the settling work; whether a handler is then started, which close-out waits for. Work that no
        binding can serve starts nothing and holds nothing."""
        ST.allocate(self)
        return bool(ST.started(self, self.store.state))

    async def _finish_or_consolidate(self) -> str | None:
        """Whether the run is over: None while it has work left, 'continue' while something still comes before
        close-out, else the run's end. It stops before close-out over an owed review that this run starts no more."""
        # the pass that settles the last review reads the run's end itself, before the next gate pass reads what it left
        flying = len(self.reviewing)
        while flying and len(self.reviewing) == flying and self._closes_out() and not self.operator_stopped():
            await self.effects.drain(self.poll)
        if held := self._stopping():
            return held
        if (not self._closes_out() or ST.reviews_settling(self)
                or any(LC.done(r) and s.kind == "revise" for r, s in ST.owing(self))):
            return None
        if why := self.reviews.held_why():
            self.log(f"  stopping before close-out: {why}")
            return stop_before_closeout(self, why, "review held")
        if ST.consolidate(self):
            if not self.running:
                await self.effects.drain(self.poll)
            return "continue"
        if self._settling_starts():
            return "continue"
        if self._turn_owed():
            await self.effects.drain(self.poll)
            return "continue"
        return await self._unsettled() or await self._ended()

    async def _allocate_and_wait(self, *, scouting: bool, began: int) -> str:
        """Allocate, then say what the pass comes to. `scouting`: a row awaits its scout. `began`: the ledger's head as
        the pass's gate phase began."""
        down = self.capacity.unavailable()           # the runner-down set of this tick: allocation and the wait below agree on it
        ST.allocate(self)
        if self._runner_down_too_long():
            return End("paused", "runner down")
        await CK.follow(self)
        if (self.running or self.reviewing or self.effects.scouting or self.effects.driving
                or REAP in self.effects.works or TR.active(st := self.store.state)):
            await self.effects.drain(self.poll)
            return "continue"
        if self.row is not None:
            return await self._row_over(self.row, down, began)
        if self._turn_owed():
            await self.effects.drain(self.poll)
            return "continue"
        if self.spawns_spent():
            match G.end_hold(self):
                case "pipeline":
                    await self.effects.drain(self.poll)
                    return "continue"
                case "gates":                    # the next run settles them: a stop would reap their rows' pod work
                    return End("paused", "spawns spent")
                case None:
                    pass
            if not GL.closes_out(st):
                return End("stopped", "spawns spent")
            return await self._unsettled() or await self._ended("stopped", "spawns spent")
        scouting = scouting or "scout" in TK.pending(self).values()
        return await self._wait_or_stop(st, down, scouting=scouting)

    async def _row_over(self, row: str, down: set[str], began: int) -> str:
        """What a run bound to `row` does with nothing in flight: 'continue' while the row may still start by itself,
        else 'paused', the log and the journal saying why it starts nothing."""
        if (self.store.head()[1] != began or self.capacity.inflight or self.gate_state.installs
                or (down and not self.spawns_spent()) or ST.look_comes(self)):
            await self.effects.drain(self.poll)
            return "continue"
        st = self.store.state
        asks = [g for g in GT.pending(st) if any(AD.bound(self, si) for si in GT.rows_of(g))]
        if (held := P.coordinator_gate_pending(st)) is not None:
            asks.append(held)
        why: M.RunEndWhy = "ask" if asks else "spawns spent" if self.spawns_spent() else "standstill"
        reasons = [f"{g['handler']} asks: {str(g['next_step'])[:160]}" for g in asks]
        if why == "spawns spent":
            reasons = [f"its spawn allowance ({self.max_spawns}) is spent"]
        elif why == "standstill":
            if (no := AD.refusal(self, AD.Start(HD.Asker.STAGE, row))) is not None:
                reasons.append(str(no))
            if order := OR.waiting(self).get(row):
                reasons.append(f"scope order: {OR.waiting_text({row: order})}")
            reasons += [why for si, why in self._row_reasons() if AD.bound(self, si)]
        text = f"paused: the run is bound to {row}, which starts nothing more — {'; '.join(reasons) or 'no stage is due'}"
        self.log(f"  {text}")
        self.journal("run", text)
        return End("paused", why)

    async def _wait_or_stop(self, st: dict, down: set[str], *, scouting: bool) -> str:
        """What a pass that starts nothing comes to: a wait while something may still come, a pause at an ask or for
        test accounts, a standstill while the run does not close out, else the run's end."""
        if self._waiting(st, down, scouting=scouting):
            await self.effects.drain(self.poll)
            return "continue"
        if G.paused_idle(self):
            return End("paused", "ask")
        if ST.unmet_waits(self):
            return End("paused", "account wait")
        if held := await self._unsettled():
            return held
        if not GL.closes_out(self.store.state):
            if self._standstill_owed():
                await self.effects.drain(self.poll)
                return "continue"
            if not G.recon_over(self):
                return self._standstill_end()
        return await self._ended()

    def _standstill_end(self) -> str:
        """Put the standstill to the operator. A run that waits for him goes on at that ask, any other ends 'paused'
        there. Work that a whole pass left stops the run instead."""
        if self._left():
            return self._stop_with_work_left()
        reasons = self._standstill()
        why = "; ".join(reasons)
        goals = ", ".join(f"{g['id']} ({g['text'][:80]})" for g in GL.holding(self.store.state)) or "none in force"
        GK.ask_standstill(self, reasons)
        waits = self.wait_for_operator and any(GK.STANDSTILL.of(g) for g in GT.pending(self.store.state))
        self.log(f"  standstill: nothing starts and the goals are not met — {'waiting' if waits else 'pausing'} at "
                 f"its ask: {why}")
        self.journal("run", f"{'waiting' if waits else 'paused'} at a standstill — unmet goals: {goals}; {why}. Its "
                            "ask offers finish, go on and stop; a row reopened or steered, a row's ask answered, a goal "
                            "added, reopened, met or withdrawn, or a facet ruled on closes it")
        if waits:
            return "continue"
        return End("paused", "standstill")

    def _settled(self) -> bool:
        """Whether the run may end on what the ledger holds: a whole pass at its present head, none in slices, wrote nothing
        and left nothing to a later pass. Whole passes that raise hold the end for `RECONCILE_S` seconds at most."""
        whole = self._whole
        if whole is None or whole.sliced is not None or whole.at != self.store.head() or whole.left.waiting or whole.fault:
            self.reconcile()
            whole = self._whole
            assert whole is not None
        if whole.fault is None:
            self._failing = None
            return not whole.left.waiting and whole.at == self.store.head()
        if self._failing is None:
            self._failing = time.monotonic()
        return time.monotonic() - self._failing >= RECONCILE_S

    async def _unsettled(self) -> str | None:
        """'continue', after a poll's wait, while the run may not end on what the ledger holds (`_settled`)."""
        if self._settled():
            return None
        await self.effects.drain(self.poll)
        return "continue"

    def _left(self) -> tuple[str, ...]:
        """The work that the last whole pass left and no later pass does: the units no pass has room for, and the fault
        of the whole passes when they raise."""
        whole = self._whole
        if whole is None:
            return ()
        return (*whole.left.oversized, *((whole.fault,) if whole.fault and self._failing is not None else ()))

    async def _ended(self, end: M.RunStatus = "done", why: M.RunEndWhy = "goals met") -> str:
        """The end of a run whose rows are done, on a settled ledger: 'stopped' over work left, 'continue' while it
        waits at its inventory checkpoint (ADR-0038), else `end`."""
        if self._left():
            return self._stop_with_work_left()
        if G.inventory_checkpoint(self):
            await self.effects.drain(self.poll)
            return "continue"
        return End(end, why, closes=end == "done" or not self.reviews.held_owed())

    @property
    def _directed(self) -> bool:
        """Whether the run waits for the planner before it ends: its session on `direct` and the guard of its turns
        holding (`_admits`), in every mode."""
        return self._admits and planner_session(self.cfg) == DR.DIRECT

    def _turn_owed(self) -> bool:
        """Whether the run waits for a turn of the planner's before it asks the operator or ends: one runs, or one is
        owed and may start. Not after a turn that left no record, until the ledger moves."""
        if not self._directed or self._unread == self.store.state["last_seq"]:
            return False
        if "planner" in self.effects.works:
            return True
        try:
            return (AD.refusal(self, AD.Start(HD.Asker.TURN)) is None and not TK.surveying(self)
                    and TU.pending(self.store, idle=True, quiet=self._quiet) is not None)
        except Exception as e:  # noqa: BLE001 - the planner's fault is never the run's
            self._planner_failed(e)
            return False

    def _standstill_owed(self) -> bool:
        """Put the standstill to the planner before the operator is asked, once until another handler session starts.
        Whether it was put now, so that the next passes wait for that turn."""
        if not self._directed:
            return False
        try:
            idle, spawn = self.store.log.last(W.IDLE), self.store.log.last("handler.spawn")
        except Exception as e:  # noqa: BLE001 - the planner's fault is never the run's
            self._planner_failed(e)
            return False
        if idle is not None and (spawn is None or spawn["seq"] < idle["seq"]):
            return False
        self.log("  nothing starts and the goals are not met: the standstill is put to the planner before the run pauses")
        return self.apply({"kind": W.IDLE, "reasons": _fitted(self._standstill(), M.IDLE_REASONS_MAX)}) is not None

    def _waiting(self, st: dict, down: set[str], *, scouting: bool) -> bool:
        """Whether a pass that starts nothing waits for what may still come, a look at the pod among it (`stages.look_comes`): what it
        shows may free a port or a path, or call for a repair. `st`: the state its allocation left.
        `down`: the bindings whose runner is down. `scouting`: a row awaits its scout."""
        works = GL.phase(st) == GL.WORKING              # no scout starts once the run settles
        return bool(G.awaited(self) or G.end_hold(self) is not None or self.capacity.inflight
                    or (scouting and works) or self.gate_state.installs
                    or (down and not GL.closes_out(st)) or self.reviews.owed()
                    or ST.awaiting(self) or ST.look_comes(self))

    def _row_reasons(self) -> list[tuple[str, str]]:
        """Why rows start nothing, each with its row: those that take no handler, then those their facets hold open."""
        st, _ = ST.leased_state(self)
        return [*((x[0], skipped_words(x)) for x in self.ranking.of(st)[1]), *ST.held_words(self)]

    def _standstill(self) -> tuple[str, ...]:
        """Why a pass starts nothing, in words: the hold that refuses every stage, the work left, each row's reason,
        then the rows that the scope order holds back."""
        no = AD.refusal(self, AD.Start(HD.Asker.SETTLING))
        why = (*((str(no),) if no else ()), *self._left(), *(why for _, why in self._row_reasons())) or ("no eligible coverage row",)
        if held_back := OR.waiting(self):
            why = (*why, f"scope order: {OR.waiting_text(held_back)}")
        return why

    def _stop_with_work_left(self) -> str:
        why = "; ".join(self._standstill())
        self.log(f"  stopping with work left: {why}")
        self.journal("run", f"stopped with work left — {why}")
        return End("stopped", "work left")

    async def drain(self) -> None:
        """Let the works in flight finish, for `DRAIN_S` seconds at most, then cut them, so that no row is left active.
        Stops early, cutting nothing more, once the run's end no longer stands (`reconcile.stands`)."""
        ending = self._drain = self._drain or self._draining(End("interrupted", "interrupted"))
        if self.running or self.effects.scouting or self.reviewing:
            self.log(f"  waiting for {len(self.running) + len(self.effects.scouting)} running worker(s) and "
                     f"{len(self.reviewing)} review(s) to finish before the run ends")
        while True:
            self.poll_commands()
            if not stands(self.store.state, ending.end):
                return
            if all(w.cut for w in self.effects.works.values()):    # a reap in flight never is
                break
            await self.effects.drain(self.poll)
        await self.effects.join()
        for si in TR.active(self.store.state):
            if not ST.settle(self, si):
                ST.withdraw(self, si, "the run ends before its session opened",
                            cause=drain_cause(self.store.state, ending.end))

    def _draining(self, end: End) -> Drain:
        """The handle of the drain for `end`, begun now."""
        return Drain(end, time.monotonic() + self._grace)

    async def _await_roe_window(self) -> str | None:
        """Wait while the rules of engagement hold the run, before a step of the start that contacts targets: None once
        testing may start, else how the run ends."""
        while (held := await self._roe_gate()) == "continue":
            self.refresh_harness()
            self.post_thread()
            self.answer_operator()
            self.poll_commands()
        if held is None and self.operator_stopped() and self.roe_hold() is not None:
            return End("stopped", self._stop_why())
        return held

    async def _await_ask(self, kind: GK.Kind) -> str | None:
        """Wait while the run's ask of `kind` is undecided, so that nothing starts on what the operator has not settled:
        None once it is settled or his finish stands, else how the run ends."""
        while any(kind.of(g) for g in GT.of(self.store.state)) and GL.phase(self.store.state) != GL.FINISHING:
            self.refresh_harness()
            self.post_thread()
            self.answer_operator()
            self.poll_commands()
            if not self.operator_stopped() and not await G.process_gates(self):
                self.post_thread()
                return End("paused", "ask")
            if self.operator_stopped():
                self.post_thread()
                return End("stopped", self._stop_why())
            await self.effects.drain(self.poll)
        self.post_thread()
        return None

    async def _intake(self) -> str | None:
        """The first step of the start: the brief, the goals, the provided credentials and the conform records. Returns
        as `_await_ask` does."""
        asked = any(map(GK.INTAKE.of, GT.of(self.store.state)))
        self.poll_commands()                     # an ask denied since the last run stops this one before the brief
        if not self.operator_stopped():
            await SU.intake_brief(self)
        elif asked:
            return End("stopped", self._stop_why())
        if held := await self._await_ask(GK.INTAKE):
            return held
        if self.row is None:                     # else no planner reads the brief, whose goals say which default stands
            SU.default_goals(self)
        GK.ask_goals(self)
        if held := await self._await_ask(GK.GOALS):
            return held
        SU.install_provided_creds(self)
        SU.load_conform(self)
        return None

    async def _preflight_decided(self) -> str | None:
        """Settle the preflight ask an earlier run left, so that a denial stops this run before it contacts anything."""
        return await self._await_ask(GK.PREFLIGHT)

    async def _await_preflight(self) -> str | None:
        """Run the preflight and wait at the one ask that holds its failed checks. Returns as `_await_ask` does."""
        failed = await PF.preflight(self)
        if failed and GK.ask_preflight(self, [f.finding for f in failed], new=any(f.new for f in failed)):
            self.log(f"  preflight: {len(failed)} check(s) failed — gate opened, nothing starts before the decision")
        elif failed:
            self.log(f"  preflight: {len(failed)} check(s) failed as at an earlier run start, which the operator "
                     "approved — going on")
        return await self._await_ask(GK.PREFLIGHT)

    async def _start(self) -> str | None:
        """The run's start, before its first pass: None once the passes may begin, else how the run ends. The operator's
        finish cuts it short, so that the run goes to close-out and contacts nothing more."""
        # the window is awaited twice: the preflight contacts targets, and its ask may outlast the window
        steps = (self._intake, self._await_roe_window, self._preflight_decided, self._await_preflight,
                 self._await_roe_window)
        for n, step in enumerate((*steps, None)):
            if GL.phase(self.store.state) == GL.FINISHING:
                if n == 0:
                    SU.load_conform(self)                # `_intake` reads them otherwise
                self._start_finished()
                return None
            if step is not None and (held := await step()):
                return held
        if held := self._stopping():
            return held
        SD.seed(self)
        SU.check_row(self)
        await EP.read(self)
        self.log(f"coordinator: {self.eng.slug} ({self.eng.work}/{self.eng.owner}/{self.eng.mode}) pod={self.pod_container}")
        self._phase = "running"
        self.heartbeat(self._phase)
        return None

    def _start_finished(self) -> None:
        self.log(f"coordinator: {self.eng.slug} — the operator's finish stands: the run contacts no target")
        self._phase = "running"
        self.heartbeat(self._phase)

    async def run(self, *, once: bool = False) -> str:
        """Run to the end and return it; `once`: one pass, 'continue' when it leaves work going on. After the drain the
        end is read again: a stop outranks it, and an end that no longer stands sends the run back to its passes."""
        self._lock.acquire()
        began = int(time.time())
        self.grant = self.store.grant()
        self._drain = None
        self.run_id = self._lock.run
        with contextlib.suppress(OSError):
            await PT.end_left(self.eng_dir)              # a turn left pending by a process gone, whatever the setting now
        self._loop = asyncio.get_running_loop()
        self._phase = "starting"
        self.heartbeat(self._phase)
        beat = asyncio.create_task(self._beat())
        final = End("interrupted", "interrupted")
        try:
            self._record_start(once)
            self.drain_told = set()                      # each run tells the rows a running job keeps once
            DV.take_shares(self)                         # before anything goes out: the preflight's logins included
            await self.reap_start()                      # before the preflight contacts anything
            DRF.start(self.exec(), self.log)             # Exploit-DB, scanners: once a day, never waited for
            await ST.sweep_drains(self)                  # nothing is leased before it, a gate's resume included
            status = await self._start()
            while True:
                while status is None or (status == "continue" and not once):
                    status = await self.tick()
                going_on = End("continue", "once")
                end = status if isinstance(status, End) else going_on
                self._drain = self._draining(end)        # no turn starts now: `magi turns` answers the messages
                await self.drain()                       # a start's gate pass may have resumed a session
                if stands(self.store.state, end):
                    self.reap_left()                     # before the stop is read: the beat admits one while it waits
                    await self.effects.reaped()
                    self.poll_commands()                 # reads a stop written since the beat's last read
                if not stands(self.store.state, end):
                    self.log("  the run's end no longer stands once the drain is over: the run does not close out")
                    if not once:
                        self._drain = status = None
                        continue
                    end = going_on
                if self.operator_stopped():
                    end = End("stopped", self._stop_why())   # a stop read by now outranks the end the run drained for
                self._drain = replace(self._drain, end=end, closing=end.closes)
                if end == "paused":
                    ST.journal_waits(self)               # no ask names the rows that wait for a test account
                if not end.closes:
                    await CK.follow(self, over=True)     # the next run may meet another pod
                if end.closes:                           # never after an operator stop or budget deny: the next run closes out
                    closed = await closeout(self)
                    if closed is None and not once:      # a gate decided in close-out left review work
                        self._drain = status = None
                        continue
                    end = closed or going_on
                    self._drain = replace(self._drain, end=end)
                    self.reap_left()                     # close-out ended all pod work: what its reap failed at
                    await self.effects.reaped()
                elif (end == "paused" and end.why == "standstill" and P.only_held_left(self.store.state)
                      and not self.reviews.held_owed()):
                    debrief_parked(self)
                if end == "stopped":
                    await self.reap_pod("stop")
                final = end
                return end
        except (KeyboardInterrupt, asyncio.CancelledError):
            self._drain = Drain(final, time.monotonic())             # its time over: everything in flight is cut
            await self.drain()
            raise
        finally:
            beat.cancel()
            with contextlib.suppress(BaseException):
                await beat
            with contextlib.suppress(BaseException):
                await self.capacity.flush()              # the cool-downs the run's last sessions started
            with contextlib.suppress(BaseException):
                journal_gateway(self, began)
            with contextlib.suppress(BaseException):
                self._record_end(final)
            self.heartbeat(final)
            self._loop = None
            self.store.revoke()
            self._lock.release()

    def _record_start(self, once: bool) -> None:
        """Record what runs this run, before anything of it goes out. A tree that does not read leaves no record."""
        try:
            ev = SE.started(self.settings, Path(self.rt.content_dir), row=self.row, max_spawns=self.max_spawns, once=once)
        except OSError as e:
            self.log(f"  what runs this run is not recorded: {e}")
            return
        self.apply(ev)

    def end_killed(self) -> None:
        """Record, once, the end of the run before this one when it was killed holding the lock."""
        if self._lock.killed.pop("run", None):
            self._record_end(End("interrupted", "interrupted"))

    def _record_end(self, end: End) -> None:
        """Record the run's end, before the lock is released, and end the helper bookings it leaves. A `--once` run that
        leaves work going on is recorded `paused`."""
        H.cut(self)
        self.apply({"kind": "run.end", "status": "paused" if end == "continue" else str(end),
                    "cause": RUN_END_CAUSE[end.why], "why": end.why})


# Whose doing a run's end is, by why it ended (`Coordinator._record_end`)
RUN_END_CAUSE: dict[M.RunEndWhy, M.Cause] = {
    "goals met": "work", "standstill": "work", "finish": "operator", "stop": "operator", "ask": "operator",
    "roe window": "operator", "interrupted": "operator", "runner down": "runner", "account wait": "harness",
    "spawns spent": "harness", "work left": "harness", "review held": "harness", "content": "harness",
    "once": "operator"}


def _fitted(parts: Sequence[str], limit: int) -> str:
    """`parts` joined by "; " within `limit` characters: the first ones that fit, then the count of the rest. A first
    part that does not fit alone is cut."""
    whole = "; ".join(parts)
    if len(whole) <= limit:
        return whole
    room = limit - len(MORE_ROWS.format(n=len(parts))) - 2
    shown: list[str] = []
    size = -2
    for part in parts:
        if size + 2 + len(part) > room:
            break
        shown.append(part)
        size += 2 + len(part)
    shown = shown or [parts[0][:room]]
    left = len(parts) - len(shown)
    return "; ".join([*shown, MORE_ROWS.format(n=left)] if left else shown)
