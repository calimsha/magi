"""The coordinator on stand-ins. `coordinator` builds the real `Coordinator` over an engagement directory (`lab` makes
one), with sessions that are scripted (`FakeRuntime`) and a pod that is a map of files (`fixtures.pod.FakeExec`).

A script is a function `(role, call) -> answer`, the answer a dict as `handback` and `verdicts` build it.
`role_script` makes one from a list of answers, where an exception is raised and a callable gets the call. A scripted
session leaves the ledger rows a real one leaves, but plays no turn, tool or budget: it comes to its answer at once.

Unlike in a run, a review that failed is tried again with no wait, and the ledger holds a coverage goal of the
operator's from the start. A test that passes its own `clock`, or `type_goals`, changes that."""
import asyncio
import copy
import hashlib
import inspect
import posixpath
import re
import weakref
from collections.abc import Awaitable, Callable, Iterator, Mapping, Sequence
from contextlib import contextmanager
from datetime import UTC, datetime
from itertools import count
from pathlib import Path
from types import MappingProxyType, SimpleNamespace
from typing import Any, NamedTuple, cast, overload
from unittest.mock import patch

from fixtures.content import CONTENT, real_skills
from fixtures.engyaml import doc_of, scaffolded
from fixtures.frozen import frozen_cfg
from fixtures.heartbeat import worker_status
from fixtures.ledger_seed import held_grant, knobs, seed, stamp_of, store_of
from fixtures.pod import FakeExec
from fixtures.tuned import tuned
from fixtures.wait import eventually
from fixtures.worker import async_text_caller, tool_text
from typer.testing import Result

from magi.coordinator import gate_kinds as GK
from magi.coordinator import helpers as H
from magi.coordinator import seeding as SD
from magi.coordinator import stages as ST
from magi.coordinator.commands import Commands, append_command, submit
from magi.coordinator.loop import Coordinator
from magi.coordinator.reconcile import HANDLER, REAP, Work
from magi.coordinator.turns import Said, Turned, Wake
from magi.engagement.intake import BriefIntake
from magi.engagement.models import Engagement
from magi.engagement.profile import OwnerProfile, WorkProfile
from magi.exec.service import ExecService
from magi.mcp.results import skill_attachment
from magi.mcp.worker import WorkerContext, build_worker_mcp
from magi.pods import provisioning as PV
from magi.pods import requirements as RQ
from magi.runtime.base import RunnerUnavailable, Usage
from magi.runtime.control import OPERATOR, Author
from magi.runtime.ending import (
    Ending,
    Limiter,
    TurnOutcome,
    WorkResult,
    cause_of,
    close,
    opening,
    raised,
    write_back,
)
from magi.runtime.prompt import VERDICT, build_first_message
from magi.runtime.provider_errors import model_matches
from magi.runtime.request import HandlerPart, HelperPart, ReportPart, ReviewPart, ScoutPart, SessionRequest
from magi.state import EventStore
from magi.state import gate_ask as GA
from magi.state import gates as GT
from magi.state import helpers as HS
from magi.state import rows as RW
from magi.state.fold.handlers import aside_kind
from magi.state.models import Cause
from magi.state.requests import REQUESTS
from magi.state.requests import request as requested
from magi.state.rows import pod_path

CFG = frozen_cfg()
SI = "10.0.0.5"
NET = "10.0.0.0/24"                # a network: a scout maps it, and no handler works it
RECORDS_FIRST = "pentest/lab"      # a lab worked in the default order: what a row owes is settled before its next stage
DELIV: Mapping[str, str] = MappingProxyType({"/workspace/analysis.md": "a", "/workspace/writeup.md": "w"})


def _numbered(store, role: str) -> str:
    """Stands in for `worker_run.new_worker_id`, which draws random ids: these count up, so a test can name them."""
    held = {e.get("worker_id") for e in store.log.newest(("handler.spawn",), limit=50)}
    first = len(FakeRuntime.last.calls) + 1 if FakeRuntime.last is not None else 1
    return next(w for n in count(first) if store.runs.session_for_worker(w := f"{role}-{n}") is None
                and f"worker:{w}" not in held)


ST.new_worker_id = _numbered


class FakeRuntime:
    """Stands in for `Runtime.run_worker`: each session answers from `script`, and its sessions row is opened and
    closed as the real runner does. The start and return of a handler's row stay the coordinator's to record."""

    reload_if_changed: Callable[[], bool]   # optional hook, set by the hot-reload test only
    last: "FakeRuntime | None" = None       # the newest one made, whose calls number the workers (`_numbered`)

    def __init__(self, script):
        FakeRuntime.last = self
        self.cfg = CFG
        self.block: dict = {}
        self.role_block: dict = {}             # tests may hold one role (not one target) in flight
        self.content_dir = CONTENT
        self.skills = real_skills()
        self.client = None
        self.script: Script = script           # (role, kwargs) -> dict(status=..., handback=..., verdicts=[...],
                                               # gate=(kind, step), limiter=..., work_calls=..., the ending's
                                               # cause=... or the driver's fault=..., else the table's)
        self.calls: list[dict] = []
        self.concurrent = 0
        self.max_concurrent = 0
        self.by_binding: dict[str, int] = {}
        self.max_by_binding: dict[str, int] = {}
        self.config_errors: list[str] = []     # harness.yaml rejections the next take_config_error() reports
        self.cuts: list[tuple[str, Limiter | None]] = []   # (worker id, the cut its control named) of each cancelled worker
        self.verdict_tool = False              # a reviewer's verdicts go through the real `verdict` tool
        self.pod: Any = None                   # the pod of the coordinator this runtime serves (`use_pod`)
        self.starting: dict[str, Startup | BaseException] = {}   # role -> what holds or fails its sessions' startup

    def take_config_error(self) -> str | None:
        return self.config_errors.pop(0) if self.config_errors else None

    async def run_worker(self, eng_dir, request: SessionRequest, binding: str, *, control=None, pass_due=None,
                         stopping=None):
        role, objective, scope_item, skill = request.role, request.objective, request.scope_item, request.skill
        part, handler, resume = request.part, request.handler, request.resume
        review = part if isinstance(part, ReviewPart) else None
        booking = part.booking if isinstance(part, HelperPart) else None
        store = EventStore(eng_dir)
        if (starting := self.starting.get(role)) is not None:
            if isinstance(starting, BaseException):
                raise starting
            await starting.wait()
        if stopping is not None and stopping():
            return WorkResult("", role, binding, "", Ending.NOT_STARTED, None, Usage(), 0,
                              error="the run is stopping: no session starts")
        call = {"role": role, "binding": binding, "objective": objective, "scope_item": scope_item,
                "resume": resume and resume.session_id, "resume_kind": resume and resume.kind,
                "extra": request.assignment_extra, "port": handler and handler.port,
                "skill": skill, "skill_refs": list(request.skill_refs), "review_kinds": review and review.kinds,
                "held_for": review and review.held_for, "limits_of": review and review.limits_of,
                "steer_claim": part.steer_claim if isinstance(part, HandlerPart | ScoutPart) else None,
                "review_copies": review and review.copies, "no_helper": handler and handler.no_helper,
                "set_aside": aside_kind(store.log.scoped(scope_item, ("handler.spawn",)) or {})
                if role == "handler" and scope_item else None,
                "booking": booking, "assignment": part.assignment if isinstance(part, ScoutPart | HelperPart) else None}
        if resume is None:                             # a fresh session's first message, as the real runner builds it
            spine = self.skills.load(skill) if skill and self.skills.has(skill) else ""
            opens = self.skills.opens(skill if spine else None, request.skill_refs)[0]
            denials = (GT.recorded(store, lambda h: h.denial_brief(store.state, scope_item))
                       if role == "handler" and scope_item else "")
            call["first"] = build_first_message(role, scope_item, objective, request.stop_condition, skill=skill,
                                                spine=spine, denials=denials, material=[
                                                    skill_attachment(o.call, self.skills.read(o)) for o in opens])
        wid = call["worker_id"] = handler.worker_id if handler is not None else next(
            w for n in count(len(self.calls) + 1)            # an id no session of the ledger holds, as the runner's
            if store.runs.session_for_worker(w := f"{role}-{n}") is None)
        sid = resume.session_id if resume is not None else f"sess-{wid}"    # a resumed session keeps its id
        self.calls.append(call)
        store.runs.upsert_session(worker_id=wid, role=role, binding=binding, session_id=sid, status="working",
                                  scope_item=scope_item, booking=booking,
                                  outcome=opening(store, role, scope_item, part.hosts if isinstance(part, ScoutPart) else ()))
        before = store.evidence(scope_item) if role == "handler" and scope_item else None

        def fell(e: BaseException, status: Ending, cause: Cause, stored: str, limiter: Limiter | None = None) -> None:
            close(store, WorkResult(wid, role, binding, sid, status, None, Usage(), 0, f"interrupted: {e}", str(e),
                                    limiter=limiter, cause=cause), scope_item, stored, note=str(e), before=before)
        if handler is not None:
            call["took_over_from"] = list(handler.takes_over(wid))
            if handler.takes_jobs[1]:
                self.pod.take_over(handler.takes_jobs[0], wid, jobs=handler.takes_jobs[1])
        if isinstance(part, HandlerPart | ScoutPart):
            part.first_sent(wid, True)
        self.concurrent += 1
        self.max_concurrent = max(self.max_concurrent, self.concurrent)
        self.by_binding[binding] = self.by_binding.get(binding, 0) + 1
        self.max_by_binding[binding] = max(self.max_by_binding.get(binding, 0), self.by_binding[binding])
        try:
            await asyncio.sleep(0)                # one yield: concurrently started workers overlap
            if (ev := self.holding(role, scope_item, objective)) is not None:
                await ev.wait()
        except asyncio.CancelledError as e:       # the real runner closes the row on any exit path too
            self.cuts.append((wid, getattr(control, "cut_by", None)))
            fell(e, Ending.CANCELLED, getattr(control, "cut_cause", None) or "harness", "interrupted",
                 getattr(control, "cut_by", None))
            raise
        finally:
            self.concurrent -= 1
            self.by_binding[binding] -= 1
        try:
            out = self.script(role, call)
        except Exception as e:
            status, cause = raised(e)
            fell(e, status, cause, status.stored_status(retired=False))
            raise
        status = out.get("status", "handback")
        hb = out.get("handback")
        usage = out.get("usage") or Usage(input_tokens=10, output_tokens=1)
        store.runs.record_usage(worker_id=wid, role=role, binding=binding, input_tokens=usage.input_tokens, output_tokens=usage.output_tokens,
                                cost_usd=usage.cost_usd, context_used=usage.context_used, context_size=usage.context_size, session_id=sid,
                                served_model=out.get("served_model"))
        for ev in out.get("emit", []):                  # ledger facts the worker would have recorded
            store.apply(ev, actor=f"worker:{wid}", stamp=stamp_of(store, f"worker:{wid}"))
        if role == "handler" and out.get("gate"):
            assert scope_item is not None
            kind, step, *host = out["gate"]
            open_gate(store, scope_item, kind, step, actor=f"worker:{wid}", **({"host": host[0]} if host else {}))
        if review is not None:
            for v in out.get("verdicts", []):
                if self.verdict_tool:
                    call.setdefault("said", []).append(await self._verdict(store, wid, scope_item, review, v))
                else:
                    review.on_verdict(wid, v)
        if isinstance(part, ReportPart):
            heard, takes = part.on_deliverable, list(part.deliverables)
            refused = {n: hits for n, hits in (out.get("refused") or {}).items() if n in takes}
            for name, hits in refused.items():
                heard(wid, name, hits)
            for name in out.get("wrote", [n for n in takes if n not in refused]):
                if name in takes:
                    if self.pod is not None:
                        self.pod.files.setdefault(f"/workspace/{name}", f"# {name}\n")
                    heard(wid, name, ())
        retired = bool(out.get("retired")) or status == "retired"
        model = self.cfg["bindings"][binding]["model"]
        refused = bool((hb or {}).get("guardrail_blocked"))
        outcome = TurnOutcome(turns=1, status=Ending(status), err=out.get("error"), last_text="", session_id=sid,
                              retire_why="context budget" if retired else None, usage=usage, limiter=out.get("limiter"),
                              work_calls=out.get("work_calls", 1),
                              served_verified=model_matches(model, out.get("served_model", model)),
                              cause=out.get("cause") or cause_of(status, out.get("limiter"), refused=refused,
                                                                 fault=out.get("fault")))
        return write_back(store, outcome, worker_id=wid, role=role, binding=binding, scope_item=scope_item,
                          handback=hb, events=list(out.get("events") or []), journal=list(out.get("journal") or []),
                          notes_untouched=bool(out.get("notes_untouched")), before=before)

    def holding(self, role: str, scope_item: str | None, objective: str) -> asyncio.Event | None:
        """What keeps a session in flight once it opened: its target's hold, else its role's."""
        return self.block.get(scope_item) or self.role_block.get(role)

    async def _verdict(self, store, wid: str, scope_item, review: ReviewPart, v: dict) -> str:
        """One call of the real `verdict` tool with the scripted verdict `v`: the text it answered, a refusal's
        included."""
        ctx = WorkerContext(wid, "reviewer", scope_item, store, cast(ExecService, self.pod), self.skills)
        ctx.reviews, ctx.review_copies = frozenset(review.reviews), dict(review.copies)
        ctx.on_verdict = review.on_verdict
        result = await build_worker_mcp(ctx).call_tool("verdict", {k: x for k, x in v.items() if x is not None})
        return tool_text(result)


def idle_runtime() -> FakeRuntime:
    """A runtime for a test that builds a coordinator and runs no worker."""
    return FakeRuntime(lambda role, call: {})


LIVE_STATUS = worker_status(tool_calls=150, refusal_streak=2, last_result="refused", last_magi_call_age_s=540.0,
                            turn_age_s=560.0, turn_no=7)


class FakeControl:
    """Stands in for `runtime.control.WorkerControl` and records what it is asked. The settle of a steer it took waits
    in `settles` for the test to call, as the turn loop would; a steer it refuses is settled as not sent."""

    def __init__(self, note: str | None = None, *, done: bool = False, accepts: bool = True,
                 budget: int | None = 200, running: bool = True, spawn: int | None = None):
        self.calls: list[tuple] = []
        self.authors: list[Author] = []       # whose each interrupt or retirement was, in the order of `calls`
        self.settles: list = []
        self.note, self.done, self._accepts, self._budget, self._running = note, done, accepts, budget, running
        self.spawn = spawn

    def spawned(self, seq: int) -> None:
        self.spawn = seq

    def interrupt(self, text, kind, *, by: Author = OPERATOR, settle=None):
        self.calls.append(("interrupt", kind, text))
        self.authors.append(by)
        if settle is not None and not self._accepts:
            settle(False)
        elif settle is not None:
            self.settles.append(settle)
        return self._accepts

    def extend_budget(self, n):
        self.calls.append(("extend_budget", n))
        return self._budget

    def retire(self, reason="operator retire", *, by: Author = OPERATOR):
        self.calls.append(("retire", reason))
        self.authors.append(by)
        return self._accepts

    def cut(self, limiter, cause=None):
        self.calls.append(("cut", limiter))

    def status(self):
        return {**LIVE_STATUS, "running": self._running}


# the constants `lab` sets by their name, each in its module
_CONSTANTS = {"SPAWN_CAP": "coordinator.policy.SPAWN_CAP", "CHECKPOINT_EVERY": "state.rules.CHECKPOINT_EVERY"}


def lab(tmp_path, hosts=("10.0.0.5",), mode="ctf", type_="lab", budgets=None, pod=None, limits=None):
    """A scaffolded engagement scoping `hosts`, a code audit's as local instances. `limits` are constants set for the test
    (`_CONSTANTS`), or limits of a row that its ledger records (`state.knobs.LIMITS`)."""
    live = "local_instance" if type_.startswith("code-audit/") else "host"
    d = scaffolded(tmp_path, type_, mode, scope={"in": [{"kind": RW.container(h) or live, "value": h} for h in hosts]},
                   **{k: v for k, v in (("budgets", budgets), ("pod", pod)) if v})
    for name in _CONSTANTS.keys() & (limits or {}).keys():
        tuned(_CONSTANTS[name], (limits or {})[name])
    if recorded := {k: v for k, v in (limits or {}).items() if k not in _CONSTANTS}:
        with EventStore(d) as s:
            knobs(s, **recorded)
    return d


def code_audit(tmp_path, mode="supervised"):
    """A scaffolded code audit of one pinned repository."""
    return scaffolded(tmp_path, "codeaudit", mode, scope={"in": [
        {"kind": "repo", "value": "https://git.example/app", "commit": "0123456789abcdef0123456789abcdef01234567"}]})


def use_pod(c, pod):
    """Make `pod` what `c` runs its exec calls against and its runtime's reviewers call `verdict` over; returns it."""
    c.exec = lambda: cast(ExecService, pod)
    c.aside = lambda: None                      # no side container: a test of one gives its own
    if isinstance(c.rt, FakeRuntime):
        c.rt.pod = pod
    return pod


def own_cfg(rt: FakeRuntime) -> dict:
    """The harness configuration of `rt` as a copy it owns, for a test to change before its coordinator is built."""
    rt.cfg = copy.deepcopy(rt.cfg)
    return rt.cfg


# Planner and confirmer chains, binding first: `mythos`, then `kimi` ahead of the other families.
KIMI_CHAINS: Mapping[str, tuple[str, ...]] = MappingProxyType({
    "planner": ("mythos", "kimi", "gpt-sol", "mistral-large"), "confirmer": ("mythos", "kimi", "gpt-sol", "glm")})


def ship_kimi(cfg: dict) -> dict:
    """`cfg` with the binding `kimi` (family moonshot), put in the planner and confirmer chains (KIMI_CHAINS); returns
    it."""
    cfg["bindings"]["kimi"] = {"runner": "pi", "model": "opencode-go/kimi-k3.1-pro", "thinking": "high",
                               "family": "moonshot", "billing": "subscription",
                               "price": {"input": 2.0, "output": 10.0, "cached_input": 0.20, "cache_write": 2.0}}
    for role, (binding, *fallback) in KIMI_CHAINS.items():
        cfg["roles"][role] = {**(cfg["roles"].get(role) or {}), "binding": binding, "fallback": fallback}
    return cfg


class _Unwaited:
    """The clock of a test's coordinator that brings none: the wall's, moved on to when a failed review may start
    again (`Reviews._retry`), so that no test sits a backoff out. It never goes back."""

    def __init__(self) -> None:
        self.c: Coordinator | None = None
        self.at = datetime.now(UTC)

    def __call__(self) -> datetime:
        waits = () if self.c is None else self.c.reviews._retry.values()
        self.at = max(self.at, datetime.now(UTC), *waits)
        return self.at


COVERAGE_GOAL = "every reported target covered, or set aside by the operator"


def operator_goal(store: EventStore) -> None:
    """Record the operator's coverage goal unless the ledger holds a goal."""
    if not store.state.get("goals"):
        store.apply({"kind": "goal.set", "goal_kind": "coverage", "text": COVERAGE_GOAL}, actor="operator")


_HOLDERS: weakref.WeakValueDictionary[Path, Coordinator] = weakref.WeakValueDictionary()


def admitted_by_holder(eng_dir: Path) -> None:
    """Admit what was asked, as a live run's next pass would, when a coordinator built here holds the lock and is not
    running. With a stop or a named ask open it admits nothing: the test has the holder act on those."""
    c = _HOLDERS.get(Path(eng_dir).resolve())
    if c is None or c._lock._fd is None or c._loop is not None:
        return
    if any(not r.events or any(e["kind"] == "run.stop" for e in r.events)
           for r in c.store.projected(REQUESTS).open()):
        return
    next(c.commands.admit(c.run_id, c.grant, lambda g, ev: GK.decision(c, g, ev)), None)


def coordinator(d, rt, files=None, pod=None, type_goals=False, **kw):
    """`files` given as a dict is the pod's own map, so the caller reads its writes there; any other mapping is
    copied. `type_goals` leaves the ledger the default goals of the kind of work."""
    rt.cfg = copy.deepcopy(rt.cfg)
    pod = pod if pod is not None else FakeExec(files if isinstance(files, dict) else dict(files or {}))
    clock = kw.setdefault("clock", _Unwaited())
    with patch.object(Coordinator, "exec", lambda self: pod):   # the construction's own pod reads (`startup.rehydrate`)
        c = Coordinator(d, rt, log=kw.pop("log", lambda m: None), poll_seconds=0.01, beat_seconds=0.01, **kw)
    if not type_goals:
        operator_goal(c.store)
        held = {g["kind"] for g in c.store.state["goals"]}
        c.work = c.work.model_copy(update={"goals": [g for g in c.work.goals if g.kind in held]})       # so none is recorded beside them
    if isinstance(clock, _Unwaited):
        clock.c = c
    use_pod(c, pod)
    _HOLDERS[Path(d).resolve()] = c
    return c


def shadow_coordinator(d, planner, rt: Any = None, **kw):
    """A coordinator whose planner's session runs in shadow (`coordinator.planner_session` of harness.yaml)."""
    rt = idle_runtime() if rt is None else rt
    own_cfg(rt).setdefault("coordinator", {})["planner_session"] = "shadow"
    return coordinator(d, rt, planner=planner, **kw)


def capture_log(c: Coordinator) -> list[str]:
    """A list that gathers each line `c` and its telemetry log."""
    logged: list[str] = []
    cast(Any, c).log = cast(Any, c.telemetry).log = logged.append
    return logged


async def turn_settled(c: Coordinator) -> None:
    """Wait for the planner's turn in flight, when there is one, and settle it as the pass's wait does."""
    if (work := c.effects.works.get("planner")) is not None:
        await asyncio.wait({work.task})
        await c.effects.drain(0)


async def woken(c: Coordinator) -> None:
    """A pass's steps for the planner: its thread caught up, its session woken, the turn that started settled."""
    c.post_thread()
    c.wake_planner()
    await turn_settled(c)


@overload
def run_coordinator(target: Coordinator, /, *, once: bool = False) -> str: ...
@overload
def run_coordinator(target: Path | str, rt: Any, files: Mapping[str, str] | None = None, *, once: bool = False,
                    **kw: Any) -> str: ...
def run_coordinator(target, rt=None, files: Mapping[str, str] | None = DELIV, *, once=False, **kw) -> str:
    """Run a coordinator to its end, or one tick with `once`; the run's status. `target` is a built coordinator, or
    the directory one is built over with `rt`, a FakeRuntime or the script of one."""
    if isinstance(target, Coordinator):
        assert rt is None and not kw, "a built coordinator has its runtime and its arguments"
        return asyncio.run(target.run(once=once))
    return asyncio.run(coordinator(target, rt if isinstance(rt, FakeRuntime) else FakeRuntime(rt), files, **kw)
                       .run(once=once))


def run_to_end(d, rt, files: Mapping[str, str] | None = DELIV, **kw) -> str:
    """`run_coordinator` over an engagement directory, to the run's end."""
    return run_coordinator(d, rt, files, **kw)


def _scope_in(d, section: str = "in") -> list[dict]:
    """The entries of scope.<section> in `d`'s engagement.yaml, in file order."""
    return doc_of(d)["scope"].get(section, [])


def scope_values(d, section: str = "in") -> list[str]:
    """The values of the entries of scope.<section> in `d`'s engagement.yaml, in file order."""
    return [e["value"] for e in _scope_in(d, section)]


# ---------------------------------------------------------------- ledger builders and readers

def handed_back(target, si: str = SI, *, drafts: int = 1) -> EventStore:
    """`si` whose handler handed back `drafts` finding drafts and a clean verdict after one work call: its review is
    owed."""
    store = seed(target, si)
    store.apply({"kind": "handler.spawn", "scope_item": si, "objective": "map", "stop_condition": "mapped",
                 "worker_id": "worker:w1"})
    store.apply({"kind": "handler.return", "scope_item": si, "status": "idle", "drafts": drafts, "work_calls": 1,
                 "coverage_verdict": "clean", "summary": "drafted", "session_id": "sess-1"})
    return store


def add_finding(target, name: str = "x", verdict: str | None = None, *, si: str = SI,
                root_cause: str | None = None, content: str | None = None) -> EventStore:
    """A finding drafted at `findings/<si>-<name>.md`, reviewed with `verdict` when given. With `content` the review
    names the draft and the sha of that content, as a recorded review does."""
    store = store_of(target)
    draft = f"findings/{si}-{name}.md"
    store.apply({"kind": "finding.add", "title": name, "severity": "low", "draft": draft, "artifact": draft,
                 "scope_item": si, "root_cause": root_cause or name})
    if verdict:
        judged = {} if content is None else {"draft": draft, "draft_sha": hashlib.sha256(content.encode()).hexdigest()}
        store.apply({"kind": "finding.review", "id": store.state["findings"][-1]["id"], "verdict": verdict,
                     "note": "gap", **judged})
    return store


def said_of(g) -> str:
    """What gate `g` says whole: its step, then each part beneath it under its label."""
    return "\n".join((g["next_step"], *(f"{c['label']}: {c['value']}" for c in GA.shown(g))))


def open_gate(target, si: str, gate_kind: str, next_step: str, *, actor: str | None = None, **extra) -> str:
    """A `gate_kind` gate on `si` opened by `actor`, a worker's with its session's stamp; returns its `next_step`."""
    store = store_of(target)
    store.apply({"kind": "gate.open", "scope_item": si, "gate_kind": gate_kind, "next_step": next_step, **extra},
                actor=actor, stamp=stamp_of(store, actor))
    return next_step


def decide(target, si: str, status: str, next_step: str | None = None, **extra) -> None:
    """Ask for the operator's decision on a gate of `si`. It takes effect once a coordinator admits the request, or
    `admitted` stands in for one."""
    store_of(target).apply(requested([_decision(si, status, next_step, extra)]), actor="operator")


def decided(target, si: str, status: str, next_step: str | None = None, **extra) -> None:
    """The operator's decision written at once, for a test with no coordinator. What a gate kind's decision does
    beside it does not happen."""
    store_of(target).apply(_decision(si, status, next_step, extra), actor="operator")


def admitted(target) -> None:
    """The admit step of a run, for a test with no coordinator. A decision is written alone, without what its gate's
    kind does on one, and a named ask that stands stays recorded."""
    s = store_of(target)
    try:
        list(Commands(s.dir, s, lambda _: None).admit(
            "-", held_grant(s), lambda g, ev: GK.Decision([{**ev, "next_step": g["next_step"]}], 0, None)))
    finally:
        if s is not target:
            s.close()


def _decision(si: str, status: str, next_step: str | None, extra: dict) -> dict:
    return {"kind": "gate.decide", "scope_item": si, "status": status, **extra,
            **({"next_step": next_step} if next_step is not None else {})}


def steer(target, si: str, text: str, *, actor: str | None = "operator") -> None:
    """A steer of `si` (or `*`, every target), recorded as `actor` (None: the coordinator's)."""
    store_of(target).apply({"kind": "steer", "scope_item": si, "text": text}, actor=actor)


def result_read(claim: Callable[[], tuple[str, Callable[[bool], None] | None] | None]) -> str | None:
    """What a tool result reads through `claim` (`SessionInbox.poll`), its claim settled as sent; None when there is
    none."""
    if (claimed := claim()) is None:
        return None
    text, settle = claimed
    if settle is not None:
        settle(True)
    return text


def result_reads(c: Coordinator, si: str) -> Callable[[], str | None]:
    """What the session of row `si` reads at a tool result: each call of it stands for one result (`result_read`)."""
    claim = c.inbox.poll(si)
    return lambda: result_read(claim)


def on_row(d, word: str, si: str = SI, **args: Any) -> str:
    """What the operator's `/word si` answers, run through the command registry as the CLI runs it. Raises
    `CommandError` when it is refused."""
    from fixtures.frozen import frozen_cfg

    from magi.commands import Ctx, execute
    from magi.commands.runs import RunManager
    ctx = Ctx(root=Path(d).parents[1], eng_dir=Path(d), source="cli", runs=RunManager(), cfg=frozen_cfg,
              docker=lambda: None)
    try:
        return execute(ctx, word, {"target": si, **args}, confirm="yes")
    finally:
        ctx.close()


def submit_live(d, cmd: dict) -> str:
    """What the operator is told of the live command `cmd`, submitted as the CLI does."""
    if cmd["cmd"] in ("hold", "reopen"):
        return on_row(d, cmd["cmd"], cmd["target"])
    st = EventStore(d)
    try:
        return submit(d, cmd, st)
    finally:
        st.close()


def tool_request(tool: str = "grpcurl", why: str = "call the gRPC reflection API", *, si: str = SI,
                 packages: tuple[str, ...] = (), project: RQ.ProjectVenv | None = None) -> dict:
    """The `gate.open` a worker's `tool_request` records: for `project`, else for `packages` (Debian's), else for the
    manifest tool `tool`."""
    wanted = project if project is not None else list(packages) if packages else PV.manifest()[tool]
    return PV.request_gate(si, wanted, why)


def tool_gate(target, status: str | None = None, *, si: str = SI, **request) -> str:
    """A worker's `tool` gate on `si`, seeded here, for `request` (`tool_request`'s arguments), decided `status` when
    given; returns the gate's step."""
    seed(target, si)
    ev = tool_request(**request, si=si)
    store_of(target).apply(ev)
    if status:
        decide(target, si, status)
    return ev["next_step"]


def release_row(target, si: str = SI) -> None:
    """The handler row of `si` returned to idle with no ending named."""
    store_of(target).apply({"kind": "handler.return", "scope_item": si, "status": "idle", "summary": "interrupted"})


def open_gates(target, kind: str | None = "operator") -> list[dict]:
    """The open gates of `kind`, or of every kind when None. A decided gate that is not closed yet is open too."""
    return [g for g in store_of(target).state["gates"]["open"] if kind is None or g["kind"] == kind]


_POC_SHA = "a" * 64


def _cve_fact(cve, exploit="poc", vetting="reads /etc/passwd only; contacts nothing"):
    """What the `record_map` of a cve helper records: one CVE fact on 10.0.0.5."""
    poc = f"; poc: {cve}.py; sha256: {_POC_SHA}" if exploit != "none" else ""
    return {"kind": "map.upsert_host", "host": "10.0.0.5", "source": f"https://www.cve.org/CVERecord?id={cve}",
            "facts": [{"what": cve, "value": f"range: 2.4.49; exploit: {exploit}{poc}; vetting: {vetting}"}]}


# ---------------------------------------------------------------- scripts, planners and waits

Script = Callable[[str, dict], dict]


def verdict(file: str, verdict: str = "accept", reasoning: str = "ok") -> dict:
    return {"file": file, "verdict": verdict, "reasoning": reasoning}


def row_verdict(si: str = SI, verdict: str = "accept", reasoning: str = "the work shown supports it") -> dict:
    """A verdict on the coverage verdict row `si` carries, as a verdict review gives it."""
    return {"row": si, "verdict": verdict, "reasoning": reasoning}


def verdicts(*items: str | tuple[str, ...] | dict) -> dict:
    """A reviewer's answer, one verdict per item: a file name is accepted, a tuple is `(file, verdict[, reasoning])`
    and a dict is kept."""
    return {"verdicts": [verdict(i) if isinstance(i, str) else i if isinstance(i, dict) else verdict(*i)
                         for i in items]}


def handback(summary: str = "ok", /, *, emit: Sequence[dict] | None = None, **fields: Any) -> dict:
    """A worker's answer that hands back `summary` with `fields`, after recording the ledger events `emit`."""
    return {"handback": {"summary": summary, **fields}, **({} if emit is None else {"emit": list(emit)})}


def _closing(role, call):
    """The default answers of a close-out: the reporter hands back and a reviewer accepts. In a verdict review it
    accepts the verdict its row carries too, and the drafts beside it, so that the verdict is judged."""
    if role == "reporter":
        return handback("ok")
    if VERDICT not in (call.get("review_kinds") or ()):
        return verdicts(*DELIV)
    return verdicts(*DELIV, *map(pod_path, call.get("review_copies") or ()), row_verdict(call["held_for"]))


def _clean_handler(role, call):
    """Handlers hand back clean; every other role answers as in `_closing`."""
    return handback("ok", coverage_verdict="clean") if role == "handler" else _closing(role, call)


CLEAN = handback("done", coverage_verdict="clean")


def runner_down() -> RunnerUnavailable:
    """The failure of a session whose runner container is gone, for a script to answer or a step to raise."""
    return RunnerUnavailable("container magi-runner-pi not found")


def _answer_of(answer: Any, call: dict) -> Any:
    """What a script step answers `call` with: an exception is raised and a callable is called with the call."""
    if isinstance(answer, BaseException):
        raise answer
    return answer(call) if callable(answer) else answer


def role_script(role: str, *answers: Any, base: Script = _closing,
                when: Callable[[dict], bool] | None = None) -> tuple[Script, list[dict]]:
    """A script whose n-th `role` session answers `answers[n]`, the last one repeating, and whose other calls `base`
    answers. With `when` only the sessions it admits count. Returns the script and the list of the counted calls."""
    calls: list[dict] = []

    def script(r: str, call: dict) -> dict:
        if r != role or (when is not None and not when(call)):
            return base(r, call)
        calls.append(call)
        return _answer_of(answers[min(len(calls), len(answers)) - 1], call)
    return script, calls


def handler_script(*answers):
    """`role_script` of the handler sessions."""
    return role_script("handler", *answers)


def reviewer_script(*answers: Any, base: Script = _closing) -> tuple[Script, list[dict]]:
    """`role_script` of the reviews of a target; the reviews of deliverables answer as `base` does."""
    return role_script("reviewer", *answers, base=base, when=lambda call: "Deliverable" not in call["objective"])


def deliverable_script(*reviews: Any, reporter: Callable[[dict], Any] = lambda call: handback("ok")
                       ) -> tuple[Script, list[dict]]:
    """A script whose handlers close clean and whose n-th review of one document answers `reviews[n]`, the last one
    repeating. Returns it and the list that gathers the calls of those reviews."""
    calls: list[dict] = []

    def script(role: str, call: dict) -> dict:
        if role == "reporter":
            return reporter(call)
        if role != "reviewer" or "Deliverable" not in call["objective"]:
            return _clean_handler(role, call)
        calls.append(call)
        nth = sum(1 for x in calls if x["objective"] == call["objective"])
        return _answer_of(reviews[min(nth, len(reviews)) - 1], call)
    return script, calls


def named_documents(call: dict) -> list[str]:
    """The pod paths a deliverable review's objective names."""
    return call["objective"].split(": ", 1)[1].split(", ")


def reviewed(calls: Sequence[dict]) -> list[str]:
    """The document each of the deliverable reviews `calls` judged: one session reviews one."""
    return [call["objective"].split(": /workspace/", 1)[1] for call in calls]


def verdicts_on(call: dict, sent_back: Mapping[str, tuple[str, ...]] | None = None) -> dict:
    """A deliverable review's answer: an accept on each document its objective names, but for those `sent_back` maps
    by file name to `(verdict, reasoning)`."""
    sent_back = sent_back or {}
    return verdicts(*((f, *sent_back[posixpath.basename(f)]) if posixpath.basename(f) in sent_back else f
                      for f in named_documents(call)))


def scout_answer(*hosts: dict, ports: Sequence[str] = (), summary: str = "mapped") -> Callable[[dict], dict]:
    """A scout's answer: it maps `hosts` (`map.upsert_host` fields), and `ports` on its own scope item, and hands
    back."""
    def answer(call: dict) -> dict:
        emit = [{"kind": "map.upsert_host", **h} for h in hosts]
        if ports:
            emit.append({"kind": "map.upsert_host", "host": call["scope_item"], "ports": list(ports)})
        return handback(summary, emit=emit)
    return answer


def scout_script(*answers: Any, base: Script = _clean_handler) -> tuple[Script, list[dict]]:
    """`role_script` of the scout sessions, each of which hands back `mapped` when no answer is given."""
    return role_script("scout", *(answers or (scout_answer(),)), base=base)


def part_of(call: dict) -> list[str]:
    """The hosts of the part of a list or a range the scout of `call` is given, none for any other."""
    return re.findall(r"^- \d+\. (\S+): ", call["objective"], re.MULTILINE)


def reads_part(call: dict) -> dict:
    """A scout's answer: a reading of each host of its part, and its hand-back."""
    return handback("done", emit=[{"kind": "inventory.upsert", "asset": h, "read": "a page, nothing stands out"} for h in part_of(call)])


def by_binding(answers: Mapping[str, Any], default: Any = None) -> Callable[[dict], Any]:
    """A script step that answers by the session's binding: `answers[binding]`, else `default`."""
    return lambda call: _answer_of(answers.get(call["binding"], default), call)


def hold_role(rt: FakeRuntime, role: str) -> asyncio.Event:
    """Every `role` session of `rt` stays in flight until the returned event is set."""
    rt.role_block[role] = hold = asyncio.Event()
    return hold


class Startup:
    """What holds sessions in their startup, before they open (`hold_start`): `entered` is set once a session waits
    there, and `set()` lets them through."""

    def __init__(self) -> None:
        self.entered, self._through = asyncio.Event(), asyncio.Event()

    async def wait(self) -> None:
        self.entered.set()
        await self._through.wait()

    def set(self) -> None:
        self._through.set()


def hold_start(rt: FakeRuntime, role: str) -> Startup:
    """Every `role` session of `rt` waits in its startup, before it opens, until the returned hold lets it through."""
    rt.starting[role] = hold = Startup()
    return hold


class Turnstile:
    """A hold that lets one waiting session through at each `turn()`, in the order they came to it."""

    def __init__(self) -> None:
        self._turns = asyncio.Semaphore(0)

    async def wait(self) -> None:
        await self._turns.acquire()

    def turn(self, sessions: int = 1) -> None:
        for _ in range(sessions):
            self._turns.release()


def hold_in_turn(rt: FakeRuntime, role: str) -> Turnstile:
    """Every `role` session of `rt` stays in flight until a `turn()` of the returned turnstile lets it through."""
    rt.role_block[role] = hold = Turnstile()
    return hold


def hold_handlers(rt: FakeRuntime) -> asyncio.Event:
    """Every handler session of `rt` stays in flight until the returned event is set."""
    return hold_role(rt, "handler")


def hold_target(rt: FakeRuntime, target: str) -> asyncio.Event:
    """The worker on `target` stays in flight until the returned event is set."""
    rt.block[target] = hold = asyncio.Event()
    return hold


def calls_of(rt, role: str, key: str | None = None) -> list:
    """The calls `rt` served for `role`, in order (`key`: only that field of each)."""
    calls = [x for x in rt.calls if x["role"] == role]
    return calls if key is None else [x[key] for x in calls]


def roles_of(rt) -> list[str]:
    return [x["role"] for x in rt.calls]


def wids_of(rt, si: str) -> list[str]:
    """The worker ids `rt` gave the handler sessions of `si`, in the order they started."""
    return [x["worker_id"] for x in calls_of(rt, "handler") if x["scope_item"] == si]


def verdict_said(res: Result) -> str:
    """The end `magi run` printed, which is all its standard output holds: its log goes to standard error."""
    return res.stdout.removesuffix("\n")


def ran_closeout(rt) -> bool:
    """Whether `rt` served a close-out worker (the reporter or a reviewer)."""
    return bool({"reporter", "reviewer"} & set(roles_of(rt)))


class FakePlanner:
    """A planner whose brief intake answers `intake`: None is no answer, a callable gets `(eng, brief)`. A turn of its
    session does nothing but leave its cause in `wakes`."""

    def __init__(self, *, intake: Any = None):
        self.answer = intake
        self.calls: list[str] = []
        self.asked: dict[str, list[str]] = {"intake": []}
        self.wakes: list[Wake | Said] = []

    async def intake(self, eng: Engagement, work: WorkProfile, owner: OwnerProfile, brief: str) -> BriefIntake | None:
        self.calls.append("intake")
        self.asked["intake"].append(brief)
        answer = self.answer
        if callable(answer):
            answer = answer(eng, brief)
            if inspect.isawaitable(answer):
                answer = await answer
        if isinstance(answer, BaseException):
            raise answer
        return BriefIntake.model_validate(answer) if isinstance(answer, dict) else cast(Any, answer)

    async def turn(self, cause: Wake | Said) -> Turned:
        self.wakes.append(cause)
        return Turned()


# Every handler session costs $6 (`cost_lab`'s ceiling is $10).
costly_handler, _ = handler_script({**CLEAN, "usage": Usage(input_tokens=10, output_tokens=1, cost_usd=6.0)})


def cost_lab(tmp_path, hosts=("10.0.0.5", "10.0.0.6", "10.0.0.7"), **budgets):
    """A lab with a $10 ceiling that runs one handler at a time; `budgets` override or add to those."""
    return lab(tmp_path, hosts=list(hosts), budgets={"max_cost_usd": 10, "max_concurrent_handlers": 1, **budgets})


def in_flight(c, si: str = SI, task: Any = None) -> str:
    """A handler of `si` in flight on `c` with no session behind it, `task` its task (None: one that never ends).
    Returns its key in the table of works, for a test to end it."""
    work = Work(HANDLER + si, lambda: asyncio.sleep(0))
    work.task = task or cast(asyncio.Task, SimpleNamespace(done=lambda: False, cancel=lambda: True))
    c.effects.works[work.key] = work
    return work.key


@contextmanager
def in_turn(c, si: str = SI) -> Iterator[None]:
    """For the block the worker of `si` is still in its turn, so the resume a decided gate asks for waits."""
    key = in_flight(c, si)
    try:
        yield
    finally:
        del c.effects.works[key]


async def drive_ticks(c, ticks: int) -> None:
    """Seed, then tick and drain `ticks` times without ending the run."""
    SD.seed(c)
    for _ in range(ticks):
        await c.tick()
        await c.drain()


async def _allocate_and_settle(c) -> None:
    """One allocation as a tick runs it, then the end of the sessions it started, their hand-backs recorded."""
    ST.allocate(c)
    await c.effects.drain(None)


def read_stop(c: Coordinator, *, now: bool = False) -> None:
    """The operator's `stop` (`now`: `stop now`) recorded and read at once, at the point of the pass the caller stands
    at."""
    append_command(c.eng_dir, {"cmd": "stop", "now": now})
    c.poll_commands()


async def ticked(c: Coordinator) -> str:
    """What a pass of `c` returns, taken again while its rows' steps start pipeline runs. Every session and review it
    started is then run to its end, and the planner's turn settled."""
    def runs() -> int:
        return len(c.store.log.events(kinds=("pipeline.run",)))
    before, status = -1, ""
    while before != runs():
        before, status = runs(), await c.tick()
        if looks := list(c.effects.driving.values()):
            await asyncio.wait(looks)
    await asyncio.gather(*c.workers.values(), *c.reviewing.values(), return_exceptions=True)
    await turn_settled(c)
    if (look := c.effects.works.get(REAP)) is not None:        # the end of a loop would cut it
        await asyncio.wait({look.task})
        await asyncio.sleep(0)
    return status


async def run_until(c, cond: Callable[[], object], timeout: float = 10.0) -> asyncio.Task:
    """Start `c.run()` as a task and return it once `cond()` holds."""
    runner = asyncio.create_task(c.run())
    await eventually(cond, timeout)
    return runner


async def settle_helpers(c, *, timeout: float = 10.0) -> None:
    """Start the helpers booked on `c` as its pass does, and settle works until no booking runs."""
    async def settle() -> None:
        while HS.running(st := c.store.state):
            H.start_booked(c, st)
            await c.effects.drain(0.01)
    await asyncio.wait_for(settle(), timeout)


def handler_tools(c, call: dict) -> Callable[..., Awaitable[str]]:
    """The tools of the handler session `call` opened, as its hub serves them: `await tools(name, **arguments)` is a
    call's text."""
    ctx = WorkerContext(call["worker_id"], "handler", call["scope_item"], c.store, c.exec(), c.rt.skills)
    ctx.no_helper, ctx.pass_due = call["no_helper"], c.pass_due
    return async_text_caller(build_worker_mcp(ctx))


POSITIONS = ("act", "upto")     # the fields of a record that name a ledger position, which a pass may write itself
POSITION_MAPS = ("told",)       # the fields that map names to ledger positions (`session.read`'s decisions told)


class Tick(NamedTuple):
    """One pass on a coordinator built on a cut (`tick_at`). `started` is what its start wrote there, such as the
    release of a session left open, and `wrote` what the pass wrote, with positions counted past those."""
    started: list[dict]
    wrote: list[dict]
    said: Any


def written(events: Sequence[Mapping[str, Any]], after: int) -> list[dict]:
    """`events`, the log after position `after`, without what differs between a ledger and a cut of it: their position
    and time go, and a position past `after` that a record names is counted from it (`+n`)."""
    def at(v: Any) -> Any:
        return f"+{v - after}" if isinstance(v, int) and v > after else v
    return [{k: at(v) if k in POSITIONS else {n: at(p) for n, p in v.items()} if k in POSITION_MAPS else v
             for k, v in e.items() if k not in ("seq", "ts")} for e in events]


def cut_coordinator(src: Path, dest: Path, seq: int, rt: Any = None, **kw: Any) -> Coordinator:
    """A coordinator restarted on the engagement `src` as it stood after ledger event `seq`, the cut built at
    `dest`."""
    # imported here: `magi run`'s subprocess tests load this module without `conftest.py`'s paths
    from plannercheck.replay import cut
    return coordinator(cut(Path(src), Path(dest), seq), idle_runtime() if rt is None else rt, **kw)


def tick_at(src: Path, dest: Path, seq: int, take: Callable[[Coordinator], Any], rt: Any = None, **kw: Any) -> Tick:
    """What one pass, `take(c)`, writes on a coordinator restarted on `src` cut after event `seq`. `written(events,
    seq)` is the same of a live coordinator, to compare it with."""
    c = cut_coordinator(src, dest, seq, rt, **kw)
    try:
        started = c.store.state["last_seq"]
        said = take(c)
        evs = c.store.log.events(seq)
        return Tick(written([e for e in evs if e["seq"] <= started], seq),
                    written([e for e in evs if e["seq"] > started], started), said)
    finally:
        c.close()
