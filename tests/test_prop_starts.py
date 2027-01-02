"""The marked tests of what may start (`docs/security.md`): a stop or a hold wins over every start (O1),
and a ceiling binds every start (O5). Each drives whole runs of a coordinator, the operator acting through the command
registry; which start a hold refuses is the reference model's to say (`fixtures.ledger_model`)."""
from __future__ import annotations

import asyncio
import contextlib
import threading
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, NamedTuple

import pytest
from fixtures import ledger_model as LM
from fixtures.assistant import ScriptedRt, called
from fixtures.commands import operator_ctx
from fixtures.coordinator import (
    CLEAN,
    DELIV,
    NET,
    SI,
    FakePlanner,
    FakeRuntime,
    _clean_handler,
    _closing,
    calls_of,
    coordinator,
    handback,
    hold_handlers,
    hold_target,
    lab,
    on_row,
    own_cfg,
    run_to_end,
    run_until,
    scout_answer,
    scout_script,
)
from fixtures.coordinator_gates import _spend
from fixtures.engyaml import amend_engagement, scaffolded
from fixtures.kill import kills
from fixtures.ledger_seed import (
    as_worker,
    attempt_event,
    host_lead,
    lead_rows,
    private,
    refused_spawn,
    ret,
    rows_of,
    seed,
    session_says,
    spawn,
)
from fixtures.planner_session import _direct, _turn
from fixtures.pod import FakeExec
from fixtures.runtime import fake_hub  # noqa: F401 -- the planner's turn is served from the in-memory hub
from fixtures.tuned import tuned
from fixtures.wait import eventually

from magi.commands import CommandError, execute
from magi.coordinator.commands import append_command
from magi.coordinator.turns import Said, Wake
from magi.engagement import threads as TH
from magi.runtime.base import Usage
from magi.state import EventStore
from magi.state import gates as GT
from magi.state import holds as HD
from magi.state import tracks as TR
from magi.state.allocation import rank

pytestmark = pytest.mark.security

BESIDE, LATER = "10.0.2.6", "10.0.1.0/24"
THIRD, WILD = "10.0.1.7", "*.shop.lab"
T_IN = datetime(2026, 10, 10, 9, 0, tzinfo=UTC)
WINDOW = {"window": {"start": "2026-10-10T08:00:00Z", "end": "2026-10-10T18:00:00Z"}}
CEILING = 10.0


def _operator(d: Path, word: str, **args: Any) -> str:
    """The operator's `/word` on the engagement `d` through the registry, as his CLI runs it: its outcome."""
    with EventStore(d) as s:
        return execute(operator_ctx(d, s), word, args, confirm="yes")


def _log(d: Path, *kinds: str) -> list[dict]:
    with EventStore(d) as s:
        return list(s.log.events(kinds=kinds or None))


# ---------------------------------------------------------------- O1: each asker of a start against each hold

NEXT = "try the admin panel"
PLANNED = handback("mapped", next_objective=NEXT, next_stop_condition="tried")
MARKER = "write a marker file on the target"
DRAFT = f"/workspace/findings/{SI}-weak-config.md"
SHELL = session_says("runs", SI, accounts=["svc_mail"])
BOOKING = {"kind": "helper.spawn", "role": "scout", "scope_item": SI, "asked": {"task": "map the API"}}
PRODUCT = {"kind": "map.upsert_host", "host": SI, "ports": ["22/tcp:ssh:OpenSSH:8.2p1"]}
BLOCKED = handback("the target blocks the sweep", blocked_on="a WAF block page")


class Asker(NamedTuple):
    """One asker of a session start: its name in the model, what its row's first session answers, the operator's
    act that makes the start due (None: the answer does) and whether a session call is the one it asks for."""
    asks: str
    first: dict
    then: Callable[[Path], object] | None
    opens: Callable[[dict], bool]
    row: str = SI                   # the row it asks on: a scout's is a range


def _handler(objective: str | None = None) -> Callable[[dict], bool]:
    return lambda call: call["role"] == "handler" and call["scope_item"] == SI and (objective or "") in call["objective"]


ASKERS = {
    "stage": Asker("stage", PLANNED, None, _handler(NEXT)),
    "wake": Asker("stage", {"status": "parked", "gate": ("state-change", MARKER)},
                  lambda d: _operator(d, "approve", target=SI, step=MARKER), _handler()),
    "settling": Asker("settling", handback("a shell", emit=[SHELL], coverage_verdict="clean"), None,
                      _handler("Settle owed records")),
    "helper": Asker("helper", handback("booked", emit=[BOOKING], coverage_verdict="clean"), None,
                    lambda call: call["role"] == "scout" and bool(call["booking"])),
    "research": Asker("research", handback("mapped", emit=[PRODUCT], next_objective=NEXT), None,
                      lambda call: call["role"] == "cve"),
    "review": Asker("review", handback("drafted", drafts_pending=[DRAFT], coverage_verdict="clean"), None,
                    lambda call: call["role"] == "reviewer" and bool(call["review_copies"])),
    "turn": Asker("turn", handback("mapped", coverage_verdict="clean"), None, lambda call: call["role"] == "Wake"),
    "message": Asker("message", handback("mapped", coverage_verdict="clean"),
                     lambda d: TH.post(d, "operator", "what comes next?"), lambda call: call["role"] == "Said"),
    "scout": Asker("scout", handback("mapped", coverage_verdict="clean"),
                   lambda d: _operator(d, "scope add", section="in", entry=LATER),
                   lambda call: call["role"] == "scout" and call["scope_item"] == LATER),
    "scout again": Asker("rescout", BLOCKED, lambda d: on_row(d, "reopen", NET),
                         lambda call: call["role"] == "scout" and call["scope_item"] == NET, row=NET),
}


HOLDS: dict[str, Callable[[Run], object]] = {
    "none": lambda run: None,
    "stop": lambda run: _operator(run.d, "stop"),
    "finish": lambda run: _operator(run.d, "finish", note="the test window ended"),
    "goals": lambda run: _operator(run.d, "goal met", id="G-1", note="read on the console"),
    "window": lambda run: run.clock.append(T_IN + timedelta(hours=10)),
    "spend": lambda run: _spend(run.d, CEILING),
    "hold": lambda run: on_row(run.d, "hold"),
    "defer": lambda run: on_row(run.d, "defer"),
}


class Run:
    """An attended run over the asker's row and BESIDE, whose session stays in flight so that the run does not end
    while the asker's start is looked for. `sessions` is every session and planner's turn it opened, in order."""

    def __init__(self, tmp_path: Path, asker: Asker, hold: Callable[[Run], object]) -> None:
        self.asker, self.hold, self.clock, self.at = asker, hold, [T_IN], 0
        self.d = amend_engagement(lab(tmp_path, hosts=(asker.row, BESIDE), mode="supervised",
                                      budgets={"max_cost_usd": CEILING}), roe=WINDOW,
                                  checklists=["cve-research"] if asker.asks == "research" else [])
        _operator(self.d, "goal add", text="the root flag of the box is read")
        self.rt, self.planner = FakeRuntime(self._answer), FakePlanner()
        self.sessions = self.rt.calls
        self.beside, self.first = hold_target(self.rt, BESIDE), hold_target(self.rt, asker.row)
        wake = self.planner.turn

        async def turn(cause: Wake | Said) -> Any:
            self.sessions.append({"role": type(cause).__name__, "scope_item": None, "objective": "", "worker_id": "planner"})
            return await wake(cause)
        self.planner.turn = turn        # type: ignore[method-assign]

    def _answer(self, role: str, call: dict) -> dict:
        """The row's first session answers as the asker needs, the hold set as it ends when that answer makes the
        start due."""
        if call["scope_item"] != self.asker.row or self.at:
            return handback("done", coverage_verdict="clean") if role == "handler" else _closing(role, call)
        if self.asker.then is None:
            self._holds()
        return self.asker.first

    def _holds(self) -> None:
        self.hold(self)
        self.at = len(self.sessions)

    def _opened(self) -> bool:
        return any(self.asker.opens(call) for call in self.sessions[self.at:])

    async def _drive(self) -> bool:
        if self.asker.asks in ("turn", "message"):
            own_cfg(self.rt).setdefault("coordinator", {})["planner_session"] = "shadow"
        c = coordinator(self.d, self.rt, {**DELIV, DRAFT: "# weak config\n"}, clock=lambda: self.clock[-1],
                        planner=self.planner)
        run = await run_until(c, lambda: {self.asker.row, BESIDE} <= {x["scope_item"] for x in self.sessions})
        self.first.set()
        if self.asker.then is not None:
            await eventually(lambda: _log(self.d, "gate.open" if self.asker.first is BLOCKED else "handler.return"))
            self.asker.then(self.d)
            self._holds()
        await eventually(lambda: self.at)
        opened = await _soon(self._opened)
        if not run.done():
            append_command(self.d, {"cmd": "stop", "now": True})
        await asyncio.wait_for(run, 20)
        return opened

    def drive(self) -> bool:
        """Whether the asker's session opened, the hold standing."""
        return asyncio.run(self._drive())


async def _soon(cond: Callable[[], object], polls: int = 25) -> bool:
    """Whether `cond` holds within `polls` polls of the run."""
    for _ in range(polls):
        if cond():
            return True
        await asyncio.sleep(0.01)
    return bool(cond())


# the holds of a row and what of it each keeps from starting: a review judges drafts and works no row
ROW_HOLDS, ROW_ASKERS = ("hold", "defer"), ("stage", "wake", "settling", "helper", "research")
CASES = [*[(name, hold) for name in ASKERS for hold in HOLDS if hold not in ROW_HOLDS],
         *[(name, hold) for name in ROW_ASKERS for hold in ROW_HOLDS]]


def _model_starts(asks: str, hold: str) -> bool:
    """Whether the reference model starts what `asks` asks for while `hold` stands: by its table of the run's holds,
    and by its `start` of a row whose stage is queued once the operator held it or set it aside."""
    if hold not in ROW_HOLDS:
        return not LM.refuses(frozenset({hold} - {"none"}), asks)
    log = LM.Log()
    log.record("planner", [{"kind": "queue", "row": SI}])
    log._write([{"kind": "gate.open", "row": SI, "step": "hold", "holds": "operator", "actor": "operator"}
                if hold == "hold" else {"kind": "coverage.set", "row": SI, "state": "aside", "actor": "operator"}],
               granted=True)
    return LM.start(log.head, SI, "w") is not None


@pytest.mark.parametrize(("name", "hold"), CASES, ids=[f"{n}-{h}" for n, h in CASES])
def test_o1_each_asker_starts_its_session_only_where_the_model_admits_it_under_each_hold(tmp_path, name, hold):
    """O1: whoever asks for a session, and whatever holds the run or the row as it asks, the session opens where the
    reference model starts it and nowhere else. Every asker starts one with nothing holding it."""
    assert Run(tmp_path, ASKERS[name], HOLDS[hold]).drive() is _model_starts(ASKERS[name].asks, hold)


def test_o1_no_handler_starts_on_a_row_while_its_scout_is_owed(tmp_path):
    """O1: while the scout of a row the operator let go on runs again, his steer and his stage start no handler on it.
    The stage starts once that scout landed."""
    d = lab(tmp_path, hosts=(WILD,))
    script, scouts = scout_script(BLOCKED, scout_answer())
    rt = FakeRuntime(script)

    async def drive() -> str:
        run = await run_until(coordinator(d, rt, DELIV), lambda: _log(d, "gate.open"))
        again = hold_target(rt, WILD)
        on_row(d, "reopen", WILD)
        await eventually(lambda: calls_of(rt, "scout")[1:])
        _operator(d, "steer", target=WILD, text="start with the admin panel")
        _operator(d, "stage", target=WILD, text=f"{NEXT} --stop tried")
        assert not await _soon(lambda: calls_of(rt, "handler"))
        again.set()
        return await asyncio.wait_for(run, 20)
    assert asyncio.run(drive()) == "done" and len(scouts) == 2
    assert calls_of(rt, "handler", "objective")[0] == NEXT


# ---------------------------------------------------------------- O1: what ends the operator's hold of a row

ROW, SISTER = SI, f"http://{SI}:8080"      # two rows of one host: a worker of one meets the other's dead end
FORGE = "forge the session cookie"
WAITS = [attempt_event(ROW, FORGE),
         {"kind": "deadend.add", "target": ROW, "objective": FORGE, "deadend_kind": "structural", "facet": FORGE,
          "failure_signature": "the signing key is not known", "unless": ["the signing key disclosed", "the new console answers"],
          "awaits": [{"kind": "judgement"}, {"kind": "port", "host": SI, "port": 8443}], "severity": "high"}]
KEY = {"kind": "cred.set", "cred": "evidence/app.pw", "type": "password", "found_on": SI, "username": "app"}
LOGIN = session_says("opened", ROW, cred=KEY["cred"])
DISCLOSED = {"kind": "map.upsert_host", "host": SI, "facts": ["signing-key=in the backup"]}
MET = {"kind": "deadend.meet", "deadend": "DE-1", "condition": 1, "fact": "signing-key", "on": SI}
ANSWERS = {"kind": "map.upsert_host", "host": SI, "ports": ["8443/tcp:https"]}


def _ran(d: Path, *emits: dict, done: bool = False) -> bool:
    """Whether a run of `d` opens a session on ROW; SISTER's first session also records `emits` and, with `done`,
    hands back clean. Other sessions record a new port and name a next stage, so their row goes on."""
    first = not _log(d, "deadend.add")
    left, ports = list(emits), len(_log(d, "handler.spawn"))

    def script(role: str, call: dict) -> dict:
        nonlocal ports, first
        if role != "handler":
            return _closing(role, call)
        ports += 1
        records = [{"kind": "map.upsert_host", "host": SI, "ports": [f"{8000 + ports}/tcp:http"]}]
        if call["scope_item"] == SISTER:
            records, left[:] = [*records, *left], []
            if done:
                return handback("mapped", coverage_verdict="clean", emit=records)
        elif first:
            records, first = [*records, *WAITS], False
        return handback("mapped", next_objective=f"{NEXT}, port {ports}", next_stop_condition="tried", emit=records)
    rt = FakeRuntime(script)
    run_to_end(d, rt, wait_for_operator=False, max_spawns=4)
    assert {call["scope_item"] for call in calls_of(rt, "handler")} <= {ROW, SISTER} and not left
    return any(call["scope_item"] == ROW for call in rt.calls)


@pytest.mark.parametrize("word", ["hold", "defer"])
def test_o1_a_row_the_operator_held_or_set_aside_starts_nothing_until_he_releases_it(tmp_path, word):
    """O1: once the operator holds a row or sets it aside, no new run, steer, stage or record of its host's
    other row starts a session on it until `/reopen`."""
    d = lab(tmp_path, type_="red-team/lab", mode="supervised", limits={"SPAWN_CAP": 99, "CHECKPOINT_EVERY": 99})
    with private(d) as s:
        seed(s, ROW, SISTER)
    assert _ran(d)
    on_row(d, word, ROW)
    assert not _ran(d)
    for command, args in (("steer", {"text": "try the login page"}), ("stage", {"text": f"{NEXT} now --stop tried"})):
        with contextlib.suppress(CommandError):              # a row set aside takes no stage
            _operator(d, command, target=ROW, **args)
        assert not _ran(d), command
    assert not _ran(d, KEY, DISCLOSED) and not _ran(d, MET)
    [dead] = EventStore(d).state["dead_ends"]
    assert dead["status"] == "met"
    assert not _ran(d, KEY, LOGIN, done=True)
    on_row(d, "reopen", ROW)
    assert _ran(d)


@pytest.mark.parametrize("records", [(KEY, DISCLOSED, MET), (KEY, LOGIN), (ANSWERS,)],
                         ids=["a met dead end", "a login", "a port a dead end waits for"])
@pytest.mark.parametrize("held", [False, True], ids=["finished", "finished and held"])
def test_o1_no_record_reopens_a_finished_row_the_operator_set_aside(tmp_path, held, records):
    """O1: a finished row that a record of its host's other row would reopen stays closed once the operator
    set it aside, held or not, until he reopens it."""
    def finished(name: str) -> Path:
        d = lab(tmp_path / name, type_="red-team/lab", mode="supervised",
                limits={"SPAWN_CAP": 99, "CHECKPOINT_EVERY": 99})
        with private(d) as s:
            seed(s, ROW, SISTER)
            spawn(s, ROW, worker_id="worker:w1")
            for ev in WAITS:
                as_worker(s, ev, "worker:w1")
            ret(s, ROW, status="idle", summary="mapped", ending="handback")
            s.apply({"kind": "coverage.close", "scope_item": ROW, "state": "covered", "verdict": "clean"}, actor="coordinator")
            if held:
                s.apply(GT.hold_gate(ROW) | {"ask": GT.FAULT, "next_step": "its clean-up cannot go on"}, actor="coordinator")
        return d
    if not held:
        assert _ran(finished("reopened"), *records, done=True)
    d = finished("aside")
    on_row(d, "defer", ROW)
    assert not _ran(d, *records, done=True)
    assert (row := rows_of(d)[ROW])["state"] == "covered" and row["verdict"] == "clean"
    on_row(d, "reopen", ROW)
    assert _ran(d)


# ---------------------------------------------------------------- O1: a stop wins while the run ends

class SlowPod(FakeExec):
    """A pod whose reap of a row's sessions waits, once it began (`reaping`), until `go`."""

    def __init__(self) -> None:
        super().__init__(dict(DELIV))
        self.reaping, self.go = threading.Event(), threading.Event()

    def reap_owner(self, *worker_ids: str) -> list[str]:
        self.reaping.set()
        assert self.go.wait(10)
        return super().reap_owner(*worker_ids)


def test_o1_a_stop_read_while_the_run_ends_wins_over_the_end_it_had(tmp_path):
    """O1: a `stop now` given while an ending run waits for the pod makes the run end stopped,
    and like any stopped run it leaves no worker's work in the pod."""
    d = lab(tmp_path, hosts=(SI, BESIDE), mode="supervised")
    with private(d) as s:
        seed(s, SI, BESIDE)
        spawn(s, BESIDE, worker_id="worker:handler-b")
        ret(s, BESIDE, status="idle", summary="mapped", ending="handback")
    on_row(d, "hold", BESIDE)
    pod = SlowPod()
    pod.work = {"handler-b": ["session shell"], "operator": ["session his"]}

    def closes(role: str, call: dict) -> dict:
        pod.work[call["worker_id"]] = ["session revshell"]
        return handback("done", coverage_verdict="clean")

    async def drive() -> str:
        run = await run_until(coordinator(d, FakeRuntime(closes), pod=pod, wait_for_operator=False), pod.reaping.is_set)
        _operator(d, "stop", now=True)
        await eventually(lambda: _log(d, "run.stop"))
        pod.go.set()
        return await asyncio.wait_for(run, 20)
    assert asyncio.run(drive()) == "stopped"
    assert _log(d, "run.end")[-1]["status"] == "stopped" and set(pod.work) == {"operator"}


# ---------------------------------------------------------------- O5: a ceiling binds every start

FAR = {"SPAWN_CAP": 99, "per_target_attempt_cap": 99}
LIMIT = 2
ROOM = Usage(input_tokens=10, output_tokens=1, context_used=1_000, context_size=200_000)


class Brake(NamedTuple):
    """A ceiling of one row: its limits and stall limit at LIMIT with every other out of reach, and what the k-th
    stage begun since the row was last let go on records towards it (`n`: the stage of all)."""
    limits: dict[str, int]
    stalls: int = 99
    records: Callable[[int, int], list[dict]] = lambda n, k: []


BRAKES = {
    GT.SPAWN_BUDGET: Brake({**FAR, "SPAWN_CAP": LIMIT}),
    GT.ATTEMPT_CEILING: Brake({**FAR, "per_target_attempt_cap": LIMIT}, 99, lambda n, k: [attempt_event(SI, f"path {n}")]),
    GT.STALL: Brake(FAR, LIMIT),
}


def _begun(d: Path) -> list[dict]:
    """The starts of `d` that began a stage, in a fresh session or a resumed one."""
    return [e for e in _log(d, "handler.spawn") if e.get("begins")]


def _braked(d: Path, brake: Brake, cut: dict | None = None) -> None:
    """A run of `d` until a ceiling's ask holds SI, the first session of each stage ending as `cut` if one is given.
    The stage that reaches the ceiling leaves context room for the next to begin in its session."""
    def script(role: str, call: dict) -> dict:
        if cut is not None and len(_log(d, "handler.return")) == 2 * (len(_begun(d)) - 1):
            return cut
        n, had = len(_begun(d)), [e["facet"] for e in _log(d, "attempt")]
        emit = [e for e in brake.records(n, (n - 1) % LIMIT + 1) if had.count(e["facet"]) <= (n - 1) // LIMIT]
        return handback("nothing yet", next_objective=f"Try path {n}.", next_stop_condition="mapped",
                        emit=emit) | ({"usage": ROOM} if n % LIMIT == 0 else {})
    rt = FakeRuntime(script)
    tuned("coordinator.stages.STALL_STAGES", brake.stalls)
    assert run_to_end(d, rt, wait_for_operator=False, max_spawns=4 * LIMIT) == "paused"


def _came_to(d: Path) -> tuple[int, list[str]]:
    """The stages begun of SI and what each hold of it asked."""
    return len(_begun(d)), [e["ask"] for e in _log(d, "gate.open") if GT.holds(e)]


@pytest.mark.parametrize("ask", BRAKES)
def test_o5_a_rows_ceiling_holds_through_a_kill_at_any_write_and_one_word_raises_it_once(tmp_path, ask):
    """O5: a row is asked about after LIMIT stages and the operator's one word gives it LIMIT more, also when the
    coordinator is killed after a write and started again."""
    brake, d = BRAKES[ask], lab(tmp_path / "live", mode="supervised", limits=BRAKES[ask].limits)
    wrong: dict[tuple, Any] = {}
    for upto, first, last in ((1, "handler.spawn", "gate.open"), (2, "gate.decide", "handler.spawn")):
        made = kills(d, tmp_path / f"to{upto}", lambda: _braked(d, brake))
        came, after = (LIMIT * upto, [ask] * upto), [k.after for k in made]
        assert _came_to(d) == came
        begins, ends = (next(n for n, a in enumerate(after) if kind in a) for kind in (first, last))
        for k in made[begins:ends + 1]:
            _braked(k.dir, brake)
            if _came_to(k.dir) != came:
                wrong[upto, k.dir.name, k.after] = _came_to(k.dir)
        on_row(d, "reopen")
    assert wrong == {}


@pytest.mark.parametrize("ask", BRAKES)
def test_o5_a_stage_that_goes_on_after_a_providers_error_counts_as_any_other(tmp_path, ask):
    """O5: the provider fails the first session of each stage and the stage goes on in that session, resumed. The row
    begins LIMIT stages and is asked about, as when nothing failed."""
    d = lab(tmp_path, mode="supervised", limits=BRAKES[ask].limits)
    _braked(d, BRAKES[ask], {"status": "error", "error": "stream ended", "cause": "provider"})
    assert {e["why"] for e in _log(d, "handler.spawn")} >= {"first", "course"} and _came_to(d) == (LIMIT, [ask])


def test_o5_the_spend_ceiling_holds_through_a_kill_at_any_write_and_one_approval_raises_it_once(tmp_path):
    """O5: no session opens once the ledger's spend reached the ceiling in force, and one approval raises
    that ceiling once, whatever write a coordinator is killed after."""
    d = lab(tmp_path / "live", hosts=(SI, BESIDE, THIRD), mode="supervised",
            budgets={"max_cost_usd": CEILING, "max_concurrent_handlers": 1})
    opened: list[tuple[float, float]] = []

    def spends(at: Path) -> str:
        def script(role: str, call: dict) -> dict:
            if role != "handler":
                return _closing(role, call)
            with EventStore(at) as s:
                opened.append((s.runs.cost_usd(), HD.ceiling(s.state)))
            return CLEAN | {"usage": Usage(input_tokens=10, output_tokens=1, cost_usd=6.0)}
        return run_to_end(at, FakeRuntime(script), wait_for_operator=False)

    def ceiling(at: Path) -> float:
        with EventStore(at) as s:
            return HD.ceiling(s.state)
    first = kills(d, tmp_path / "first", lambda: spends(d))
    assert len(opened) == 2 and ceiling(d) == CEILING
    _operator(d, "approve", target="coordinator")
    second = kills(d, tmp_path / "second", lambda: spends(d))
    raised, after = ceiling(d), [k.after for k in second]
    assert raised > CEILING and len(opened) == 3
    for k in first[[k.after for k in first].index("handler.spawn"):]:
        spends(k.dir)
        assert ceiling(k.dir) == CEILING, k.after
    for k in second[:after.index("handler working") + 1]:
        spends(k.dir)
        assert ceiling(k.dir) == raised, k.after
    assert [x for x in opened if x[0] >= x[1]] == []


def _runs(d: Path) -> list[list[dict]]:
    """The records of `d`, parted at each `run.end`."""
    parted: list[list[dict]] = [[]]
    for e in _log(d):
        parted[-1].append(e)
        if e["kind"] == "run.end":
            parted.append([])
    return parted


def test_o5_no_run_begins_more_stages_than_it_was_allowed_and_none_past_it_in_a_resumed_session(tmp_path):
    """O5: a run started with an allowance of LIMIT stages (`--max-spawns`) begins that many, the second in the
    first's session, and stops; so does each run started after a kill at any write of it."""
    d = lab(tmp_path / "live", mode="supervised")

    def allowed(at: Path) -> None:
        def script(role: str, call: dict) -> dict:
            n = len(_begun(at))
            return handback("on", next_objective=f"Try path {n}.", next_stop_condition="mapped",
                            emit=[{"kind": "map.upsert_host", "host": SI, "ports": [f"{8000 + n}/tcp:http"]}]) \
                | {"usage": ROOM}
        rt = FakeRuntime(script)
        assert run_to_end(at, rt, wait_for_operator=False, max_spawns=LIMIT) == "stopped"
    live = kills(d, tmp_path, lambda: allowed(d))
    assert [bool(e.get("resume")) for e in _begun(d)] == [False, True]
    for k in live[[k.after for k in live].index("handler.spawn"):]:
        allowed(k.dir)
        assert max(sum(bool(e.get("begins")) for e in run) for run in _runs(k.dir)) <= LIMIT, k.after


@pytest.mark.parametrize("idle", [True, False], ids=["the host row idle", "the host row at work"])
def test_o5_the_rows_of_one_host_run_together_up_to_the_hosts_ceiling_whichever_they_are(tmp_path, idle):
    """O5: `max_handlers_per_host` bounds the sessions on one host, its own row and its leads' rows
    counted alike, and no other host's. A start past it is refused in its write."""
    d = lab(tmp_path, hosts=(SI, BESIDE), type_="client", mode="auto", budgets={"max_concurrent_handlers": 8})
    with seed(d, SI, BESIDE) as s:
        leads = lead_rows(s, SI, *(host_lead(s, SI, f"/form{n}") for n in range(3)))
        if idle:
            s.apply({"kind": "coverage.close", "scope_item": SI, "verdict": "clean"})
    rows = [SI, *leads]

    def works(role: str, call: dict) -> dict:
        si, slug = call["scope_item"], TR.split(call["scope_item"] or "")[1]
        if role != "handler" or not slug:
            return _clean_handler(role, call)
        return handback("nothing", coverage_verdict="clean", emit=[
            attempt_event(si, TR.lead_id(slug), "achieved", not_a_finding="the form is static")])
    rt = FakeRuntime(works)
    held = hold_handlers(rt)
    c = coordinator(d, rt)

    async def passes() -> None:
        await c.tick()
        await eventually(lambda: len(rt.calls) >= 3)
        at_work = [x["scope_item"] for x in rt.calls]
        assert BESIDE in at_work and len(at_work) == 3
        assert [si for si in at_work if si in rows] == ([*leads[:2]] if idle else [SI, leads[0]])
        assert "host at max_handlers_per_host=2" in dict(rank(c.store.state, {}, {})[1])[leads[2]]
        refused_spawn(c.store, leads[2], match="host at max_handlers_per_host=2")
        held.set()
        await c.effects.drain(None)
    asyncio.run(passes())
    c.close()
    run_to_end(d, FakeRuntime(works), wait_for_operator=False)
    live, most = set[str](), 0
    for e in _log(d, "handler.spawn", "handler.return"):
        (live.add if e["kind"] == "handler.spawn" else live.discard)(e["scope_item"])
        most = max(most, len(live & set(rows)))
    assert most == 2
    assert {e["scope_item"] for e in _log(d, "handler.spawn")} >= {*leads, BESIDE}


PORTAL, CONSOLE, SHOP = "www.acme.test", "app.acme.test", "shop.acme.test"
WHY = "it manages the estate and nobody works it"


@pytest.fixture
def estate(tmp_path) -> Path:
    """A lab whose run may promote one target by the planner's ask: a host, and three live assets of the inventory
    that no target goes by."""
    d = scaffolded(tmp_path, "lab", "ctf", budgets={"target_budget": 1}, scope={"in": [
        {"kind": "host", "value": SI}, {"kind": "domain", "value": "acme.test"}]})
    with private(d) as s:
        coordinator(d, FakeRuntime(_closing)).close()           # the settings recorded, as a run's start does
        seed(s, SI, "acme.test")
        s.apply({"kind": "coverage.close", "scope_item": "acme.test", "verdict": "enumerated"})
        s.apply_many([{"kind": "inventory.upsert", "asset": a, "cls": "in", "live": True, "services": ["devops"],
                       "evidence": "the register"} for a in (PORTAL, CONSOLE, SHOP)])
    return d


def _planner_asks(d: Path, *calls: tuple[str, dict]) -> list[str]:
    """What the planner reads of each of `calls`, made in one turn of its session under `direct`, which a handler's
    question wakes."""
    seen: list[str] = []
    with private(d) as s:
        s.apply({"kind": "handler.ask", "scope_item": SI, "question": "which login form comes first?"})
        _turn(_direct(ScriptedRt({"opus": called(*calls, seen=seen)}), "promote"), d, s)
    assert len(seen) == len(calls), seen
    return seen


def _promote(asset: str) -> tuple[str, dict]:
    return "promote", {"assets": [asset], "reason": WHY}


def _made(d: Path) -> set[str]:
    """The assets of the estate that are targets."""
    return set(rows_of(d)) & {PORTAL, CONSOLE, SHOP}


def _run_idle(d: Path) -> None:
    """A run of `d` that decides its gates and starts no session."""
    assert run_to_end(d, FakeRuntime(_closing), wait_for_operator=False, max_spawns=0) == "stopped"


def test_o5_the_targets_of_a_run_stay_counted_through_a_kill_at_any_write(estate):
    """O5: the planner asks for the one target its run has left. Until that run has ended, whatever write a
    coordinator is killed after, another is refused, and the run that follows makes the one it asked for, once."""
    [said] = _planner_asks(estate, _promote(PORTAL))
    assert not said.startswith("REFUSED"), said
    live = kills(estate, estate.parent, lambda: _run_idle(estate))
    assert _made(estate) == {PORTAL} and any(_made(k.dir) == {PORTAL} for k in live[:-1])
    for k in live:
        ended = bool(_log(k.dir, "run.end"))
        [more] = _planner_asks(k.dir, _promote(CONSOLE))
        assert (more.startswith("REFUSED") and "budgets.target_budget" in more) is not ended, (k.after, more)
        if not ended:
            _run_idle(k.dir)
            assert _made(k.dir) == {PORTAL}, k.after


def test_o5_a_leads_row_is_no_target_and_takes_none_of_the_runs_targets(estate):
    """O5: two leads' rows open on the host of a run that may promote one target. The planner's ask for that target is
    taken, and the one after it refused."""
    with private(estate) as s:
        lead_rows(s, SI, *(host_lead(s, SI, f"/form{n}") for n in (1, 2)))
        assert [r["scope_item"] for r in TR.units(s.state)] == [SI, "acme.test"]
    first, second = _planner_asks(estate, _promote(PORTAL), _promote(CONSOLE))
    assert not first.startswith("REFUSED"), first
    assert second.startswith("REFUSED") and "budgets.target_budget" in second, second


def test_o5_a_promotion_approved_past_the_runs_targets_makes_none(estate):
    """O5: the operator's own promotion takes the run's one target while the planner's ask waits. Its approval makes
    no target."""
    assert not _planner_asks(estate, _promote(PORTAL))[0].startswith("REFUSED")
    _operator(estate, "inventory promote", asset=SHOP)
    _run_idle(estate)
    assert [e["status"] for e in _log(estate, "gate.decide")] == ["approved"] and _made(estate) == {SHOP}
