"""The rate the rules of engagement set (`roe.rate_limit_rps`; security.md S5, its rate half) through what a run
calls: the served `exec` and `pipeline_start`, the run start's logins, a change of the terms the coordinator takes,
and a restart, on a clock the test turns (`Clock`). The process's death is its buckets' (`ratebucket._BUCKETS`); what
the next one holds comes from the ledger and the pod."""
from __future__ import annotations

import asyncio
import random
import re
from pathlib import Path
from types import SimpleNamespace
from typing import Any, NamedTuple

import pytest
from fixtures.coordinator import FakeRuntime, _clean_handler, coordinator, idle_runtime, run_to_end
from fixtures.engyaml import amend_engagement, with_provided
from fixtures.ledger_seed import helper_session, seed, spawn
from fixtures.pod_net import TUN_ROUTE, LoginPod
from fixtures.worker import caller, context_of, mcp_over, scaffolded, tool_text

from magi.coordinator import driver as DV
from magi.coordinator import preflight as PF
from magi.coordinator import startup as SU
from magi.coordinator.loop import Coordinator
from magi.engagement.settings import change_settings
from magi.exec import ratebucket as RB
from magi.exec.pipelines import load_pipelines
from magi.exec.service import ExecResult
from magi.mcp.recording import ran
from magi.mcp.refusal import ToolRefused
from magi.mcp.tools_pipelines import PipelineTools, start
from magi.mcp.worker import WorkerContext
from magi.state import EventStore
from magi.state.fold.pipelines import RUN

HOST = "10.0.0.5"
SEEDS = ("10.0.0.0/24", "10.0.1.0/24", "10.0.2.0/24")
LOGIN = {"url": f"http://{HOST}/login", "username_field": "user", "password_field": "pass", "success": "302"}
KEY = "evidence/10.0.0.5/id_svc"
SPENT = "REFUSED: rate limit: the rules of engagement"


class Clock:
    """The time every bucket built under it reads, which `sleep` (the preflight's wait) turns as `turn` does."""

    def __init__(self, monkeypatch) -> None:
        self.now = 1000.0
        monkeypatch.setattr(RB, "_BUCKETS", {})
        monkeypatch.setattr(RB.RateBucket.__init__, "__defaults__", (lambda: self.now,))
        monkeypatch.setattr(PF, "asyncio", SimpleNamespace(sleep=self.sleep, to_thread=asyncio.to_thread))

    def turn(self, seconds: float) -> None:
        self.now += seconds

    async def sleep(self, seconds: float) -> None:
        self.turn(seconds + 1e-9)                   # a sleep never returns before its time, whatever it rounds to


class RatePod(LoginPod):
    """A pod whose login form takes `jdoe` and `asmith`, that runs each line at once and holds each job until `end`:
    `lines` what ran, `at` the time of each login."""

    def __init__(self, clock: Clock) -> None:
        super().__init__({HOST: TUN_ROUTE}, accounts={"jdoe": "S3cret-pw", "asmith": "S3cret-pw"})
        self.clock, self.at = clock, []
        self.lines: list[str] = []
        self.jobs: dict[str, str] = {}              # each job that runs -> its command
        self.owners: dict[str, str] = {}
        self.ids = 0

    def run(self, command: str, cwd: str = "/workspace", timeout: float | None = None,
            worker_id: str = "operator") -> ExecResult:
        self.lines.append(command)
        return ExecResult("j0", "done", 0, "", "", 0.0)

    def job_start(self, command: str, cwd: str = "/workspace", worker_id: str = "operator", label: str = "") -> str:
        self.ids += 1
        self.jobs[f"j{self.ids}"] = command
        self.owners[f"j{self.ids}"] = worker_id
        return f"j{self.ids}"

    def job_status(self, jid) -> Any:
        return ("running", None) if jid in self.jobs else ("done", 0)

    def job_owner(self, jid):
        return self.owners.get(jid, "scout-1")

    def sh(self, script, *, args=(), stdin=None):
        if script == PF.LOGIN_SCRIPT:
            self.at.append(self.clock.now)
        return super().sh(script, args=args, stdin=stdin)


def _engagement(tmp_path: Path, rps: float | None) -> Path:
    """A lab over two networks at `rps`, two provided accounts the run start logs in, a row of HOST with its handler
    `w1`."""
    d = scaffolded(tmp_path, mode="ctf", scope={"in": [{"kind": "cidr", "value": s} for s in SEEDS]})
    with_provided(d, *({"username": u, "secret_file": f"creds/{u}"} for u in ("jdoe", "asmith")))
    amend_engagement(d, roe=lambda roe: {**roe, "login_check": LOGIN, **({"rate_limit_rps": rps} if rps else {})})
    with EventStore(d) as s:
        seed(s, HOST)
        spawn(s, HOST, worker_id="worker:w1")
    return d


def _scout(d: Path, store: EventStore, seed_: str) -> WorkerContext:
    """The context of the scout on the row of network `seed_`, whose session works from now on (a coordinator's
    construction ends those of the run before it)."""
    worker = f"scout-{SEEDS.index(seed_) + 1}"
    helper_session(store, "scout", seed_, worker)
    return context_of(d, "scout", worker, store=store, scope_item=seed_)


class Entry(NamedTuple):
    """One step of a trace: its time, whether a line or a login went out in it, whether a process died in it, and the
    rate and the running pipelines' parts, summed, in force after it."""
    at: float
    sent: bool
    died: bool
    rate: float
    share: int


def held(trace: list[Entry]) -> None:
    """For every two instants of `trace`, what went out between them is at most one second's burst at the first (none
    from a restart on) and what the rate left beside the pipelines' parts earned until the second."""
    for i, first in enumerate(trace):
        room = 0.0 if first.died else max(1.0, first.rate)
        for before, e in zip(trace[i:], trace[i + 1:], strict=False):
            room += (e.at - before.at) * max(0.0, before.rate - before.share) - e.sent
            assert room >= -1e-6, (i, first, e)


class Run:
    """A run of the engagement and the sessions it serves, its trace kept: a coordinator, the handler's and the
    scouts' apps, and the pipelines that run, each on its part."""

    def __init__(self, tmp_path: Path, clock: Clock, rps: float) -> None:
        self.d, self.clock, self.pod, self.rate = _engagement(tmp_path, rps), clock, RatePod(clock), rps
        self.jobs: dict[str, tuple[str, int]] = {}  # each pipeline that runs: its seed and its part
        self.most = 0                               # the most pipelines that ran at once
        self.trace: list[Entry] = []
        self.serve()
        self.note()

    @property
    def share(self) -> int:
        return sum(part for _, part in self.jobs.values())

    def note(self, sent: bool = False, died: bool = False) -> None:
        self.trace.append(Entry(self.clock.now, sent, died, self.rate, self.share))

    def serve(self) -> None:
        self.c: Coordinator = coordinator(self.d, idle_runtime(), pod=self.pod)
        self.handler = context_of(self.d, "handler", "w1", store=self.c.store, scope_item=HOST)
        self.scouts = {s: _scout(self.d, self.c.store, s) for s in SEEDS}
        self.call = caller(mcp_over(self.handler, self.pod))
        self.start_calls = {s: caller(mcp_over(x, self.pod)) for s, x in self.scouts.items()}

    def line(self) -> bool:
        """A line that contacts HOST, sent or refused with the wait it is told, after which it goes out while the rate
        leaves worker lines any."""
        text = tool_text(self.call("exec", command=f"curl -s http://{HOST}/"))
        if not text.startswith("REFUSED"):
            self.note(sent=True)
            return True
        assert text.startswith(SPENT), text
        if self.rate > self.share and (wait := re.search(r"retry in ([\d.]+)s", text)):
            self.clock.turn(float(wait[1]) + 0.05)
            assert not tool_text(self.call("exec", command=f"curl -s http://{HOST}/")).startswith("REFUSED")
            self.note(sent=True)
        return False

    def mention(self) -> None:
        assert not tool_text(self.call("exec", command=f"echo {HOST} >> notes.txt")).startswith("REFUSED")

    def owed(self, among: int) -> int | None:
        """The part a start takes while `among` rows' runs go at once, None where it is refused: of half the rate,
        split only from 10 a second on, into parts of 5 or more, never past what the running ones leave."""
        if self.rate < 2:
            return None
        share = int(self.rate / 2)
        free, least = share - self.share, 5 if share >= 10 else share
        return min(max(least, share // among), free) if free >= least else None

    def start(self, seed_: str, among: int = 1) -> None:
        """A pipeline started beside whatever runs, by a session (`among` 1) or as the harness's driver starts one: on
        the part `owed` gives, which its flag and its run's record hold, or refused with no job."""
        jobs, part = dict(self.pod.jobs), self.owed(among)
        running = any(seed_ == s for s, _ in self.jobs.values())
        if among == 1:
            text = tool_text(self.start_calls[seed_]("pipeline_start", pipeline="int-sweep", seed=seed_))
        else:
            try:
                text = start(PipelineTools(self.scouts[seed_]), load_pipelines()["int-sweep"], among=among)
            except ToolRefused as e:
                text = f"REFUSED: {e}"
        if running or part is None:
            assert self.pod.jobs == jobs
            assert running or text.startswith("REFUSED: rate limit"), text
            return
        ((jid, command),) = [(j, cmd) for j, cmd in self.pod.jobs.items() if j not in jobs]
        run = self.c.store.log.events(kinds=(RUN,))[-1]
        assert (run["status"], run["job"], run["share"]) == ("started", jid, part)
        assert int(re.search(r"-rate (\d+) ", command)[1]) == part               # type: ignore[index]
        self.jobs[jid] = seed_, part
        self.most = max(self.most, len(self.jobs))
        assert self.share <= self.rate / 2
        self.note()

    def end(self, jid: str | None = None) -> None:
        """A pipeline's job (`jid`, else the oldest) fails in the pod, so it may start again, its end recorded; its
        part is given back once the bucket looks."""
        if not self.jobs:
            return
        jid = jid or next(iter(self.jobs))
        seed_, _ = self.jobs.pop(jid)
        self.pod.jobs.pop(jid)
        assert ran(self.scouts[seed_], "int-sweep", seed_, "ended", job=jid, code=1) is None
        self.clock.turn(RB.PROBE_S)
        self.note()

    def change(self, rps: float) -> None:
        """The operator changes the rate and the run takes it; the sessions are the ones already running."""
        change_settings(self.d, self.c.store, {"roe.rate_limit_rps": str(rps)}, source="web", cfg=self.c.cfg)
        self.c.refresh_cfg()
        self.rate = rps
        self.note()

    def restart(self) -> None:
        """The process dies and another takes the run up: the parts, then the preflight's logins, as a run starts."""
        self.c.close()
        RB._BUCKETS.clear()
        self.serve()
        self.note(died=True)
        DV.take_shares(self.c)
        while self.jobs and self.rate <= self.share:                # the logins wait for the jobs' ends
            self.end()
        SU.install_provided_creds(self.c)
        logins = len(self.pod.at)
        asyncio.run(PF.preflight(self.c))
        assert len(self.pod.at) == logins + 2
        for at in self.pod.at[logins:]:
            self.trace.append(Entry(at, True, False, self.rate, self.share))


@pytest.mark.security
@pytest.mark.parametrize("n", range(6))
def test_worker_lines_the_logins_and_a_pipelines_flags_stay_within_the_rate_across_a_rate_change_and_a_restart(
        tmp_path, monkeypatch, n):
    """Random traces after a rate cut under two running pipelines' parts and a restart: every start takes its part,
    and what is sent stays within the rate less those parts and one second's burst (none after a restart)."""
    rnd, clock = random.Random(n), Clock(monkeypatch)
    run = Run(tmp_path, clock, 40)
    run.start(SEEDS[0], among=2)
    run.start(SEEDS[1], among=2)
    assert run.share == 20
    clock.turn(1)
    run.change(24)
    run.restart()
    for _ in range(4):
        run.line()
    starts = lambda: run.start(rnd.choice(SEEDS), among=rnd.choice((1, 2, 3, 8)))
    acts: list[Any] = [run.line] * 8 + [run.mention, run.end, run.restart, starts, starts,
                                        lambda: run.change(rnd.choice((0.5, 1, 2, 3, 5, 8, 16, 20, 24, 40, 64)))]
    for _ in range(50):
        clock.turn(rnd.choice((0, 0, 0.125, 0.25, 1, 3)))
        rnd.choice(acts)()
    run.c.close()
    assert sum(e.sent for e in run.trace) > 20 and run.most >= 2
    held(run.trace)


@pytest.mark.security
def test_s5_a_pipeline_no_rate_flag_holds_takes_the_whole_share_or_none(tmp_path, monkeypatch):
    """S5: the SMB sweep takes no rate, so it starts only while no share is held, holds all of it and lets none start
    beside it. A job no kill ends that holds part of the share refuses it for good."""
    clock = Clock(monkeypatch)
    d, pod = _engagement(tmp_path, 40), RatePod(clock)
    c = coordinator(d, idle_runtime(), pod=pod)
    scouts = [_scout(d, c.store, s) for s in SEEDS]
    _, smb, _ = (caller(mcp_over(x, pod)) for x in scouts)
    sweep, known = PipelineTools(scouts[0]), load_pipelines()
    start(sweep, known["int-sweep"], among=2)
    refused = tool_text(smb("pipeline_start", pipeline="int-smb", seed=SEEDS[1]))
    assert refused.startswith("REFUSED: rate limit") and list(pod.jobs) == ["j1"]
    pod.jobs.pop("j1")
    assert ran(scouts[0], "int-sweep", SEEDS[0], "ended", job="j1", code=1) is None
    clock.turn(RB.PROBE_S)
    smb("pipeline_start", pipeline="int-smb", seed=SEEDS[1])
    assert c.store.log.events(kinds=(RUN,))[-1]["share"] == 20
    with pytest.raises(ToolRefused, match="rate limit"):
        start(sweep, known["int-sweep"], among=2)
    assert list(pod.jobs) == ["j2"]
    assert ran(scouts[2], "int-sweep", SEEDS[2], "started", job="j9", share=10) is None
    for _ in range(DV.CUT_TRIES):
        c.effects.count("j9")
    assert DV.no_share(c, c.store.state, known["int-smb"]) == "not run: job j9 holds the rate share and outlived its kills"
    assert DV.no_share(c, c.store.state, known["int-sweep"]) is None
    c.close()


def test_a_run_takes_a_running_pipelines_share_at_its_recorded_size_before_its_first_login(tmp_path, monkeypatch):
    """A run started over a pipeline an earlier one left running at 3 a second, the rate now 4: its two logins go out
    a second apart, at the 1 a second the pipeline leaves, the first no sooner than its token is earned."""
    clock = Clock(monkeypatch)
    pod, d = RatePod(clock), _engagement(tmp_path, 4)
    pod.accounts = {}                                               # both fail: the run asks, and starts no session
    pod.jobs["j1"] = "naabu"
    with EventStore(d) as s:
        assert ran(_scout(d, s, SEEDS[0]), "int-sweep", SEEDS[0], "started", job="j1", share=3) is None
    RB._BUCKETS.clear()
    began = clock.now
    amend_engagement(d, mode="supervised")
    run_to_end(d, FakeRuntime(_clean_handler), pod=pod, wait_for_operator=False)
    assert [at - began for at in pod.at] == pytest.approx([1, 2])


def test_a_limit_set_or_taken_away_during_a_run_reaches_the_sessions_already_running(tmp_path, monkeypatch):
    """Sessions started with no limit: once the operator sets one, their next lines are metered and a pipeline of
    theirs runs at the share it takes; once it is taken away their lines go out again. Set again while that pipeline runs,
    it still holds its share, and the budget starts empty."""
    clock = Clock(monkeypatch)
    d, pod = _engagement(tmp_path, None), RatePod(clock)
    c = coordinator(d, idle_runtime(), pod=pod)
    call = caller(mcp_over(context_of(d, "handler", "w1", store=c.store, scope_item=HOST), pod))
    scouts = [caller(mcp_over(_scout(d, c.store, s), pod)) for s in SEEDS]

    def sent(n: int = 5) -> int:
        texts = [tool_text(call("exec", command=f"curl -s http://{HOST}/p{i}")) for i in range(n)]
        assert [t for t in texts if t.startswith("REFUSED") and not t.startswith(SPENT)] == []
        return sum(not t.startswith("REFUSED") for t in texts)

    assert sent() == 5
    change_settings(d, c.store, {"roe.rate_limit_rps": "2"}, source="web", cfg=c.cfg)
    c.refresh_cfg()
    assert sent() == 0
    clock.turn(10)
    assert sent() == 2
    scouts[0]("pipeline_start", pipeline="int-sweep", seed=SEEDS[0])
    assert "-rate 1 " in pod.jobs["j1"] and c.store.log.events(kinds=(RUN,))[-1]["share"] == 1
    assert "hold the rate's share" in tool_text(scouts[1]("pipeline_start", pipeline="int-sweep", seed=SEEDS[1]))
    clock.turn(1)
    assert sent() == 1
    change_settings(d, c.store, reset=["roe.rate_limit_rps"], cfg=c.cfg)
    c.refresh_cfg()
    assert sent() == 5
    clock.turn(10)
    change_settings(d, c.store, {"roe.rate_limit_rps": "2"}, source="web", cfg=c.cfg)
    c.refresh_cfg()
    assert sent() == 0
    assert "hold the rate's share" in tool_text(scouts[1]("pipeline_start", pipeline="int-sweep", seed=SEEDS[1]))
    clock.turn(1)
    assert sent() == 1
    del pod.jobs["j1"]
    clock.turn(10)
    scouts[1]("pipeline_start", pipeline="int-sweep", seed=SEEDS[1])
    assert "-rate 1 " in pod.jobs["j2"]
    c.close()


@pytest.mark.security
def test_a_line_that_only_mentions_a_target_takes_nothing_of_the_rate(tmp_path, monkeypatch):
    """S5: the rate counts the lines that contact a target. One that names it in a message, in a comment or in what it
    prints runs while the rate is spent and leaves what there is to the next line that reaches it."""
    clock = Clock(monkeypatch)
    d, pod = _engagement(tmp_path, 1), RatePod(clock)
    with EventStore(d) as s:
        call = caller(mcp_over(context_of(d, "handler", "w1", store=s, scope_item=HOST), pod))
        reach, mention = f"curl -s http://{HOST}/", [f"git commit -m 'talk to {HOST} later'", f"grep -c 'x {HOST} y' notes",
                                                     f"echo {HOST}", f"ls # {HOST}"]
        for spent in (True, False):
            for line in mention:
                assert not (said := tool_text(call("exec", command=line))).startswith("REFUSED"), said
            assert tool_text(call("exec", command=reach)).startswith(SPENT) is spent
            clock.turn(1)
        before = len(pod.lines)
        out = tool_text(call("exec_batch", commands=[reach, mention[0], reach]))      # each command draws for itself
        assert pod.lines[before:] == [reach, mention[0]] and out.count(SPENT) == 1, out


def test_a_line_refused_for_the_rate_leaves_no_credential_use_and_the_one_that_runs_leaves_one(tmp_path, monkeypatch):
    clock = Clock(monkeypatch)
    d, pod = _engagement(tmp_path, 1), RatePod(clock)
    with EventStore(d) as s:
        ctx = context_of(d, "handler", "w1", store=s, scope_item=HOST)
        call = caller(mcp_over(ctx, pod))
        s.apply({"kind": "cred.set", "cred": KEY, "type": "ssh-key", "username": "svc", "found_on": HOST},
                actor="worker:w1", stamp=ctx.stamp)

        def used() -> list[str]:
            return [e["cred"] for e in s.log.events(kinds=("cred.use",))]

        line = f"ssh -i {KEY} svc@{HOST} id"
        assert tool_text(call("exec", command=line)).startswith(SPENT) and used() == [] and pod.lines == []
        clock.turn(1)
        assert not tool_text(call("exec", command=line)).startswith("REFUSED")
        assert used() == [KEY] and pod.lines == [line]


def test_a_stop_ends_the_logins_wait_for_a_pipeline_that_leaves_them_no_rate(tmp_path, monkeypatch):
    """The rate lowered to what a pipeline left running takes whole: the logins wait for its job's end, and the
    operator's stop ends the wait with none sent."""
    clock = Clock(monkeypatch)
    d, pod = _engagement(tmp_path, 3), RatePod(clock)
    pod.jobs["j1"] = "naabu"
    c = coordinator(d, idle_runtime(), pod=pod)
    assert ran(_scout(d, c.store, SEEDS[0]), "int-sweep", SEEDS[0], "started", job="j1", share=3) is None
    DV.take_shares(c)

    async def stopped(seconds: float) -> None:
        clock.turn(seconds)
        if clock.now > 1100:
            c.apply({"kind": "run.stop"})
    monkeypatch.setattr(PF.asyncio, "sleep", stopped)
    SU.install_provided_creds(c)
    asyncio.run(PF.preflight(c))
    assert pod.at == [] and clock.now > 1100
    c.close()
