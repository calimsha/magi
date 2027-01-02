"""The harness's own runs of the pipelines that a row's declared steps name (ADR-0036, ADR-0056).
docs/architecture/stages.md ("The first look") tells what a row is owed, and what waits for it.

- What a row is owed is read from the ledger (`asked`), and `step` is the one starter of it. The process keeps only
  its works and the counts of its tries, so a restart goes on from the same rows.
- A run starts as a scout's `pipeline_start` does (`tools_pipelines.start`), with its scope verdict and its rate.
- One task follows a started run to its end (`follow`), whoever started it. A run whose session is gone passes to the
  worker `DRIVER`, whose `job_wait` ingests what the job left and records the end.
- A started run is recorded ended only when its job was seen to end, when the pod confirms the kill, or when the pod
  holds no such job. Any other failure leaves it started for a later look.
- A run that a reap of all pod work ended, a stop's, spends none of its attempts: the stop is the operator's act.
- No run starts while the path it goes by is down and a repair of it is owed (`supports.run_waits`): it waits, and stays
  owed. One whose path went down under it is made again once, and no session of the row starts on its result before a look
  at the pod told (`unlooked`)."""
from __future__ import annotations

import asyncio
from collections.abc import Callable, Collection, Hashable, Mapping
from functools import cache
from typing import TYPE_CHECKING, Any, Final, NamedTuple

from magi.addresses import network, private
from magi.config import defaults as D
from magi.engagement.models import has_gateway
from magi.exec import gateway
from magi.exec import service as S
from magi.exec.pipelines import (
    Pipeline,
    Policy,
    Seed,
    built_from,
    gate_refusal,
    load_pipelines,
    never_runs,
    policy_in_force,
    run_dirs,
    unsettled,
)
from magi.exec.ratebucket import least_part, pipeline_share, rate_bucket
from magi.exec.scope import ScopeCheck
from magi.exec.service import POD_FAILURES, ExecResult, NoJob
from magi.mcp import autoingest
from magi.mcp.recording import ran
from magi.mcp.refusal import GateWaits, PathWaits, RateWaits, ToolRefused
from magi.mcp.tools_pipelines import PipelineTools, job_running, start
from magi.mcp.worker import DRIVER, WorkerContext, worker_context
from magi.state import allocation as AL
from magi.state import closures as CL
from magi.state import facets as FC
from magi.state import gates as GT
from magi.state import goals as GL
from magi.state import holds as HD
from magi.state import lifecycle as LC
from magi.state import pipeline_runs as RN
from magi.state import supports as SU
from magi.state import tracks as TR
from magi.state import wakes as W
from magi.state.pipeline_runs import Run

from . import admission as AD
from . import ordering as OR
from . import passes as PS
from . import policy as P
from . import targets as T
from .memory import kept_in
from .reconcile import DRIVE, Work

if TYPE_CHECKING:
    from magi.state import EventStore
    from magi.state.rows import MapView

    from .loop import Coordinator

WAIT_S: Final = 30.0           # seconds one look at a job waits: a stop is read between two
LOOK_TRIES: Final = 5          # looks at a job that fail in a row before its wait leaves it to a later follow
LOOK_RETRY_S: Final = 6.0      # seconds between two such looks
RATE_RETRY_S: Final = 60.0     # seconds before a start that failed, or that got no rate share, is tried again
RATE_TRIES: Final = 60         # such tries of one pipeline in a row, while a job that can still end holds the share
CUT_TRIES: Final = 10          # cuts of one job whose kill left it alive, one a look, before they slow down
RECUT_S: Final = 1800.0        # seconds between two such cuts after those
SWEEP_S: Final = 30.0          # seconds before a run a look has followed, still started, is followed again (`sweep`)
SWEEP_MAX: Final = 100         # the runs one look starts following at most: the next look takes the rest
KEY: Final = "pipeline:"       # the worker key of the task that follows a started run, before its job's id
MINE, BUSY, GONE, LOST = "mine", "busy", "gone", "lost"     # what `adopt` finds of a started run's job
ENDED, LEFT = "ended", "left"                               # what a follow comes to beside those (`_follow`)


def _held(run: Run | None) -> tuple[Run, str] | None:
    """(`run`, its job) when `run` is recorded started with a job, else None."""
    return (run, run.job) if run is not None and run.status == "started" and run.job else None


def _unended(ctx: WorkerContext, jid: str) -> bool:
    """Whether the run that names job `jid` is still recorded started (`_held`): no end of it recorded yet."""
    return _held(RN.job(ctx.store.state, jid)) is not None


def context(c: Coordinator, si: str | None) -> WorkerContext:
    """A context of the driver on row `si`, or on none. The jobs it sees end are ingested as a scout's are."""
    ctx = worker_context(c.eng, c.work, c.owner, c.cfg, c.store, c.eng_dir, worker_id=DRIVER, role="scout", scope_item=si,
                         container=c.pod_container, skills=c.rt.skills, client=c.rt.client)
    autoingest.install(ctx)
    return ctx


def _works(store: EventStore, worker: str) -> bool:
    """Whether the newest session of worker `worker` still works."""
    held = store.runs.session_for_worker(worker)
    return held is not None and held["status"] == "working"


def adopt(ctx: WorkerContext, jid: str) -> str:
    """What the driver finds of a started run's job, taken over when its session is gone: `MINE`, `BUSY` (a working
    session's, or the pod could not say), `LOST` (the pod holds no owner marker of it) or `GONE` (the operator's)."""
    try:
        owner = ctx.exec.job_owner(jid)
    except POD_FAILURES:
        return BUSY
    if not owner:
        return LOST
    if owner == "operator":
        return GONE
    if owner == ctx.worker_id:
        return MINE
    if _works(ctx.store, owner):
        return BUSY
    try:
        moved = ctx.exec.take_over([owner], ctx.worker_id, jobs=[jid])
    except POD_FAILURES:
        return BUSY
    return MINE if f"job {jid}" in {item for item, _ in moved} else BUSY


def started_jobs(c: Coordinator) -> list[tuple[Run, str]]:
    """Each started run with its job, oldest first. The reap at a run's start leaves these jobs alone."""
    return [h for r in RN.started(c.store.state) if (h := _held(r)) is not None]


def take_shares(c: Coordinator) -> None:
    """Holds again, as a run starts, the rate share of each started run whose job outlived the process that held it. The
    size is the one recorded, whatever the rate in force."""
    bucket = rate_bucket(c.eng_dir, c.eng.roe.rate_limit_rps)
    if bucket is None:
        return
    for run, jid in started_jobs(c):
        if run.share is None:
            continue
        ex = c.exec()
        if not job_running(ex, jid):
            c.log(f"  pipeline {run.pipeline} job {jid} is gone: it takes no rate share")
            continue
        bucket.adopt(jid, lambda jid=jid, ex=ex: job_running(ex, jid), run.share)


def _reaped(c: Coordinator, jid: str) -> bool:
    """Whether a reap of all pod work ended job `jid`, which it records under `operator`."""
    return c.store.runs.indexed("reap", f"{S.JOBS_DIR}/{jid}", by="operator")


def _stopped(c: Coordinator, run: Run) -> bool:
    """Whether `run` ended because a reap of all pod work ended its job."""
    return run.status == "ended" and run.job is not None and _reaped(c, run.job)


def no_share(c: Coordinator, st: Mapping, p: Pipeline) -> str | None:
    """Why no part of the engagement's rate will ever come to a run of `p`, None where one may or `p` takes none. Only
    jobs that outlived their kills count against it, since a start waits for the others."""
    rps = c.eng.roe.rate_limit_rps
    if not p.shares_rate or rps is None:
        return None
    if (share := pipeline_share(rps)) is None:
        return "not run: roe.rate_limit_rps is under 2, which leaves a pipeline no share beside the workers"
    stuck = {r.job or "": r.share for r in RN.started(st) if r.share and _given_up(c, r.job or "")}
    if share - sum(stuck.values()) >= least_part(share, p.alone):
        return None
    return f"not run: job {', '.join(stuck)} holds the rate share and outlived its kills"


async def _start(c: Coordinator, p: Pipeline, seed: Seed, si: str, a: Asked) -> tuple[Run, str] | str | None:
    """The run `a` of `p`, started, with its job, or why it left no job. None: a stop was read, its gate waits for the
    operator, its path is down, or no rate share came. The rules of engagement and a share that other jobs hold are waited for."""
    for _ in range(RATE_TRIES):
        while c.roe_hold() is not None and not c.operator_stopped():
            await asyncio.sleep(WAIT_S)
        if c.operator_stopped():
            return None
        close(c)
        ctx = context(c, si)            # built for each try, so it reads the scope and the rules after the wait
        try:
            await asyncio.to_thread(start, PipelineTools(ctx), p, a.subject, among=len(c.effects.driving), since=a.since)
        except GateWaits:
            c.log(f"  {seed.listed}: pipeline {p.name} waits for the operator's approval")
            return None
        except PathWaits:
            c.log(f"  {seed.listed}: pipeline {p.name} waits for the pod's path there, which is down")
            return None
        except RateWaits:
            if (never := no_share(c, c.store.state, p)) is not None:
                c.log(f"  {seed.listed}: pipeline {p.name} {never}")
                return None
            # another run's end gives its part back; a part a scout's job holds is looked at again in time
            await asyncio.wait(c.effects.driving.values(), timeout=RATE_RETRY_S, return_when=asyncio.FIRST_COMPLETED)
            continue
        except ToolRefused as e:
            why = str(e)[:240]
        else:
            if (held := _held(run := FC.run_of(c.store.state, si, a.facet))) is not None:
                return held
            why = RN.stands(run)
        finally:
            if p.fetcher is not None:
                ctx.stop()      # the thread of a fetch cut here, which takes minutes, asks no more
        c.log(f"  {seed.listed}: pipeline {p.name} left no job: {why}")
        return why
    return None


async def _lost(c: Coordinator, ctx: WorkerContext, run: Run, jid: str) -> None:
    """Records started run `run` ended with no exit code: the pod holds no file of its job `jid`."""
    c.log(f"  {run.seed}: pipeline {run.pipeline} job {jid} is lost: the pod holds no such job")
    await asyncio.to_thread(ran, ctx, run.pipeline, run.seed, "ended", subject=run.subject, account=run.account,
                            job=jid)


async def _wait(c: Coordinator, ctx: WorkerContext, run: Run, jid: str) -> bool:
    """Waits for the job of started run `run` to end. True once the run is no longer recorded started. False leaves it
    started: a stop was read, `LOOK_TRIES` looks in a row failed, or the job outlived its kills."""
    failed = 0
    while not c.operator_stopped():
        try:
            res = await asyncio.to_thread(ctx.exec.job_wait, jid, WAIT_S, worker_id=ctx.worker_id)
            if (res.status == "running" and c.effects.due(jid, CUT_TRIES, RECUT_S)
                    and (why := await asyncio.to_thread(_past, c, ctx, jid, res)) is not None):
                res = await _cut(c, ctx, run, jid, why) or res
        except NoJob:
            await _lost(c, ctx, run, jid)
            return True
        except POD_FAILURES as e:
            what, why = "could not be read", f"{type(e).__name__}: {str(e)[:160]}"
        else:
            if res.status == "running":
                if _given_up(c, jid):
                    return False
                failed = 0
                continue
            if not _unended(ctx, jid):
                c.log(f"  {run.seed}: pipeline {run.pipeline} job {jid} {res.status}" + (f" - {res.note[:300]}" if res.note else ""))
                return True
            what, why = "ended, its run still recorded started", "what it left is read again"
        failed += 1
        c.log(f"  {run.seed}: pipeline {run.pipeline} job {jid} {what} ({failed} of {LOOK_TRIES}): {why}")
        if failed == LOOK_TRIES:
            return False
        await asyncio.sleep(LOOK_RETRY_S)
    return False


def _past(c: Coordinator, ctx: WorkerContext, jid: str, res: ExecResult) -> str | None:
    """The bound that running job `jid` is past, None for none or when the pod cannot say. A bound of 0 is off. The
    files the run writes are looked at only once its output (`res`) has been that quiet."""
    wall, quiet = (float(D.coordinator(c.cfg, f"pipeline_{bound}_seconds")) for bound in ("wall", "quiet"))
    if wall and res.age_s is not None and res.age_s >= wall:
        return f"ran for {res.age_s:.0f}s, past coordinator.pipeline_wall_seconds"
    if not quiet or res.idle_s is None or res.idle_s < quiet:
        return None
    run = RN.job(ctx.store.state, jid)
    clock = ctx.exec.job_clock(jid, run_dirs(run and run.path))
    if clock is None or clock[1] < quiet:
        return None
    return f"wrote nothing for {clock[1]:.0f}s, past coordinator.pipeline_quiet_seconds"


def _given_up(c: Coordinator, jid: str) -> bool:
    """Whether `CUT_TRIES` kills of job `jid` left it alive in this run: nothing waits for it any more."""
    return c.effects.tried.get(jid, (0, 0.0))[0] >= CUT_TRIES


async def _cut(c: Coordinator, ctx: WorkerContext, run: Run, jid: str, past: str) -> ExecResult | None:
    """Kills job `jid`, `past` one of its bounds. Only a kill that the pod confirms records the run's end, and one more
    look, returned, ingests what the job left. None: the kill left it alive."""
    if not await asyncio.to_thread(ctx.exec.job_kill, jid, worker_id=ctx.worker_id):
        _unkilled(c, ctx, run, jid, past)
        return None
    code: int | None
    try:
        _, code = await asyncio.to_thread(ctx.exec.job_status, jid)
    except NoJob:
        raise                       # to `_wait`, which records the run lost
    except POD_FAILURES as e:
        code = None
        c.log(f"  {run.seed}: pipeline {run.pipeline} job {jid}: its exit code could not be read after the kill: "
              f"{type(e).__name__}: {str(e)[:160]}")
    refused = await asyncio.to_thread(ran, ctx, run.pipeline, run.seed, "ended", subject=run.subject,
                                      account=run.account, job=jid, code=code,
                                      reason=f"ended by the harness: its job {past}")
    if refused is not None:
        c.log(f"  {run.seed}: pipeline {run.pipeline} job {jid}: its end is not recorded: {str(refused)[:240]}")
    c.journal("target", f"pipeline {run.pipeline} on {run.seed}: job {jid} {past}: the harness ended it "
              f"({'its exit code unread' if code is None else f'exit {code}'})", scope_item=ctx.scope_item)
    return await asyncio.to_thread(ctx.exec.job_wait, jid, 0, worker_id=ctx.worker_id)


def _unkilled(c: Coordinator, ctx: WorkerContext, run: Run, jid: str, past: str) -> None:
    """Tells that a kill left job `jid` alive: in the log each time, in the row's journal at the first and at the
    `CUT_TRIES`-th. The run stays started, and its job keeps its rate share."""
    tries = c.effects.count(jid)
    again = f"{WAIT_S:g}s" if tries < CUT_TRIES else f"{RECUT_S:g}s"
    head = f"pipeline {run.pipeline} on {run.seed}: job {jid}"
    c.log(f"  {head} {past}: kill {tries} left its session alive: its run stays started, the kill tried again in {again}")
    if tries == 1:
        c.journal("target", f"{head} {past}, and the harness's kill left its session alive: its run stays started and "
                  f"holds its rate share, and the kill is tried again every {WAIT_S:g}s while it runs",
                  scope_item=ctx.scope_item)
    elif tries == CUT_TRIES:
        c.journal("target", f"{head} outlived {tries} kills: it needs a hand kill in the pod. Its run stays started "
                  f"and holds its rate share, nothing waits for it any more, the run's end included, and the kill is "
                  f"tried again every {RECUT_S:g}s while the run goes on", scope_item=ctx.scope_item)


async def _follow(c: Coordinator, run: Run, jid: str, si: str) -> str:
    """Adopts the job of started run `run` and waits for its end. ENDED or LOST: the end is recorded. LEFT: the run
    stays started. Else what `adopt` found."""
    try:
        ctx = context(c, si)
        held = await asyncio.to_thread(adopt, ctx, jid)
        if held == LOST:
            await _lost(c, ctx, run, jid)
        if held != MINE:
            return held
        return ENDED if await _wait(c, ctx, run, jid) else LEFT
    except Exception as e:  # noqa: BLE001 - the run stays started for the next follow
        c.log(f"  {run.seed}: pipeline {run.pipeline} job {jid} could not be followed: {type(e).__name__}: {str(e)[:240]}")
        return LEFT


def follow(c: Coordinator, run: Run, jid: str, si: str) -> asyncio.Task:
    """The one task that follows started run `run`, recorded for row `si`: the one in flight or a new one."""
    return c.effects.start(Work(KEY + jid, lambda: _follow(c, run, jid, si))).task


async def _followed(c: Coordinator, run: Run, jid: str, si: str) -> str:
    """What the task following `run` came to. A cancel of the waiter leaves that task running."""
    task = follow(c, run, jid, si)
    await asyncio.wait({task})
    return LEFT if task.cancelled() else task.result()


async def _attempt(c: Coordinator, p: Pipeline, seed: Seed, si: str, a: Asked) -> str | None:
    """One attempt at run `a`: the one started already, else a new one, followed to its end. "" once it is over or its
    start has to wait, why where the start failed, and None where the run is left started."""
    held = _held(FC.run_of(c.store.state, si, a.facet))
    how = await _followed(c, *held, si) if held is not None else LOST
    if how in (LOST, GONE):
        started = await _start(c, p, seed, si, a)
        if not isinstance(started, tuple):
            run = FC.run_of(c.store.state, si, a.facet)
            return "" if run is not None and run.settles and not run.cut and run.seq > a.since else started or ""
        how = await _followed(c, *started, si)
    return None if how in (LEFT, BUSY) else ""


# ---------------------------------------------------------------- what a row's declared steps ask for


class Asked(NamedTuple):
    """A run the harness owes a row: its `pipeline`, the key of its `subject` and the first step that asks for it."""
    pipeline: str
    subject: str
    facet: Mapping[str, Any]

    @property
    def key(self) -> tuple[str, str]:
        return self.pipeline, self.subject

    @property
    def since(self) -> int:
        """The position a run must be newer than to count. A reopening asks again only for a step that its run alone
        closes: any other is a session's once a run settled it."""
        return FC.since(self.facet) if FC.by_run(self.facet) else 0


def scan_policy(c: Coordinator) -> Policy:
    """The pipeline policy under the settings in force."""
    return policy_in_force(c.eng, c.owner, c.work.nuclei_tags)


def refusal(c: Coordinator, st: Mapping, si: str, seed: Seed | None, p: Pipeline, subject: str) -> str | None:
    """Why the harness does not start `p` for row `si` about `subject`, in the words its run is recorded refused with.
    None when it starts it."""
    policy, recon, runs = scan_policy(c), HD.recon(st), RN.at(st, TR.host_of(si), subject)
    denied = seed is not None and bool(GT.recorded(c.store, lambda h: h.denied(step=GT.pipeline_step(p.name, seed.listed))))
    if seed is None or not built_from(p, seed):
        why = f"no pipeline runs it here: {p.input} is built from another kind of row"
    elif gate_refusal(p, policy, recon, "denied" if denied else "approved") is not None:
        why = never_runs(p, policy) or (
            RN.LOOKS if p.depth and recon else RN.DENIED if denied else f"refused by the scan policy (scan.{p.gate}: off)")
    elif waiting := unsettled(runs, p, seed):
        why = f"not run: it follows {waiting[0]} ({RN.stands(runs.get(waiting[0]))})"
    else:
        why = no_share(c, st, p)
    return why and why[:300]


def _spent(c: Coordinator, run: Run | None) -> bool:
    """Whether `run` failed and its retries are spent. One that a reap of all pod work ended counts as neither."""
    return (run is not None and run.status == "ended" and not run.ran and P.retries_spent(run.failed)
            and not _stopped(c, run))


def _inward(c: Coordinator) -> bool:
    """Whether the pod has a way to a private address now: behind a gateway with a VPN, while its tunnel is up."""
    if not has_gateway(c.eng.pod.gateway) or not c.eng.pod.vpn:
        return True
    said = gateway.state(c.eng_dir)
    return said is not None and said["vpn"]["state"] == "up"


def _admitted(c: Coordinator, st: Mapping, mp: MapView, run: Run) -> bool:
    """Whether every host the gateway refused while `run` ran is one it opens now and, where its path went down, a support
    still leads there."""
    if run.lost and SU.behind(st, mp, run.row, run.subject) is None:
        return False
    scope, inward = c.eng.scope, _inward(c)
    check = ScopeCheck(scope.in_, scope.out, gateway.beside(c.eng, c.owner, c.cfg), (), st, scope.login_only)
    return all(check.classify(h) not in ("excluded", "unknown")
               and (inward or (net := network(h)) is None or not private(net)) for h in run.unreached)


def _asks(c: Coordinator, st: Mapping, mp: MapView, si: str, seed: Callable[[], Seed | None], p: Pipeline, a: Asked) -> bool:
    """Whether the harness owes row `si` the run `a` of `p`. A step that its run alone closes asks past the retries too,
    so that `drive` records the run failed."""
    run = FC.run_of(st, si, a.facet)
    if run is None or run.seq <= a.since:
        return True
    if run.status == "started":
        return not _given_up(c, run.job or "")
    if run.cut:
        return not P.retries_spent(max(run.failed, run.lost)) and _admitted(c, st, mp, run)
    if run.status == "ended":
        return not run.ran and (FC.by_run(a.facet) or not _spent(c, run))
    return run.status == "refused" and refusal(c, st, si, seed(), p, a.subject) is None


def _ruled(c: Coordinator, si: str, seed: Seed | None, p: Pipeline) -> bool:
    """Whether the operator ever answered for a run of `p` on `seed`, that of row `si`."""
    return (p.gate == "default_credentials" and seed is not None
            and GT.recorded(c.store, lambda h: h.decided_at(si, GT.pipeline_step(p.name, seed.listed))) is not None)


def asked(c: Coordinator, st: dict, mp: MapView, si: str) -> list[Asked]:
    """The runs the harness owes row `si`, one a key, in the order the row takes its steps. Those under way and those
    that wait for another run are among them, those that wait for the operator's word are not."""
    row, known = TR.coverage_row(st, si), load_pipelines()
    steps = [f for f in FC.of(row) if (f.get("decl") or {}).get("run") in known and f.get("state") is None]
    seed = cache(lambda: T.seed_of(c, st, si))        # a walk of the scope: once, when a run first asks for it
    # a closed row is owed only what the operator answered for, whose question held no row, and nothing if he closed it
    if row is not None and LC.done(row):
        steps = [f for f in steps if not row.get(LC.BY_OPERATOR) and _ruled(c, si, seed(), known[f["decl"]["run"]])]
    if (not steps or row is None or LC.row_held(st, row) is not None or not AD.bound(c, si)
            or not AD.in_phase(GL.phase(st), HD.Asker.SCOUT)):
        return []
    # until its last inventory stage a row's inventory is still being filled: a run that reads it would find it empty
    if ((kind := T.inventory_kind(c, si, st)) is not None
            and kept_in(st, si).inventory_stages < P.inventory_stages(c.cfg, kind) - 1):
        steps = [f for f in steps if known[f["decl"]["run"]].stage == "discovery"]
    owed: dict[tuple[str, str], Asked] = {}
    for f in FC.in_order(steps, (), c.work.order.facets):
        a = Asked(f["decl"]["run"], (f.get("subject") or {}).get("key", ""), f)
        # a step closed on its run's refusal, or by a run that was cut, is asked again once that no longer holds (`_asks`)
        by = FC.ran(st, si, f)
        if (a.key not in owed and not GT.run_asked(st, si, a.pipeline) and _asks(c, st, mp, si, seed, known[a.pipeline], a)
                and FC.standing(st, si, f, mp) in (FC.OPEN, *([FC.CLOSED] if FC.by_run(f) or (by is not None and by.cut) else []))):
            owed[a.key] = a
    return list(owed.values())


def _waits(c: Coordinator, st: Mapping, mp: MapView, si: str, a: Asked, owed: Collection[tuple[str, str]]) -> bool:
    """Whether run `a` waits: for the path it goes by (`supports.run_waits`), or for one it follows (`Pipeline.after`),
    about its subject or the row, that is `owed` or going."""
    def goes(run: Run | None) -> bool:
        return run is not None and run.status == "started" and not _given_up(c, run.job or "")
    return SU.run_waits(st, mp, si, a.subject) is not None or any((n, on) in owed or goes(RN.get(st, TR.host_of(si), n, on))
               for n in load_pipelines()[a.pipeline].after for on in {a.subject, ""})


async def drive(c: Coordinator, si: str, a: Asked) -> None:
    """One attempt at run `a`, whose end wakes the pass. A run that cannot start, or whose retries are spent, is
    recorded with why. A run left started and a failure of this work wake no pass: the next one takes it up."""
    try:
        st = c.store.state
        p, seed, status, code = load_pipelines()[a.pipeline], T.seed_of(c, st, si), "refused", None
        on = f"{p.name}{f' on {a.subject}' if a.subject else ''}"
        run = FC.run_of(st, si, a.facet)
        if run is not None and run.seq > a.since and _spent(c, run):
            status, code = "failed", run.exit
            why = f"failed {run.failed} time(s) in a row, the last: {run.reason or RN.stands(run)}"[:300]
        elif (why := refusal(c, st, si, seed, p, a.subject)) is None:
            assert seed is not None                                # else it is refused
            c.log(f"  {si}: the harness runs {on}")
            try:
                failed = await _attempt(c, p, seed, si, a)
            except Exception as e:  # noqa: BLE001 - a pod that fails a start fails the next one too, or does not
                failed = f"{type(e).__name__}: {str(e)[:240]}"
            if failed is None:
                return
            why, status = failed and f"could not be started: {failed}"[:300], "ended"
        if why:
            if (no := await asyncio.to_thread(ran, context(c, si), p.name, seed.listed if seed else TR.host_of(si),
                                              status, subject=a.subject, code=code, reason=why)) is not None:
                c.log(f"  {si}: the run of {on} is not recorded: {str(no)[:240]}")
                return
            c.log(f"  {si}: pipeline {on} {why}")
            if status == "ended":
                await asyncio.sleep(RATE_RETRY_S)
        c.effects.nudge()
    except Exception as e:  # noqa: BLE001 - the next pass starts it again
        c.log(f"  {si}: the run of its step's {a.pipeline} failed: {type(e).__name__}: {str(e)[:240]}")


def driven(c: Coordinator, key: str, si: str, a: Asked) -> asyncio.Task:
    """The one work that makes the run `a` of row `si`, `key` naming both: the one in flight or a new one."""
    return c.effects.start(Work(DRIVE + key, lambda: drive(c, si, a))).task


def _terms(c: Coordinator) -> Hashable:
    """What `step` reads that is not in the ledger. The reaps (`_reaped`) are left out: one of all pod work comes as a
    run ends, and the next run reads everything anew."""
    return (tuple(load_pipelines()), scan_policy(c), T.by_inventory(c), tuple(c.work.order.facets), c.row,
            frozenset(jid for jid in c.effects.tried if _given_up(c, jid)), frozenset(c.effects.driving),
            frozenset(OR.waiting(c)), gateway.beside(c.eng, c.owner, c.cfg), _inward(c))


# What tells which runs are asked for: whether a row takes work, its inventory stage, which steps are open, which runs
# went, and which of them may go.
RUNS = PS.Declared(frozenset({"coverage", "gates", GT.HISTORY, "attempts", RN.SECTION, SU.SECTION, "hosts", "host_addresses", "helpers", "directory",
                              "attack_chain", "queue", "control", "engagement", "goals", "goals_met", "finish", "stop", "scope", "scope_rules", W.MEMORY}),
                   inputs=_terms)


def close(c: Coordinator) -> None:
    """Closes each host that a run recorded as refusing us, with its group. Called before each start too, so that none
    goes to a host that an ended run saw refuse."""
    for host, sign, si in CL.owed(c.store.log):
        if closing := CL.closing(c.store, host, sign, si):
            c.apply_many(closing)


# What tells that a run saw a host refuse, or that a rule was made or taken since.
CLOSES = PS.Declared(frozenset(CL.RECORDS))


def step(c: Coordinator) -> None:
    """The pass's step: closes the hosts that refused us, then starts the runs due, one work each, while places are
    free. Those of recon steps go first, then those a session waits for, then by the planner's queue."""
    def read(lent: PS.Read, _moved: object) -> list[tuple[str, str, Asked]]:
        st, driving = lent.st, c.effects.driving
        if (free := int(st["control"]["max_concurrent_handlers"]) - len(driving)) <= 0:
            return []
        place, held_back = {si: n for n, si in enumerate(AL.queued(st))}, OR.waiting(c, st)
        due: list[tuple[str, str, Asked]] = []
        for r in st["coverage"]:
            if (si := r["scope_item"]) not in held_back and (asks := asked(c, st, lent.mp, si)):
                owed = {a.key for a in asks}
                due += [(key, si, a) for a in asks
                        if (key := "|".join((si, *a.key))) not in driving and not _waits(c, st, lent.mp, si, a, owed)]
        known = load_pipelines()
        return sorted(due, key=lambda d: (not FC.recon(d[2].facet), known[d[2].pipeline].aside, place.get(d[1], len(place))))[:free]

    def act(due: list[tuple[str, str, Asked]]) -> bool:
        for key, si, a in due:
            driven(c, key, si, a)
        return not due
    c.steps.run(CLOSES, lambda _lent, _moved: None, lambda _none: close(c) is None)
    if not c.operator_stopped():
        c.steps.run(RUNS, read, act)


def holds(c: Coordinator, si: str, of: Callable[[Mapping[str, Any]], bool] = FC.recon) -> bool:
    """Whether a step of row `si` that `of` holds for is owed a run that sessions wait for, or a run of the row may have to
    be made again (`unlooked`). A run that goes `aside` holds none back."""
    known = load_pipelines()
    return any(not known[name].aside for name in owed(c, si, of)) or unlooked(c, si) is not None


def unlooked(c: Coordinator, si: str) -> str | None:
    """The support that a run of row `si` went through, where the run ended and no look at the pod that began since has
    told whether the path stood."""
    with c.store.borrowed() as (st, mp):
        if not SU.standing(st):
            return None
        return next((got[0] for r in RN.of(st, TR.host_of(si)).values() if r.status == "ended" and r.seq > c.looked_from
                     and (got := SU.behind(st, mp, si, r.subject)) is not None), None)


def owed(c: Coordinator, si: str, of: Callable[[Mapping[str, Any]], bool]) -> list[str]:
    """The pipelines of the runs owed to the steps of row `si` that `of` holds for."""
    if not any(of(f) and (f.get("decl") or {}).get("run") for f in FC.of(TR.coverage_row(c.store.state, si))):
        return []
    with c.store.borrowed() as (st, mp):
        return [a.pipeline for a in asked(c, st, mp, si) if of(a.facet)]


# ---------------------------------------------------------------- the runs no task follows


def _unfollowed(c: Coordinator) -> list[tuple[Run, str, str]]:
    """Each started run that no task follows, with its job and the row its start was recorded for, oldest first. One
    whose session still works is left to it."""
    with c.store.pinned():
        left = [h for r in RN.started(c.store.state)
                if (h := _held(r)) is not None and KEY + h[1] not in c.effects.works]
        starts = {e["seq"]: e for e in c.store.log.events_at(run.seq for run, _ in left)} if left else {}
        return [(run, jid, starts[run.seq]["scope_item"]) for run, jid in left
                if not _works(c.store, starts[run.seq]["actor"].removeprefix("worker:"))]


def sweep(c: Coordinator, *, now: bool = False) -> None:
    """Follows each started run that no task follows, `SWEEP_MAX` a look and those no look has followed first. One
    followed before waits `SWEEP_S`, unless `now`."""
    try:
        due = [] if c.operator_stopped() else [h for h in _unfollowed(c) if now or c.effects.due(KEY + h[1], 1, SWEEP_S)]
        due.sort(key=lambda h: KEY + h[1] in c.effects.tried)      # those no look has followed first, each in its order
        for run, jid, si in due[:SWEEP_MAX]:
            follow(c, run, jid, si)
            c.effects.count(KEY + jid)
    except Exception as e:  # noqa: BLE001 - the next look follows what this one could not
        c.log(f"  the look for the pipeline runs no task follows failed: {type(e).__name__}: {str(e)[:240]}")


def driving(c: Coordinator) -> bool:
    """Whether the run's end has to wait: a step's run is driven, a job not given up is followed, or a started run still
    waits for its first follow."""
    followed = (key.removeprefix(KEY) for key in c.effects.works if key.startswith(KEY))
    return (bool(c.effects.driving) or not all(_given_up(c, jid) for jid in followed)
            or any(KEY + jid not in c.effects.tried for _, jid, _ in _unfollowed(c)))
