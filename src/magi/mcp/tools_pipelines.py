"""The pipeline tools of a scout's and a handler's worker MCP (`PipelineTools`), and `start`, by which the harness's driver starts the
pipelines the steps of a row name. `docs/architecture/worker-tools.md`, "Pipelines", tells who starts which.

- The rules of engagement come first, and nothing a session writes reaches a command line but the path of a recorded session file.
- A start as an account is a use of that credential on the row's host. It is asked last, for every session a comparison presents at
  once, and before anything is written, so a refused start leaves no use on record.
- A keyed source (`runs: harness`) is asked inside the start. Its key goes to that one API: the result, the journal, the ledger and the
  artifact hold none.
- A start is recorded as a run on the row: `started` with its job, `ended` for a fetch with no job, `empty` where there was no input.
  One refused for any other reason records none here.
- A pipeline gated on default credentials runs once on each approval, on the endpoints the gate named, and never once a gate of the seed is
  denied on any row. The use names the opening read, so a gate opened again or denied meanwhile leaves nothing to spend."""
from __future__ import annotations

import posixpath
import threading
from collections import Counter
from collections.abc import Mapping
from contextlib import nullcontext
from dataclasses import replace
from datetime import timedelta
from functools import partial
from types import TracebackType
from typing import Any, Literal, NamedTuple, Self

from magi.clock import utc_stamp
from magi.engagement import artifacts as AF
from magi.exec.fetchers import FETCHERS, FetchError, Job, unavailable
from magi.exec.pipelines import (
    INPUTS,
    Built,
    NoInput,
    Pipeline,
    PipelineError,
    Plan,
    Policy,
    Seed,
    gate_refusal,
    listing,
    load_pipelines,
    logins_asked,
    never_runs,
    outside_refusal,
    own_domains,
    plan,
    resolve_seed,
    run_input,
    seed_of_row,
    unsettled,
)
from magi.exec.ratebucket import NoShare, Part
from magi.exec.service import POD_FAILURES, ExecError, NoJob
from magi.ingest import artifacts as AK
from magi.ingest import ingest
from magi.state import access as AC
from magi.state import facets as FC
from magi.state import gates as GT
from magi.state import pipeline_runs as RN
from magi.state import rows as RW
from magi.state import supports as SU
from magi.state import tracks as TR
from magi.state.models import PipelineRunStatus
from magi.state.pipeline_runs import Run
from magi.state.refusal import ApprovalSpent, Refused, SeedDenied
from magi.state.secret_gate import is_pod_ref

from . import artifacts as MA
from . import loginguard as LG
from .autoingest import cut, summary
from .recording import journal, of_run, ran, recorded, recorded_each
from .refusal import GateWaits, PathWaits, RateWaits, ToolRefused
from .registry import Bodies

STEP_CHARS = 300          # the characters of a rendered step the start's result shows
NAMED = 10                # the endpoints a check for default logins does not ask that its journal entry names
GATED = threading.Lock()  # held by a start gated on default credentials, from the read of its gate to its use
WAITED = timedelta(hours=1)        # a check for default logins waits for no window of a limit that ends later


class Covered(NamedTuple):
    """What an approval of a pipeline's gate covers: the input the run starts on and the opening of the gate its use names."""
    built: Built
    opening: int


class Start:
    """The start of one job the harness runs: entered, it holds a `part` of the rate's share (None with no limit), which is the job's
    once it is left. A block that raises undoes the start and kills its job."""

    def __init__(self, ctx, what: str, among: int = 1, *, alone: bool = False, shares: bool = True) -> None:
        self.ctx, self.what, self.among, self.alone = ctx, what, among, alone
        self.rate = ctx.rate if shares else None
        self.part: Part | None = None
        self.jid: str | None = None

    def __enter__(self) -> Self:
        if self.rate is None:
            return self
        try:
            self.part = self.rate.hold(self.among, alone=self.alone)
        except NoShare as e:
            raise RateWaits(f"rate limit: this engagement's {e.rps:g} request(s)/s leaves no share for a job of the harness "
                            "beside the workers (a tool's rate flag takes at least 1/s, a job at most half the limit); run "
                            "what a worker's command may, or the operator raises roe.rate_limit_rps to 2 or more") from None
        if self.part is None:
            raise RateWaits(f"rate limit: the pipelines and checks that run hold the rate's share of this engagement's "
                            f"{self.rate.rps:g} request(s)/s; retry when one ends")
        return self

    def begin(self, files: Mapping[str, str], command: str, label: str) -> str:
        """Write `files` (pod path -> text) and start the job of `command`; returns its id."""
        ctx = self.ctx
        ctx.live()
        for path, content in files.items():
            ctx.exec.write_file(path, content, worker_id=ctx.worker_id)
            ctx.live()
        self.jid = jid = ctx.exec.job_start(command, worker_id=ctx.worker_id, label=label)
        return jid

    def __exit__(self, _kind: type[BaseException] | None, e: BaseException | None, _at: TracebackType | None) -> None:
        if e is None:
            self._bind()
        elif (left := self._undo()) and isinstance(e, ToolRefused):
            raise ToolRefused(f"{e}; {left}") from None

    def _bind(self) -> None:
        if self.rate is not None and self.part is not None and (jid := self.jid) is not None:
            self.rate.bind(self.part, jid, lambda: job_running(self.ctx.exec, jid))

    def _undo(self) -> str:
        """Kill the job of a start that failed, twice where the pod does not confirm the first. Its part of the rate stays bound to a
        job that may still run. Returns what the refusal says of such a job, "" for none."""
        gone = self.jid is None
        try:
            if self.jid is not None:
                gone = self._killed(self.jid) or self._killed(self.jid)
        finally:
            if not gone:
                self._bind()
            elif self.rate is not None and self.part is not None:
                self.rate.release(self.part)
        if gone:
            return ""
        left = (f"its job {self.jid} outlived two kills and still runs, with no run recorded: the operator ends it by hand "
                "in the pod")
        journal(self.ctx, f"{self.what}: the start failed and {left}", category="target")
        return left

    def _killed(self, jid: str) -> bool:
        """Whether the pod confirms a kill of job `jid`: one it holds no file of is gone, a call that fails confirms nothing."""
        try:
            return self.ctx.exec.job_kill(jid, worker_id=self.ctx.worker_id)
        except NoJob:
            return True
        except POD_FAILURES:
            return False


class PipelineTools(Bodies):
    def pipeline_list(self) -> str:
        """The pipelines you can start, one line each (stage, range, input, rate, gate and what it does), and the seed
        they run on, your own row's: a scout's survey a seed, a handler's run as an account. A pipeline marked refused is
        not allowed by this engagement's scan policy or its depth; one `roe.scan.never` lists never starts here: go on with
        the rest and ask nobody for it. One marked UNAVAILABLE needs a key or a listed GitHub
        organization it lacks, or would tell a third party names of the client's inside network. One a step of your row names is
        the harness's to run, not listed and refused."""
        own = None
        try:
            own = self._own() if self.ctx.scope is not None else None
            seed = "none (the engagement has no scope check)" if own is None else own.listed
        except PipelineError as e:
            seed = f"none ({e})"
        steps = self._steps()
        mine = {n: p for n, p in load_pipelines().items() if p.starter == self.ctx.role and n not in steps}
        return listing(self._policy(), self.ctx.recon, mine, unavailable=lambda p: self._unavailable(p, own)) + f"\nSeed: {seed}"

    def pipeline_start(self, pipeline: str, seed: str, account: str = "") -> str:
        """Start pipeline `pipeline` on `seed`, the seed of your own row, as `pipeline_list` names it. A pipeline that runs
        in the pod is one background job: the harness builds the input from the ledger, drops what the scope check
        refuses and counts it, and runs the pipeline's commands at the scan policy's rate; you choose neither commands nor
        rates. It returns the job id, the input and dropped counts, the commands and the output directory under
        /workspace/recon/; then job_wait the job: when it ends the output is recorded in the ledger and the result's
        `ingested:` line says what. A pipeline that queries a third-party source (a search engine, GitHub) is called by the
        harness itself during this call: it returns what was kept and recorded, and the rest is read with
        artifact_query. A gated pipeline (brute force, default credentials) is refused unless the scan policy allows it:
        hand back that step instead.

        account: for a handler's pipelines, which run as an account and are refused without one: the reference of the
        session file you wrote after its login (its headers, one `Name: value` a line, under loot/ or evidence/) and
        recorded with record_cred as a `token` derived from the account. A `ref:` id has no file and is refused. The
        start is a use of that account by your row, held to its lease and its approval as a command naming the file is. One
        that compares accounts uses the newest recorded session of each other account the host was listed as, too.

        A pipeline that ran to its end on the seed, as that account, is not run again: you get what it left, its table
        with the artifact_query that reads it. One whose run there is still started, its job in the pod, is not started
        again: when the job is yours, job_wait it, and its end records what it left; when another owns it, the start is
        refused, and that owner records its end or, once its session ended, the harness does."""
        ctx = self.ctx
        ctx.check_roe()
        if ctx.scope is None:
            raise ToolRefused("this engagement has no scope check: a pipeline runs on a scope.in seed and has none")
        known = load_pipelines()
        if (p := known.get(pipeline)) is None:
            raise ToolRefused(f"no pipeline {pipeline!r} (pipelines: {', '.join(known)})")
        try:
            own = self._own()
            if seed != own.listed and resolve_seed(ctx.scope, seed, own.members) != own:
                raise PipelineError(f"{seed!r} is not your row's: a session starts a pipeline on the seed of its own row, "
                                    f"{own.listed}")
        except PipelineError as e:
            raise ToolRefused(str(e)) from None
        if (never := never_runs(p, ctx.pipeline_policy)) is not None:       # whose it would be to start says nothing then
            raise ToolRefused(never)
        if (owing := self._steps().get(p.name)) or p.starter == "harness":
            raise ToolRefused(f"{p.name} is the harness's to run, for the step of a row that names it "
                              f"({', '.join(owing or ()) or 'your row has none'}): its line in your brief says how the run "
                              "stands. The operator alone asks again for a run that closes its step (/facet reopen <row> "
                              "<facet> <reason>, then /reopen <row>); any other step still open after its run is answered "
                              "from your own work")
        if p.starter != ctx.role:
            raise ToolRefused(f"{p.name} is a {p.starter}'s to start: pipeline_list names yours")
        return start(self, p, account=account)

    @property
    def _row(self) -> str:
        """The row the context's runs are keyed by: a lead's is its host's."""
        return TR.host_of(self.ctx.scope_item or "")

    def _steps(self) -> dict[str, list[str]]:
        """Pipeline name -> the ids of the declared steps of the row that name it, less the withdrawn ones."""
        named: dict[str, list[str]] = {}
        for f in FC.of(FC.row_of(self.st.state, self._row)):
            if (run := (f.get("decl") or {}).get("run")) and f.get("state") != FC.WITHDRAWN:
                named.setdefault(run, []).append(f["id"])
        return named

    def _own(self) -> Seed:
        assert self.ctx.scope is not None
        return seed_of_row(self.ctx.scope, self.st.state, self._row)

    def _session(self, p: Pipeline, account: str) -> str | None:
        """The pod path of the session file a run of `p` as `account` presents; None for a pipeline that runs as nobody. A refusal
        never repeats an `account` the ledger does not know, since it may be a secret."""
        if not account and not p.session:
            return None
        if not p.session:
            raise ToolRefused(f"{p.name} runs as nobody: start it with no `account`")
        if not account:
            raise ToolRefused(f"{p.name} runs as an account: name in `account` the reference of the file that holds its "
                              "session, recorded with record_cred as a token")
        cred = RW.find(self.st.state["cred_approvals"], "cred", account)
        if cred is None or cred.get("type") != "token" or not is_pod_ref(account):
            raise ToolRefused("`account` names no session the ledger records: it is the reference of a credential of type "
                              "`token` that is a file under loot/ or evidence/ (record_cred), holding the session's "
                              "headers one a line; an id (`ref:`) has no file. Nothing was started")
        return RW.pod_path(account)

    def _start(self, p: Pipeline, subject: str, account: str, among: int, since: int) -> str:
        """The body of `start`. The input is built once, and under an approval it is the one the gate covers. The run is planned again at
        the part of the rate it got, so that its flags never pass it."""
        ctx = self.ctx
        session = self._session(p, account)
        try:
            own = self._own()
            chosen = own.outside if p.asks_outside else own
            if (resumed := self._resume(p, chosen, subject, account, since)) is not None:
                return resumed
            if (su := self.st.read(lambda st, mp: SU.run_waits(st, mp, self._row, subject))) is not None:
                raise PathWaits(f"{su}: {SU.lost_words(next(s for s in SU.standing(self.st.state) if s['id'] == su))}, and a "
                                f"scan would read every port behind it as closed. Nothing is recorded, {p.name} stays owed: "
                                "start it once the path is up")
            if (why := gate_refusal(p, ctx.pipeline_policy, ctx.recon, "approved")) is not None:     # no gate opens for it
                raise PipelineError(why)
            self._prerequisites(p, chosen, subject, account)
            decision, asked, covered = self._gate(p, chosen)
            if (why := gate_refusal(p, ctx.pipeline_policy, ctx.recon, decision)) is not None:
                raise PipelineError(why + asked)
            if (why := self._unavailable(p, own)) is not None:
                raise PipelineError(why)
            built = covered.built if covered is not None else run_input(self.st, ctx.scope, p, chosen, self._row, subject, account)
            if not p.steps and not built.items and not p.empty_ok:
                raise NoInput(chosen, built, f"{p.name} has no input on {chosen.text}: the scope check refused it "
                                             f"({built.dropped} dropped)")
            run = plan(p, chosen, built, ctx.scope, self._policy(), orgs=self._orgs(), session=session) if p.steps else None
        except NoInput as e:
            raise ToolRefused(str(e) + self._ran(p, e.seed, "empty", e.built, subject=subject, account=account)) from None
        except PipelineError as e:
            raise ToolRefused(str(e)) from None
        fetched, said = self._fetch(p, chosen, built) if p.fetcher else ("", "")
        if run is None:
            return fetched + self._ran(p, chosen, "ended", built, subject=subject, account=account, code=0, reason=said[:300])
        with Start(ctx, f"pipeline {p.name} on {chosen.text}", among, alone=p.alone, shares=p.shares_rate) as job:
            sent = self._counted(p, built)
            if job.part is not None or sent is not built:
                run = plan(p, chosen, sent, ctx.scope, self._policy() if job.part is None else replace(ctx.pipeline_policy, part=job.part.rate),
                           orgs=self._orgs(), session=session)
            if account:
                ctx.check_credential(chosen.text, " ".join(built.accounts or (account,)))      # every session at one head
            jid = job.begin(run.files, run.command, f"pipeline {p.name} {chosen.text}{f' {subject}' if subject else ''}"
                                                    f"{f' as {account}' if account else ''}")
            if covered is not None:
                self._spend(p, chosen, covered)      # once the job has started: a failed start spends nothing
            recorded_as = self._ran(p, chosen, "started", built, jid, subject=subject, account=account,
                                    share=None if job.part is None else job.part.rate, path=run.out)
        if covered is not None:
            journal(ctx, f"{p.name} on {chosen.listed}: {len(built.asked)} endpoint(s), at most {built.of_account} logins "
                         f"of one account name at a service; "
                         f"{len(built.untried)} not asked, with no default login left to try: {'; '.join(built.untried[:NAMED]) or 'none'}"
                         f"{'; …' if built.untried[NAMED:] else ''}. Asked: {'; '.join(built.asked)}", category="target")
        ctx.pipeline_jobs[jid] = ""
        return (fetched + "\n" if fetched else "") + _started(jid, run) + recorded_as

    def _prerequisites(self, p: Pipeline, seed: Seed, subject: str, account: str) -> None:
        """Refuse the start of `p` while no run of a pipeline it needs has settled. Nothing is recorded, so `p` stays owed: started before
        its input exists it would be recorded empty, which settles it for good."""
        runs = RN.at(self.st.state, self._row, subject, account)
        if waiting := unsettled(runs, p, seed):
            name, run = waiting[0], runs.get(waiting[0])
            how = "has not run" if run is None else f"is {run.status}" + ("" if run.exit is None else f" with exit {run.exit}")
            on = f"{seed.text}{f' as {account}' if account else ''}"
            raise ToolRefused(f"{p.name} scans what {name} found, and {name} {how} on {on}: run {name} first "
                              f"and let it end (nothing is recorded, {p.name} stays owed)")

    def _resume(self, p: Pipeline, seed: Seed, subject: str, account: str, since: int) -> str | None:
        """What a start says where a run of `p` stands already: one that ended well after position `since`, or one whose job is still the
        pod's, which is never started twice. None: the start goes on. Only the harness's driver takes over another session's run."""
        ctx = self.ctx
        run = RN.get(self.st.state, self._row, p.name, subject, account)
        if run is not None and run.ran and not run.cut and run.seq > since:
            return self._settled(run)
        if run is None or run.status != "started" or not run.job:
            return None
        try:
            owner = self.ex.job_owner(run.job)
            state = self.ex.job_status(run.job)[0]
        except NoJob:
            return None
        if not owner or owner == "operator":
            return None
        head = f"[pipeline {p.name} on {seed.text}: job {run.job}, already started, {state}]\n"
        if owner == ctx.worker_id:
            return head + f"it is yours: job_wait {run.job}. No second run is started."
        raise ToolRefused(head + f"it belongs to {owner}: its end is recorded by its owner, or by the harness once that "
                                 "session ended. No second run is started.")

    def _settled(self, run: Run) -> str:
        """What a start says of a `run` that ended well at the same key: how it stands and where its table or output is."""
        about = f"{run.seed}{f' ({run.subject})' if run.subject else ''}{f' as {run.account}' if run.account else ''}"
        table = (f"table: {run.path} ({RN.counted(self.st.state, run)}); "
                 f"artifact_query(artifact=\"{run.table[:12]}\") reads it") if run.table else ""
        out = f"output: {run.path}" if run.path and not run.table else ""
        return "\n".join(x for x in (f"[pipeline {run.pipeline} on {about}: {RN.stands(run)}, not run again]",
                                     out, table) if x)

    def _gate(self, p: Pipeline, seed: Seed) -> tuple[Literal["approved", "denied"] | None, str, Covered | None]:
        """(the operator's decision on the gate of `p` for `seed`, None where there is no gate or none could be opened; what to add to the
        refusal; what an approval covers). It opens the gate where none stands for this very input, and raises while one waits."""
        ctx = self.ctx
        if p.gate != "default_credentials":
            return None, "", None
        row, step = ctx.scope_item or ctx.worker_id, GT.pipeline_step(p.name, seed.listed)
        denied, (left, approved), opening, pending = GT.recorded(ctx.store, lambda h: (
            bool(h.denied(step=step)), h.run_approval(row, step), h.run_opening(row, step),       # a denial on any row is the seed's
            GT.of(ctx.store.state, row, kind="pipeline", status="pending", step=step)))
        if denied:
            return "denied", "", None
        built = run_input(self.st, ctx.scope, p, seed, self._row)
        if not built.items:
            raise NoInput(seed, built, f"{p.name} has no input on {seed.text}: no endpoint the scope admits is recorded as of a "
                                       f"product whose default login may be tried ({built.dropped} dropped, {len(built.untried)} "
                                       "with none left to try)")
        covered = lambda facts: GT.covers(facts, built.asked, logins=built.logins, of_one=built.of_account)
        if left and covered(approved):
            assert opening is not None                       # an approval left is one of the gate's last opening
            return "approved", "", Covered(built, opening)
        waits = gate_refusal(p, ctx.pipeline_policy, ctx.recon)
        if any(covered(g.get("facts") or {}) for g in pending):
            raise GateWaits(f"{waits} Its gate is open for the operator: carry on elsewhere and hand the step back.")
        try:
            ctx.store.apply(GT.pipeline_gate(row, p.name, seed.listed, built.asked, logins=built.logins, of_one=built.of_account,
                                             untried=len(built.untried),
                                             driven=ctx.actor == "coordinator"), actor=ctx.actor, stamp=ctx.stamp)
        except SeedDenied:
            return "denied", "", None
        except Refused as e:
            return None, f" Its gate could not be opened ({str(e)[:160]}).", None
        named = lambda facts: (facts.get("count") or 0) <= GT.PIPELINE_ENDPOINTS_SHOWN or GT.PIPELINE_DIGEST in facts
        again = (" Its approval did not name the whole endpoint set, and lapsed unspent."
                 if left and not named(approved)
                 else " Its approval covered another endpoint set than the input holds now, and lapsed unspent." if left
                 else " Its pending gate did not name the whole endpoint set."
                 if pending and any(not named(g.get("facts") or {}) for g in pending)
                 else " Its pending gate named another endpoint set than the input holds now." if pending else "")
        raise GateWaits(f"{waits}{again} A gate is open for the operator ({len(built.items)} endpoint(s)); hand the step back "
                        "and carry on: once it is approved, a pipeline_start of it on this row starts the run, once.")

    def _counted(self, p: Pipeline, built: Built) -> Built:
        """`built` as its logins leave it once they are counted: less the steps that log in as an account that the client reserves or whose
        limit is spent. A check for default logins counts the most of one account name it may send a host for every account there, since only
        the pod's templates tell which it tries, and starts where a host has room."""
        ctx, named = self.ctx, [s.login for s in p.steps if s.login]
        terms, write = LG.Terms.of(ctx.roe, ctx.lockout_stops), partial(LG.count, ctx)
        checks = p.gate == "default_credentials"
        if not terms.bind or not (named or checks or terms.reserved and "services" in p.uses):
            return built
        withheld = {name: no[0] for name in named
                    if (no := LG.reserve(ctx.store, terms, [LG.own(built.items, {name: 1})], write)) is not None}
        host = lambda place: place.rpartition(":")[0]
        served = Counter(map(host, {place for places in built.services.values() for place in places}))
        at = LG.places(ctx.store, terms, served)
        rooms = {h: int(min(x.room, served[h] * min(ctx.pipeline_policy.account_logins, built.of_account or x.room)))
                 for h, x in at.items() if x.room is not None} if checks else {}
        if rooms and len(rooms) == len(at) and not any(rooms.values()):
            ends = min((x.until for x in at.values() if x.until is not None), default=None)
            raise (ToolRefused if ends is None or ends - LG.clock() > WAITED else RateWaits)(
                f"{p.name}: the accounts of every host here have had the logins that their limit allows"
                f"{f', until {utc_stamp(ends)}' if ends else ''}. Nothing was sent")
        if (no := LG.reserve(ctx.store, terms, [LG.own((h,), {AC.ANY: n}) for h, n in rooms.items() if n], write)) is not None:
            raise RateWaits(f"{p.name}: {no[1]}. Nothing was sent; retry")
        nobody = {item: tuple(sorted({n for place in places for n in at[host(place)].nobody})) for item, places in built.services.items()}
        return replace(built, rooms=rooms, nobody=nobody, withheld=withheld)

    def _spend(self, p: Pipeline, seed: Seed, covered: Covered) -> None:
        """Spend the approval of the opening `covered` names on the job that has just started and, in the same write, record what it is to
        try as tried, so no later start of any seed asks it. The store refuses a use whose approval is gone or denied since the read."""
        ctx = self.ctx
        row = ctx.scope_item or ctx.worker_id
        try:
            recorded(ctx, ctx.store, [
                {"kind": GT.USE, "scope_item": row, "next_step": GT.pipeline_step(p.name, seed.listed), "opening": covered.opening},
                *of_run(ingest(logins_asked(covered.built, tried=True), "nuclei-default-logins", source=row), p.name)])
        except ApprovalSpent:
            raise ToolRefused(f"pipeline {p.name} on {seed.text}: the approval it started on covered one run and is no "
                              "longer its gate's to spend (another run took it, or the gate was opened again), so its "
                              "job is stopped; hand the step back for a new one") from None
        except SeedDenied:
            raise ToolRefused(f"{gate_refusal(p, ctx.pipeline_policy, ctx.recon, 'denied')}; its job is stopped") from None

    def _ran(self, p: Pipeline, seed: Seed, status: PipelineRunStatus, built: Built, jid: str | None = None, *,
             subject: str, account: str, **kw: Any) -> str:
        """Record the run of `p` as `status`. Returns what the result says of a record the store refused, "" for one it took."""
        refused = ran(self.ctx, p.name, seed.listed, status, subject=subject, account=account, job=jid,
                      held=[*built.held] or None, whole=p.whole(seed.kind) or None, **kw)
        return "" if refused is None else f"\nthe run's record was refused: {str(refused)[:160]}"

    def _policy(self) -> Policy:
        """The engagement's pipeline policy at the rate its bucket holds now, which may have changed since this context was built."""
        policy, rate = self.ctx.pipeline_policy, self.ctx.rate
        return policy if rate is None else replace(policy, rate_limit_rps=rate.rps)

    def _orgs(self) -> tuple[str, ...]:
        roe = self.ctx.roe
        return tuple(roe.sources.github_orgs) if roe is not None else ()

    def _unavailable(self, p: Pipeline, own: Seed | None) -> str | None:
        """Why `p` cannot run on the row's seed `own`: it would tell a third party internal names, or its source lacks its key or an
        organization. None when it can."""
        told = None if own is None else outside_refusal(p, own)
        return told or (None if p.fetcher is None else unavailable(FETCHERS[p.fetcher], orgs=self._orgs()))

    def _fetch(self, p: Pipeline, seed: Seed, built: Built) -> tuple[str, str]:
        """Run the fetcher of `p` on the names of `seed`, keep its output whole as an artifact and record what its kind's rules select.
        Returns the result's text and what the journal and the run say."""
        ctx, f = self.ctx, FETCHERS[p.fetcher or ""]
        scope = ctx.scope
        assert scope is not None
        names = sorted({*built.items, *(e["asset"] for e in INPUTS[p.input].entries(self.st.inventory, seed)
                                        if e["kind"] == "name" and scope.holds(e["asset"]))})
        domains = [d for d in own_domains(names) if scope.classify(d) != "excluded"] if seed.kind == "hosts" else [seed.text]
        try:
            with f.lock:
                got = f.run(Job(seed.text, names, domains, self._orgs(), live=ctx.live))
            stored = AF.copy_in(ctx.store.dir, f.kind, got.chunks)
        except FetchError as e:
            raise ToolRefused(str(e)) from None
        except (OSError, AF.CompressionError) as e:
            raise ToolRefused(f"the fetched output could not be kept ({type(e).__name__}); nothing was recorded") from None
        ctx.live()
        kind = AK.kinds()[f.kind]
        events, dropped = ([], []) if MA.held(ctx, kind, stored) else MA.selection(
            ctx, kind, stored, name=posixpath.join("harness", f.name, seed.slug), source=got.source)
        events = cut(ctx, events, lambda why, subject, n: dropped.append((why, subject, n)))
        events = of_run(events, p.name)
        results = recorded_each(ctx, ctx.store, events)
        said = got.summary + (f"; stopped early: {got.note}" if got.note else "")
        journal(ctx, f"{p.name} on {seed.listed}: {said}", category="target")
        return _fetched(p, seed, f.kind, stored, said, events, results, dropped), said


def start(tools: PipelineTools, p: Pipeline, subject: str = "", account: str = "", among: int = 1, since: int = 0) -> str:
    """Start `p` on the seed of the row, about `subject` ("": the row) as `account` ("": nobody). `among`: how many runs go at once, which
    the rate's share is divided by. `since`: the ledger position a run must be newer than to stand for this one."""
    tools.ctx.check_roe()
    with GATED if p.gate == "default_credentials" else nullcontext():
        return tools._start(p, subject, account, among, since)


def _fetched(p: Pipeline, seed: Seed, kind: str, stored: AF.Stored, said: str, events: list[dict],
             results: list, dropped: list[tuple[str, str, int]]) -> str:
    """What a fetch's result says. No key and no URL of a request is in it."""
    rows = [f"[pipeline {p.name} on {seed.text}: harness fetch {p.fetcher}]", said]
    rows.append(f"artifact {stored.hash[:16]} ({kind}, {stored.size} bytes) kept whole; read it with artifact_query")
    kept = [e for e, r in zip(events, results, strict=False) if not isinstance(r, Exception) and e["kind"] != "artifact.recorded"]
    refused = [str(r)[:160] for r in results if isinstance(r, Exception)]
    said = summary(kept) or ("held already" if not events else "nothing new")
    rows.append(f"recorded: {said}" + "".join(f"; dropped {n} {why}" for why, _subjects, n in dropped)
                + (f"; {len(refused)} record(s) refused: {refused[0]}" if refused else ""))
    return "\n".join(rows)


def job_running(ex, jid: str) -> bool:
    """Whether job `jid` still runs; while the pod cannot be asked it counts as running."""
    try:
        return ex.job_status(jid)[0] == "running"
    except NoJob:
        return False
    except ExecError:
        return True


def _started(jid: str, run: Plan) -> str:
    """What a started pipeline's result says."""
    built, p = run.built, run.pipeline
    steps = "\n".join(f"{i}. {s if len(s) <= STEP_CHARS else s[:STEP_CHARS - 1] + '…'}" for i, s in enumerate(run.steps, 1))
    return (f"[pipeline {p.name} on {run.seed.text}: job {jid}]\n"
            f"input: {len(built.items)} item(s); dropped by the scope check: {built.dropped}; skipped as no target "
            f"(CDN edge, provider host, special address, an http port that only redirects): {built.skipped}\n"
            f"rate: {run.rate}/s ({p.rate} of the scan policy)\n"
            f"output: {run.out}\n"
            f"steps:\n{steps}\n"
            f"Next: job_wait {jid}; its end records what the pipeline left under {run.out}.")
