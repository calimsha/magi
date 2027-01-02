"""The runs a row's declared steps name (`Declared.run`, `coordinator/driver.py`): the harness runs a step's pipeline on
its subject, and the run closes the step or leaves it, with why. The coordinator, its passes and the pod's jobs are real;
the sessions are scripted."""
from __future__ import annotations

import asyncio
import ipaddress
import re
import threading
import time
from collections.abc import Callable, Iterator, Mapping
from datetime import UTC, datetime, timedelta
from functools import partial
from typing import Any
from unittest.mock import Mock

import httpx
import pytest
import yaml
from fixtures.checklists import corpus, decl
from fixtures.coordinator import (
    CLEAN,
    FakePlanner,
    FakeRuntime,
    handback,
    handler_script,
    hold_role,
    hold_target,
    on_row,
    own_cfg,
    part_of,
    reads_part,
    said_of,
    scout_script,
)
from fixtures.engyaml import amend_engagement
from fixtures.gateway_keeper import keeper
from fixtures.gateway_says import refuses
from fixtures.ledger_seed import (
    attempt_event,
    came_of,
    helper_session,
    host_lead,
    on_a_line,
    provided,
    session_says,
    stamp_of,
)
from fixtures.pipelines import known_table, scope_of, ships
from fixtures.pod_net import gateway_says
from fixtures.scope_rig import operator
from fixtures.step_runs import CONTENT, StepRig, row_step
from fixtures.tuned import tuned
from fixtures.worker import async_text_caller, context_of

from magi.coordinator import checklists as CK
from magi.coordinator import driver as DV
from magi.coordinator import gate_kinds as GK
from magi.coordinator import gates as G
from magi.coordinator import seeding as SD
from magi.coordinator import stages as ST
from magi.coordinator.memory import kept_in
from magi.coordinator.reconcile import REAP
from magi.engagement.loader import sync_ledger
from magi.engagement.models import ScanPolicy
from magi.engagement.render import inventory as INV
from magi.engagement.settings import change_settings
from magi.exec import fetchers as FE
from magi.exec import pipelines as PX
from magi.exec.ratebucket import Part, RateBucket
from magi.exec.service import ExecService
from magi.mcp import tools_pipelines as TP
from magi.mcp.refusal import PathWaits, RateWaits, ToolRefused
from magi.mcp.worker import DRIVER, build_worker_mcp
from magi.runtime.prompt import SCOUT_LIST
from magi.skills import checklists as CL
from magi.state import EventStore
from magi.state import artifacts as SA
from magi.state import closures as CLS
from magi.state import facets as FC
from magi.state import families as FAM
from magi.state import gates as GT
from magi.state import goal_records as GR
from magi.state import holds as HD
from magi.state import inventory as IV
from magi.state import lifecycle as LC
from magi.state import models as M
from magi.state import not_tested as NT
from magi.state import pipeline_runs as RN
from magi.state import rank as RK
from magi.state import recon as RCN
from magi.state import rows as RW
from magi.state import tracks as TR
from magi.state.supports import Job, Look
from magi.state.views import plan as PLN
from magi.state.views import spawn as SP
from magi.state.views import viewed

SI, WEB = "10.0.0.5", "80/tcp"
INPUTS = row_step("inputs-listed", "app-inputs", closes={"fact": "inputs", "shape": "text"})
REACTS = row_step("inputs-probed", "app-react", closes={"fact": "reactions", "shape": "text"})
FOLLOWS = {"after": ["app-inputs"], "needs": ["app-inputs"]}
BOTH = {"app-inputs": {}, "app-react": FOLLOWS}


@pytest.fixture
def make(tmp_path, monkeypatch) -> Iterator[Callable[..., StepRig]]:
    """`make(steps, pipes, **StepRig's arguments)`: a rig closed when the test ends."""
    made: list[StepRig] = []

    def one(steps: list[dict], pipes: Mapping[str, Mapping[str, Any]], **kw: Any) -> StepRig:
        made.append(StepRig(tmp_path, monkeypatch, steps, pipes, **kw))
        return made[-1]
    yield one
    for rig in made:
        rig.close()


def ended(rig: StepRig, *names: str) -> bool:
    """Whether the newest run of each of `names` on the web port ended."""
    return all((r := rig.run(n, subject=WEB)) is not None and r.status == "ended" for n in names)


@pytest.mark.security
def test_r4_a_steps_run_that_ended_well_closes_every_step_that_names_it_with_the_table_it_left(make):
    """R4: the end of the harness's own run, with exit 0 and its table recorded, closes the step on its subject with no
    word of a session. Two steps that name one pipeline on one subject are one run, and both are settled by it."""
    rig = make([INPUTS, row_step("not-found", "app-inputs")], {"app-inputs": {}})
    rig.map(SI, "80:http", "22:ssh")
    asyncio.run(rig.passes(lambda: rig.standing("inputs-listed") == FC.CLOSED))
    assert rig.runs() == [(SI, "app-inputs", WEB, "started"), (SI, "app-inputs", WEB, "ended 0")]
    assert rig.ran("app-inputs") == [f"{SI}:80"] and rig.standing("not-found") == FC.CLOSED
    run = rig.run("app-inputs", subject=WEB)
    assert run is not None and run.path and run.table
    assert rig.line("inputs-listed").startswith(f"closed by app-inputs: {run.path} (1 line(s))")
    [f] = rig.steps("inputs-listed")
    assert {k: v for k, v in FC.held(rig.st, SI, f)["answer"].items() if k in ("value", "evidence")} == {
        "value": "1 line(s)", "evidence": run.path}
    kept = [e for e in rig.c.store.log.events(kinds=("artifact.recorded",)) if e["hash"] == run.table]
    assert [e["name"] for e in kept] == [run.path] and rig.c.store.verify()
    assert not rig.c.store.log.events(kinds=("facet.answer",))
    assert RN.tables(rig.st, SI) == (f"app-inputs {WEB}: {run.path} (artifact {run.table[:12]})",)


@pytest.mark.security
def test_r4_a_step_whose_run_failed_stays_open_with_why_and_a_sessions_answer_in_its_shape_closes_it(make):
    """R4: a run that did not end with exit 0 closes nothing. Its attempts spent, the step is the row's session's: its
    brief says how the run stands, an answer out of the step's shape leaves it open and one in it closes it."""
    count, briefs = {"closes": {"fact": "inputs", "shape": "count"}}, list[str]()

    def answers(call: dict) -> dict:
        def said(value: str) -> dict:
            return {"kind": "facet.answer", "scope_item": SI, "facet": rig.steps("inputs-listed")[0]["id"], "value": value,
                    "evidence": "evidence/inputs.txt"}
        st, mp = rig.c.store.snapshot()
        briefs.append(SP.stage_brief(st, mp, SI, first=True)[0])
        worker = f"worker:{call['worker_id']}"
        rig.c.store.apply(said("some of them"), actor=worker, stamp=stamp_of(rig.c.store, worker))
        assert rig.standing("inputs-listed") == FC.OPEN
        return handback("mapped", emit=[said("12")])
    rig = make([{**INPUTS, **count}], {"app-inputs": {}}, rt=FakeRuntime(handler_script(answers)[0]))
    rig.map(SI, "80:http")
    rig.lay("fail", "app-inputs")
    asyncio.run(rig.passes(lambda: rig.sessions("handler")))
    assert rig.runs() == [(SI, "app-inputs", WEB, "started"), (SI, "app-inputs", WEB, "ended 1")] * 2
    assert "app-inputs: ended with exit 1" in rig.line("inputs-listed")
    assert "app-inputs: ended with exit 1: it did not complete" in briefs[0] and SP.RUN_LEFT in briefs[0]
    asyncio.run(rig.passes(lambda: rig.standing("inputs-listed") == FC.CLOSED))
    assert len(rig.runs()) == 4


def test_a_run_with_no_input_and_one_the_scan_policy_refuses_leave_their_step_open_and_the_policys_word_starts_it(make, monkeypatch):
    """A run with no input is recorded empty and one the policy refuses is recorded refused, each once; the refused one
    starts when the policy allows its gate."""
    rig = make([INPUTS, REACTS, row_step("silent-probed", "app-silent", closes={"fact": "silent", "shape": "text"})],
               {**BOTH, "app-react": {"gate": "probe"}, "app-silent": {"input": "table", "reads": ["app-inputs"], **FOLLOWS}},
               type_="client", mode="supervised", roe={"scan": {"probe": "off"}})
    rig.map(SI, "80:http")
    rig.lay("blank", "app-inputs")
    asyncio.run(rig.passes(lambda: rig.sessions("handler")))
    assert rig.standing("inputs-listed") == FC.CLOSED
    assert rig.line("silent-probed").startswith("app-silent: recorded empty")
    assert "app-react: refused" in rig.line("inputs-probed") and "scan.probe: off" in rig.line("inputs-probed")
    assert rig.standing("silent-probed") == rig.standing("inputs-probed") == FC.OPEN
    refusal = DV.refusal
    monkeypatch.setattr(DV, "refusal", lambda *a: (why := refusal(*a)) and f"{why}, worded another way")
    asyncio.run(rig.passes(lambda: not rig.c.effects.driving))
    assert [r for r in rig.runs() if r[1] != "app-inputs"] == [
        (SI, "app-react", WEB, "refused"), (SI, "app-silent", WEB, "empty")]
    amend_engagement(rig.d, roe=lambda roe: {**roe, "scan": {"probe": "safe"}})
    asyncio.run(rig.passes(lambda: rig.standing("inputs-probed") == FC.CLOSED))
    assert rig.ran("app-react") == [f"{SI}:80"] and rig.ran("app-silent") == []


@pytest.mark.security
def test_s5_a_step_whose_pipeline_never_runs_is_refused_with_whose_word_it_is_and_runs_once_the_list_lets_it(make):
    """S5, on a host's row: the harness starts nothing, the step's line, the refusal a session gets and the documents name the
    list, and the row's session starts all the same. Off the list, the step is run at the next pass."""
    rig = make([INPUTS, REACTS], BOTH, type_="client", mode="supervised", roe={"scan": {"probe": "safe", "never": ["app-inputs"]}})
    rig.map(SI, "80:http")
    asyncio.run(rig.passes(lambda: rig.sessions("handler")))
    said = "`roe.scan.never` of this engagement lists app-inputs"
    assert rig.line("inputs-listed").startswith(f"app-inputs: {said}") and rig.ran("app-inputs") == rig.ran("app-react") == []
    st, mp = rig.c.store.snapshot()
    assert any(said in ref for h in NT.not_tested(rig.c.store, st, mp).hosts for part in h.parts.values() for g in part for ref in g.refs)
    helper_session(rig.c.store, "scout", SI, "scout-9")
    scout = async_text_caller(build_worker_mcp(context_of(rig.d, "scout", "scout-9", store=rig.c.store, scope_item=SI)))
    refused = asyncio.run(scout("pipeline_start", pipeline="app-inputs", seed=SI))
    assert said in refused and "go on with the rest and ask nobody" in refused and "is the harness's to run" not in refused
    amend_engagement(rig.d, roe=lambda roe: {**roe, "scan": {**roe["scan"], "never": []}})
    asyncio.run(rig.passes(lambda: rig.standing("inputs-listed") == FC.CLOSED))
    assert rig.ran("app-inputs") == [f"{SI}:80"]


def test_a_web_port_mapped_later_opens_its_own_step_and_its_own_run_on_that_port_alone(make):
    rig = make([INPUTS], {"app-inputs": {}})
    rig.map(SI, "80:http")
    asyncio.run(rig.passes(lambda: rig.standing("inputs-listed") == FC.CLOSED))
    rig.map(SI, "8443:https")
    asyncio.run(rig.passes(lambda: rig.standing("inputs-listed", subject="8443/tcp") == FC.CLOSED))
    assert rig.ran("app-inputs") == [f"{SI}:80", f"{SI}:8443"]
    assert rig.standing("inputs-listed", subject=WEB) == FC.CLOSED


@pytest.mark.parametrize(("kind", "read", "left"), [
    ("web", ["80:http", "3000:", "81:", "9000:cslistener", "7001:http", "7002:ssl/http", "7003::nginx"],
     ["22:ssh", "8080:redis:Redis key-value store", "49670:ncacn_http:Microsoft Windows RPC over HTTP", "593:http-rpc-epmap",
      "465:"]),
    ("tls", ["443:http", "465:", "853:", "8883:mqtt", "1465:smtps", "7002:ssl/http"], ["80:http", "3000:", "25:smtp"])])
def test_the_ports_a_step_opens_on_are_the_ports_its_pipelines_input_holds(make, kind, read, left):
    """A step and its pipeline's input read each mapped port as web or TLS alike."""
    rig = make([row_step("asked", "app-ports", when={kind: True})], {"app-ports": {"input": kind}})
    rig.map(SI, *read, *left)
    asyncio.run(rig.passes(lambda: rig.ran("app-ports")))
    ports = {p.partition(":")[0] for p in read}
    assert {f["subject"]["key"] for f in rig.steps("asked")} == {f"{p}/tcp" for p in ports}
    assert set(rig.ran("app-ports")[0].split(",")) == {f"{SI}:{p}" for p in ports}


LATE, LEAD = "8443/tcp", f"{SI}#f-001"
USED = decl("used", per="account", phase="foothold")


def shut(rig: StepRig, *rows: str) -> bool:
    """Whether each of `rows`, the host's own when none is named, is closed."""
    return all((r := TR.coverage_row(rig.st, si)) is not None and LC.done(r) for si in rows or (SI,))


def reopened(rig: StepRig) -> list[tuple[str, str, str]]:
    """(row, reason, key) of each reopening recorded."""
    return [(e["scope_item"], e["reason"], e["key"]) for e in rig.c.store.log.events(kinds=("coverage.revisit",))]


async def ticks(rig: StepRig, n: int = 5) -> None:
    rig.one_loop()
    for _ in range(n):
        await rig.c.tick()


def test_a_port_a_leads_session_maps_after_its_host_closed_reopens_the_host_once_for_its_step_and_its_run(make):
    """A web port mapped on a closed host reopens it once, and no session of it starts before the port's step is open and
    its run ended."""
    def works(call: dict) -> dict:
        emit = [{"kind": "map.upsert_host", "host": SI, "ports": ["8443/tcp:https"]},
                attempt_event(LEAD, "F-001", "achieved", not_a_finding="the reply holds nothing")]
        return handback("looked", coverage_verdict="clean", emit=emit if call["scope_item"] == LEAD else [])
    rig = make([INPUTS], {"app-inputs": {}}, rt=FakeRuntime(scout_script(base=handler_script(works)[0])[0]))
    rig.map(SI, "80:http")

    async def go() -> None:
        await rig.passes(lambda: shut(rig))
        host_lead(rig.c.store, SI, "/login?user")
        await rig.passes(lambda: reopened(rig))
        st, mp = rig.c.store.snapshot()
        assert on_a_line(SP.spawn_brief(st, mp, SI, "handler"), LATE, "+4 attempts")
        assert rig.standing("inputs-listed", subject=LATE) == FC.OPEN
        await rig.passes(lambda: shut(rig, SI, LEAD))
        rig.map(SI, "8443:https")
        await ticks(rig)
    asyncio.run(go())
    assert reopened(rig) == [(SI, "surface", LATE)] and shut(rig, SI, LEAD)
    assert rig.ran("app-inputs") == [f"{SI}:80", f"{SI}:8443"] and rig.standing("inputs-listed", subject=LATE) == FC.CLOSED
    [at] = [e["seq"] for e in rig.c.store.log.events(kinds=("coverage.revisit",))]
    assert [e["kind"] for e in rig.c.store.log.events(at, ("facet.open", "pipeline.run", "handler.spawn", "coverage.close"))
            if e["scope_item"] == SI] == ["facet.open", "pipeline.run", "pipeline.run", "handler.spawn", "coverage.close"]
    assert rig.c.store.verify()


def learns(rig: StepRig, new: str) -> None:
    """`new` is recorded of the host: a port no step was about, or a credential."""
    if new == "a port":
        rig.map(SI, "8443:https")
    else:
        rig.c.store.apply({"kind": "cred.set", "cred": "loot/late.pw", "type": "password", "found_on": SI})
        rig.c.store.apply(came_of("loot/late.pw", SI))


def test_a_closed_host_reopens_for_an_account_new_to_it_and_for_no_further_session_of_one_it_had_a_step_about(make):
    """A closed host reopens for an account new to it, and not for a further session of one it already had a step about."""
    alice = "evidence/provided/alice.password"

    def login(user: str, n: int) -> tuple[dict, dict]:
        ref = f"loot/{user}-{n}.txt"
        return ({"kind": "cred.set", "cred": ref, "type": "token", "found_on": SI, "derived_from": f"evidence/provided/{user}.password"},
                session_says("opened", SI, cred=ref))

    def works(call: dict) -> dict:
        if (row := call["scope_item"]) == SI:
            emit = [{"kind": "facet.answer", "scope_item": SI, "facet": f["id"], "value": "read", "evidence": "evidence/as.txt"}
                    for f in rig.steps("used") if FC.standing(rig.st, SI, f) == FC.OPEN] or [*login("alice", 0)]
        else:
            emit = [*(ev for n in range(1, 6) for ev in login("alice" if row == LEAD else "bob", n)),
                    attempt_event(row, row[-5:].upper(), "achieved", not_a_finding="the reply holds nothing")]
        return handback("looked", coverage_verdict="clean", emit=emit)
    rig = make([USED], {}, rt=FakeRuntime(scout_script(base=handler_script(works)[0])[0]))
    provided(rig.c.store, "alice", "bob", on=SI, sharing="shared")

    async def go() -> None:
        await rig.passes(lambda: shut(rig))
        assert rig.standing("used", subject="loot/alice-0.txt") == FC.CLOSED
        host_lead(rig.c.store, SI, "/login?user")
        await rig.passes(lambda: shut(rig, LEAD))
        await ticks(rig)
        assert reopened(rig) == [] and shut(rig)
        assert sum(c.get("session_of") == alice for c in rig.st["cred_approvals"]) == 6
        host_lead(rig.c.store, SI, "/cart?id")
        await rig.passes(lambda: reopened(rig) and shut(rig, SI, f"{SI}#f-002"))
        await ticks(rig)
    asyncio.run(go())
    assert reopened(rig) == [(SI, "account", "loot/bob-1.txt")] and shut(rig)
    [step], again = rig.steps("used", subject="loot/bob-1.txt"), rig.sessions("handler", SI)[-1]
    assert f"- {step['id']}: the used step (bob)" in again["objective"] and "alice" not in again["objective"]
    [at] = [e["seq"] for e in rig.c.store.log.events(kinds=("coverage.revisit",))]
    assert rig.c.store.log.events(at)[0]["kind"] == "facet.open"                       # the same pass, nothing between them
    assert [e["kind"] for e in rig.c.store.log.events(at, ("facet.open", "handler.spawn", "coverage.close"))
            if e["scope_item"] == SI] == ["facet.open", "handler.spawn", "coverage.close"]
    assert rig.c.store.verify()


@pytest.mark.security
@pytest.mark.parametrize("new", ("a port", "a credential"))
@pytest.mark.parametrize("word", ("closed it", "kept it closed"))
def test_o1_a_port_mapped_on_a_host_the_operator_closed_reopens_nothing(make, word, new):
    """O1: no record of what is on a host ends the operator's word on its row."""
    rig = make([INPUTS, USED], {"app-inputs": {}})
    rig.map(SI, "80:http")

    async def go() -> None:
        if word == "closed it":
            rig.c.store.apply({"kind": "coverage.close", "scope_item": SI, "state": "covered", "verdict": "clean"},
                              actor="operator")
        else:
            await rig.passes(lambda: shut(rig))
            rig.c.store.apply(LC.keep_closed_event(SI), actor="operator")
        learns(rig, new)
        await ticks(rig)
    asyncio.run(go())
    assert reopened(rig) == [] and shut(rig) and rig.steps("inputs-listed", subject=LATE) == []


def test_a_step_added_to_the_checklist_about_a_port_a_closed_host_held_reopens_nothing(make):
    """A step added to the checklist reopens no closed host; once a new port does, the row holds that step on each port."""
    rig = make([INPUTS], {"app-inputs": {}})
    rig.map(SI, "80:http")

    async def go() -> None:
        await rig.passes(lambda: shut(rig))
        rig.declare(INPUTS, row_step("not-found", "app-inputs"))
        await ticks(rig)
        assert reopened(rig) == [] and shut(rig) and rig.steps("not-found") == []
        rig.map(SI, "8443:https")
        await rig.passes(lambda: reopened(rig))
    asyncio.run(go())
    assert {f["subject"]["key"] for f in rig.steps("not-found")} == {WEB, LATE}


@pytest.mark.parametrize("new", ("a credential", "a port"))
def test_what_reopens_a_closed_host_as_the_operator_finishes_leaves_it_open_and_starts_nothing(make, new):
    """The finish and the record both came since the last pass: the host does not read covered, and no session of it and
    no run starts."""
    rig, worked = make([INPUTS, USED], {"app-inputs": {}}), list[dict]()
    rig.map(SI, "80:http")

    async def go() -> str:
        await rig.passes(lambda: shut(rig))
        worked.extend(rig.sessions("handler"))
        learns(rig, new)
        rig.c.store.apply({"kind": "finish"}, actor="operator")
        return str(await rig.c.tick())
    assert asyncio.run(go()) == "done"
    row = TR.coverage_row(rig.st, SI)
    assert row is not None and LC.state(row) == "revisit" and len(reopened(rig)) == 1
    assert rig.ran("app-inputs") == [f"{SI}:80"] and rig.sessions("handler") == worked


def test_a_pipeline_waits_for_the_one_it_follows_on_the_same_port_and_starts_once_that_one_settled(make):
    """A follower is refused on the port where the run it follows failed and runs on the other; once that run settles, it
    runs on both."""
    rig = make([REACTS, INPUTS], BOTH)                       # the order they run in is `after`'s, not the file's
    rig.map(SI, "80:http")
    rig.lay("fail", "app-inputs")
    asyncio.run(rig.passes(lambda: rig.sessions("handler")))
    assert all(x in rig.line("inputs-probed") for x in ("app-react: not run", "app-inputs", "exit 1"))
    rig.lift("fail", "app-inputs")
    rig.map(SI, "81:http")
    asyncio.run(rig.passes(lambda: rig.standing("inputs-probed", subject="81/tcp") == FC.CLOSED))
    assert rig.ran("app-react") == [f"{SI}:81"]
    run = {"kind": "pipeline.run", "scope_item": SI, "pipeline": "app-inputs", "seed": f"{SI}/32", "subject": WEB}
    rig.c.store.apply({**run, "status": "started", "job": "j-again"}, actor=DRIVER)
    rig.c.store.apply({**run, "status": "ended", "job": "j-again", "exit": 0}, actor=DRIVER)
    asyncio.run(rig.passes(lambda: rig.standing("inputs-probed", subject=WEB) == FC.CLOSED))
    assert rig.ran("app-react") == [f"{SI}:81", f"{SI}:80"]


def test_no_session_of_a_row_starts_before_its_recon_runs_ended_and_a_run_of_another_phase_holds_none(make):
    """A handler waits for its row's recon runs; a sweep's run holds no session, and its step is no part of the stage
    while it runs."""
    silent = row_step("silent-inputs", "app-silent", phase="sweep")
    rig = make([INPUTS, silent], {**BOTH, "app-silent": {}}, rt=FakeRuntime(handler_script(CLEAN)[0]))
    rig.map(SI, "80:http")

    async def go() -> None:
        rig.lay("hold", "app-inputs")
        rig.lay("hold", "app-silent")
        await rig.passes(lambda: rig.ran("app-inputs"))
        for _ in range(20):
            await rig.c.tick()
        assert not rig.c.rt.calls and DV.driving(rig.c)
        rig.lift("hold", "app-inputs")                       # it ends while the handler waits for it
        await rig.passes(lambda: rig.sessions("handler"))
        assert ended(rig, "app-inputs") and not rig.sessions("scout")
        await rig.passes(lambda: rig.ran("app-silent"))
        [f] = rig.steps("silent-inputs")
        assert FC.driven(rig.st, SI, f) and FC.recon(f) is False
        assert "silent-inputs" not in str(rig.sessions("handler")[0]["objective"])
        rig.lift("hold", "app-silent")
        await rig.passes(lambda: ended(rig, "app-silent"))
    asyncio.run(go())


MAPPED = "10.0.0.6"


@pytest.mark.parametrize("how", ["mapped", "promoted"])
def test_a_host_made_a_target_during_a_pass_has_its_runs_before_its_first_session(make, monkeypatch, how):
    """A host made a target in the middle of a pass has its steps opened and their runs ended before its first handler."""
    rig = make([INPUTS], {"app-inputs": {}}, rt=FakeRuntime(handler_script(CLEAN)[0]))
    rig.map(SI, "80:http")
    landing, promoted = SD.track_stage, list[str]()

    async def awaits(c: Any) -> bool:
        waits = await landing(c)
        if promoted:
            rig.map(MAPPED, "80:http")
            c.store.apply({"kind": "coverage.set", "scope_item": promoted.pop(), "note": "promoted"}, actor="operator")
        return waits
    monkeypatch.setattr(SD, "track_stage", awaits)

    async def go() -> None:
        await rig.passes(lambda: rig.sessions("handler", SI))
        rig.lay("hold", "app-inputs")
        rig.c.store.apply({"kind": "scope.rule", "host": MAPPED, "action": "allow"}, actor="operator")
        if how == "mapped":
            rig.map(MAPPED, "80:http")
        else:
            promoted.append(MAPPED)
        await rig.passes(lambda: f"{MAPPED}:80" in rig.ran("app-inputs"))
        for _ in range(20):
            await rig.c.tick()
        assert not [x for x in rig.c.rt.calls if x["scope_item"] == MAPPED]
        rig.lift("hold", "app-inputs")
        await rig.passes(lambda: rig.sessions("handler", MAPPED))
        run = rig.run("app-inputs", MAPPED, WEB)
        assert run is not None and run.status == "ended" and not rig.sessions("scout")
    asyncio.run(go())


def test_the_planners_first_turn_waits_for_the_first_look_of_the_hosts(make):
    """The planner reads a map, so it is not woken before the hosts' first scans ended."""
    rt, planner = FakeRuntime(handler_script(CLEAN)[0]), FakePlanner()
    own_cfg(rt).setdefault("coordinator", {})["planner_session"] = "shadow"
    hold_role(rt, "handler")                                 # the run goes on
    rig = make([INPUTS], {"app-inputs": {}}, rt=rt, planner=planner)
    rig.map(SI, "80:http")
    rig.lay("hold", "app-inputs")

    async def go() -> None:
        await rig.passes(lambda: rig.ran("app-inputs"))
        for _ in range(20):
            await rig.c.tick()
        assert planner.wakes == []
        rig.lift("hold", "app-inputs")
        await rig.passes(lambda: planner.wakes)
        assert ended(rig, "app-inputs")
    asyncio.run(go())


@pytest.mark.parametrize("step", [
    row_step("udp-top", "host-udp", per="row", closes={"fact": "udp-open", "shape": "names"}),
    row_step("vhosts", "app-vhosts", closes={"fact": "vhosts", "shape": "names"})], ids=lambda s: s["run"])
def test_a_run_that_goes_aside_is_waited_for_by_no_session_and_by_the_rows_close(make, step):
    """An `aside` run holds no session and starts after the other runs due, but the row does not close before it ends."""
    name, shipped = step["run"], PX.load_pipelines(CONTENT / "pipelines")
    rig = make([step, INPUTS], {"app-inputs": {}, name: {"aside": str(shipped[name].aside).lower()}},
               rt=FakeRuntime(scout_script()[0]), budgets={"max_concurrent_handlers": 1})
    rig.map(SI, "80:http")

    async def go() -> None:
        rig.lay("hold", name)
        await rig.passes(lambda: rig.sessions("handler"))
        assert ended(rig, "app-inputs") and [r[1] for r in rig.runs()].index("app-inputs") == 0
        for _ in range(20):
            await rig.c.tick()
        row = TR.coverage_row(rig.st, SI)
        assert rig.ran(name) and row is not None and not LC.done(row) and len(rig.sessions("handler")) == 1
        assert step["id"] not in str([x["objective"] for x in rig.sessions("handler")])
        st, mp = rig.c.store.snapshot()
        brief = SP.stage_brief(st, mp, SI, first=True)[0]
        assert f"{name}: runs as job" in brief and SP.RUN_LEFT not in brief       # told of, and not to do it by hand
        rig.lift("hold", name)
        await rig.passes(lambda: LC.done(TR.coverage_row(rig.st, SI) or {}))
        assert rig.standing(step["id"]) == FC.CLOSED
    asyncio.run(go())


@pytest.mark.security
@pytest.mark.parametrize("late", [False, True], ids=["before-the-first-session", "during-it"])
def test_r4_a_name_the_look_found_is_asked_of_one_session_and_the_row_does_not_close_before_it_answers(make, late):
    """R4: the end of a run closes no step that asks for names while its table says that one differs. Found before the first
    session it is in that one's brief, found later it is the next stage's, and either way it is asked for once."""
    [shipped] = [d for d in CL.read_skill(CONTENT, "web-recon") if d.id == "vhosts"]
    step = row_step("vhosts", "app-vhosts", closes=shipped.closes.model_dump(exclude_none=True, exclude_defaults=True))
    asked = list[bool]()

    def works(call: dict) -> dict:
        st, mp = rig.c.store.snapshot()
        [f] = rig.steps("vhosts")
        brief = SP.stage_brief(st, mp, SI, facets=call.get("facets") or (), first=not asked)[0]
        asked.append("do: settle the vhosts step" in brief and "app-vhosts: ran: " in brief and "differs 1" in brief)
        return handback("read", coverage_verdict="clean", emit=[
            {"kind": "facet.answer", "scope_item": SI, "facet": f["id"], "value": ["dev.acme.test"],
             "evidence": "evidence/names.txt"}] if asked[-1] else [])
    rig = make([step, INPUTS], {"app-inputs": {}, "app-vhosts": {"aside": "true"}}, rt=FakeRuntime(handler_script(works)[0]))
    first, last = ("app-inputs", "app-vhosts") if late else ("app-vhosts", "app-inputs")
    rig.map(SI, "80:http")
    rig.lay("differs", "app-vhosts")
    rig.lay("hold", last)

    async def go() -> None:
        await rig.passes(lambda: ended(rig, first) and (not late or rig.sessions("handler")))
        for _ in range(20):
            await rig.c.tick()
        assert len(rig.sessions("handler")) == late and not shut(rig)
        rig.lift("hold", last)
        await rig.passes(lambda: shut(rig))
    asyncio.run(go())
    assert asked == ([False, True] if late else [True])
    assert rig.standing("vhosts") == FC.CLOSED and len(rig.ran("app-vhosts")) == 1


@pytest.mark.security
def test_s3_a_step_that_does_more_than_look_waits_for_testing_and_holds_nothing_of_a_host_promoted_before(make):
    """S3: under `recon`, no step that does more than look starts a run or a session or keeps its row open; its line says
    what it waits for, and `testing` runs it."""
    allowed = PX.Policy(ScanPolicy(brute_force="permutations", default_credentials="gated", probe="all"))
    shipped = PX.load_pipelines(CONTENT / "pipelines").values()
    waits = {p.name for p in shipped if RN.LOOKS in (PX.gate_refusal(p, allowed, True, "approved") or "")}
    assert waits - {p.name for p in shipped if p.stage == "row"} == {"int-smb", "int-ldap", "ext-default-login", "int-default-login"}
    assert waits >= {p.name for p in shipped if p.stage == "row"}
    host = "www.acme.test"
    names = row_step("vhosts", "app-vhosts", closes={"fact": "vhosts", "shape": "names"})
    rig = make([INPUTS, names], {"app-inputs": {}, "app-vhosts": {}}, scope=(("domain", "*.acme.test"),),
               type_="client", mode="supervised", admission="inventory", rt=FakeRuntime(scout_script()[0]))

    def depth(value: str) -> None:
        change_settings(rig.d, rig.c.store, {"roe.depth": value}, cfg=rig.c.cfg)
        rig.c.reload_engagement()

    def standing(id_: str) -> str:
        return rig.standing(id_, host)
    rig.net.dns[host] = (["10.0.0.5"], "")
    rig.c.store.apply({"kind": "inventory.upsert", "asset": host, "cls": "in", "live": True, "evidence": "seen"})
    rig.c.store.apply({"kind": "coverage.set", "scope_item": host}, actor="operator")
    rig.map(host, "80:http", "81:http")
    depth("recon")
    asyncio.run(rig.passes(lambda: rig.steps("vhosts", host)))
    asyncio.run(ticks(rig, 20))
    assert {FC.standing(rig.st, host, f) for n in ("inputs-listed", "vhosts") for f in rig.steps(n, host)} == {FC.DORMANT}
    assert rig.ran("app-inputs") == rig.ran("app-vhosts") == [] and rig.runs() == []
    assert [f["name"] for f in FC.blocking(rig.st, host)] == []
    [line] = {FC.run_words(rig.st, host, f) for f in rig.steps("vhosts", host)}
    assert line == f"app-vhosts: {RN.LOOKS}" and "roe.depth" in line
    st, mp = rig.c.store.snapshot()
    brief, open_ = SP.spawn_brief(st, mp, host, "handler"), {f["id"] for f in SP.open_recon(st, mp, host)}
    assert open_.isdisjoint(f["id"] for f in rig.steps("vhosts", host))
    assert all(f"{f['id']} the vhosts step — record_answer: names — DORMANT — app-vhosts: waits for testing" in brief
               for f in rig.steps("vhosts", host))
    assert [x for x in rig.c.rt.calls if x["scope_item"] == host] == []
    shown = [f for f in PLN.row_facets(st, mp, host) if f["name"] == "the vhosts step"]
    assert [f["waits"] for f in shown] == [RN.LOOKS] * 2
    told = NT.not_tested(rig.c.store, st, mp)
    assert any(NT.LOOKED in g.said for h in told.hosts for part in h.parts.values() for g in part)
    with pytest.raises(ToolRefused, match="waits for testing"):       # nor by a start that waited for its turn meanwhile
        TP.start(TP.PipelineTools(DV.context(rig.c, host)), PX.load_pipelines()["app-vhosts"], "80/tcp")

    depth("testing")
    rig.lay("fail", "app-vhosts")
    asyncio.run(rig.passes(lambda: standing("vhosts") == FC.OPEN and [r[1] for r in rig.runs()].count("app-vhosts") >= 8))
    depth("recon")                                           # a run that failed leaves its step to a session, but not here
    assert {FC.standing(rig.st, host, f) for f in rig.steps("vhosts", host)} == {FC.DORMANT}


def test_a_step_an_older_ledger_opened_with_no_depth_waits_for_testing_from_the_next_start_of_the_run(make):
    """A step opened with no depth in its declaration waits for testing from the next start of the run, and holds no row."""
    host = "www.acme.test"
    rig = make([INPUTS], {"app-inputs": {}}, scope=(("domain", "*.acme.test"),), type_="client", mode="supervised",
               admission="inventory", rt=FakeRuntime(scout_script()[0]))
    rig.c.store.apply({"kind": "inventory.upsert", "asset": host, "cls": "in", "live": True, "evidence": "seen"})
    rig.c.store.apply({"kind": "coverage.set", "scope_item": host}, actor="operator")
    rig.map(host, "80:http")
    change_settings(rig.d, rig.c.store, {"roe.depth": "recon"}, cfg=rig.c.cfg)
    rig.c.reload_engagement()
    asyncio.run(rig.passes(lambda: rig.steps("inputs-listed", host)))
    [f] = rig.steps("inputs-listed", host)
    rig.c.store.apply({"kind": "facet.open", "scope_item": host, "subject": f["subject"], "closes": f["closes"],
                       **{k: v for k, v in f["decl"].items() if k != "depth"}}, actor="coordinator")
    assert rig.standing("inputs-listed", host) == FC.OPEN
    asyncio.run(rig.killed())
    rig.again()
    asyncio.run(ticks(rig, 20))
    assert rig.standing("inputs-listed", host) == FC.DORMANT and FC.blocking(rig.st, host) == [] and rig.runs() == []


def test_a_handler_of_a_row_starts_none_while_a_recon_run_of_it_is_asked(make):
    rt = FakeRuntime(scout_script(base=lambda role, call: handback("went on", next_objective="go on"))[0])
    rig = make([INPUTS], {"app-inputs": {}}, rt=rt)
    rig.map(SI, "22:ssh")

    async def go() -> None:
        hold = hold_role(rt, "handler")
        await rig.passes(lambda: rig.sessions("handler"))
        rig.lay("hold", "app-inputs")
        rig.map(SI, "80:http")
        await rig.passes(lambda: rig.ran("app-inputs"))      # the session at work goes on, and the run beside it
        hold.set()
        for _ in range(30):
            await rig.c.tick()
        assert len(rig.sessions("handler")) == 1
        rig.lift("hold", "app-inputs")
        await rig.passes(lambda: len(rig.sessions("handler")) == 2)
        assert ended(rig, "app-inputs")
    asyncio.run(go())


@pytest.mark.parametrize("at", ["started", "ended"])
def test_a_coordinator_killed_while_a_steps_run_goes_or_once_it_ended_starts_no_second_job_of_it(make, at):
    """A restart follows a started run to its end, closes the step of an ended one and starts what follows it, from the
    ledger."""
    rig = make([INPUTS, REACTS], BOTH)
    rig.map(SI, "80:http")

    async def before() -> None:
        rig.lay("hold", "app-inputs" if at == "started" else "app-react")
        await rig.passes(lambda: rig.ran("app-inputs") if at == "started" else ended(rig, "app-inputs"))
        await rig.killed()

    async def after() -> None:
        rig.again()
        for name in ("app-inputs", "app-react"):
            if (rig.ws / f"{name}.hold").exists():
                rig.lift("hold", name)
        await rig.passes(lambda: rig.standing("inputs-probed") == FC.CLOSED)
    asyncio.run(before())
    asyncio.run(after())
    assert rig.ran("app-inputs") == rig.ran("app-react") == [f"{SI}:80"]
    assert rig.runs() == [(SI, n, WEB, s) for n in ("app-inputs", "app-react") for s in ("started", "ended 0")]


def test_a_run_whose_job_a_stop_ended_is_started_again_by_the_next_run(make):
    """A job a stop's reap ended is no failed attempt: the next run starts its pipeline again even with no retries left."""
    rig = make([INPUTS], {"app-inputs": {}})
    tuned("coordinator.policy.RETRIES", 0)
    rig.map(SI, "80:http")

    async def stopped() -> None:
        rig.lay("hold", "app-inputs")
        await rig.passes(lambda: rig.ran("app-inputs"))
        await rig.killed(reap=True)
    asyncio.run(stopped())
    rig.lift("hold", "app-inputs")
    tuned("coordinator.policy.RETRIES", 0)
    asyncio.run(rig.passes(lambda: rig.standing("inputs-listed") == FC.CLOSED))
    assert [r[3].split()[0] for r in rig.runs()] == ["started", "ended"] * 2 and rig.runs()[-1][3] == "ended 0"
    assert rig.ran("app-inputs") == [f"{SI}:80"] * 2


def test_a_reopened_step_that_a_run_had_closed_reads_open_and_starts_no_run(make):
    rig = make([INPUTS], {"app-inputs": {}})
    rig.map(SI, "80:http")
    asyncio.run(rig.passes(lambda: rig.standing("inputs-listed") == FC.CLOSED))
    fid = rig.steps("inputs-listed")[0]["id"]
    rig.c.store.apply({"kind": "facet.rule", "scope_item": SI, "reopen": [{"id": fid, "reason": "a page was added"}]},
                      actor="operator")
    asyncio.run(rig.passes(lambda: True))
    run = rig.run("app-inputs", subject=WEB)
    assert run is not None and rig.standing("inputs-listed") == FC.OPEN and len(rig.runs()) == 2
    assert all(x in rig.line("inputs-listed") for x in ("app-inputs: ran before", run.path, "1 line(s)"))


def test_a_step_a_record_closes_is_closed_by_the_map_and_not_by_the_end_of_its_run(make):
    versions = row_step("ports-versioned", "host-ports", per="row", closes={"record": "ports-versioned"})
    rig = make([versions], {"host-ports": {}})
    rig.c.store.apply({"kind": "map.upsert_host", "host": SI, "ports": [{"port": 80, "state": "open"}]})
    asyncio.run(rig.passes(lambda: rig.run("host-ports") is not None and rig.run("host-ports").ran))
    assert rig.standing("ports-versioned") == FC.OPEN and rig.ran("host-ports") == [SI]
    rig.c.store.apply({"kind": "map.upsert_host", "host": SI, "ports": [
        {"port": 80, "state": "open", "service": "http", "product": "nginx", "version": "1.24"}]})
    assert rig.standing("ports-versioned") == FC.CLOSED


@pytest.mark.security
def test_s1_the_harness_runs_a_steps_pipeline_on_a_host_of_a_declared_network_and_holds_each_start_to_the_scope(make):
    """S1: a run is given what the scope passes as it starts: a host denied while one run goes is given to no later one."""
    rig = make([INPUTS, REACTS], BOTH, scope=(("cidr", "10.0.0.0/24"),))
    rig.map(SI, "80:http")
    rig.map("10.0.1.9", "80:http")                                # no entry of the scope holds it
    rig.lay("hold", "app-inputs")

    async def go() -> None:
        await rig.passes(lambda: rig.ran("app-inputs"))
        operator(rig.d, "scope rule", action="deny", host=SI)
        rig.lift("hold", "app-inputs")
        await rig.passes(lambda: ended(rig, "app-inputs"))
        await ticks(rig, 20)
    asyncio.run(go())
    assert rig.ran("app-inputs") == [f"{SI}:80"] and rig.ran("app-react") == []
    assert {e["seed"] for e in rig.c.store.log.events(kinds=("pipeline.run",))} == {f"{SI}/32"}
    assert (SI, "app-react", WEB, "started") not in rig.runs()


def test_the_runs_of_all_rows_go_at_once_up_to_the_handlers_ceiling_and_every_step_gets_its_run(make):
    """The ceiling counts the runs in flight over all rows, and every step still gets its run."""
    hosts = [f"10.0.0.{n}" for n in range(5, 10)]
    rig = make([INPUTS], {"app-inputs": {}}, scope=(("cidr", "10.0.0.0/24"),), budgets={"max_concurrent_handlers": 2})
    for h in hosts:
        rig.map(h, "80:http", "8443:https")
    most = 0

    async def go() -> None:
        nonlocal most

        def done() -> bool:
            nonlocal most
            most = max(most, len(rig.c.effects.driving))
            return len([r for r in rig.runs() if r[3] == "ended 0"]) == 10
        await rig.passes(done)
    asyncio.run(go())
    assert most == 2 and sorted(rig.ran("app-inputs")) == sorted(f"{h}:{p}" for h in hosts for p in (80, 8443))


def test_rows_under_a_rate_limit_take_the_share_in_turn_and_no_run_is_lost_to_it(make, monkeypatch):
    """Under 20 requests a second the share goes whole to one run: the runs of two rows take it in turn and none is lost."""
    rig = make([INPUTS, REACTS], BOTH, scope=(("cidr", "10.0.0.0/24"),), roe={"rate_limit_rps": 10})
    monkeypatch.setattr(DV, "RATE_RETRY_S", 600)
    for h in ("10.0.0.5", "10.0.0.6"):
        rig.map(h, "80:http", "8080:http")
    asyncio.run(rig.passes(lambda: len([r for r in rig.runs() if r[3] == "ended 0"]) == 8))
    assert len(rig.runs()) == 16 and {r[3] for r in rig.runs()} == {"started", "ended 0"}
    going = 0
    for *_, status in rig.runs():
        going += 1 if status == "started" else -1
        assert going in (0, 1)


@pytest.mark.security
@pytest.mark.parametrize(("hosts", "ports", "together"), [(2, 1, [10, 10]), (1, 2, [10, 10]), (1, 5, [5, 5, 5, 5])])
def test_s5_runs_under_a_rate_limit_go_at_once_on_parts_of_one_share_of_one_row_as_of_many(
        make, monkeypatch, hosts, ports, together):
    """S5: the runs in flight hold no more than the pipelines' share of the limit together, whichever rows they are of; a
    run with no part left for it waits."""
    rig = make([INPUTS], {"app-inputs": {}}, scope=(("cidr", "10.0.0.0/24"),), roe={"rate_limit_rps": 40},
               budgets={"max_concurrent_handlers": 8})
    for n in range(hosts):
        rig.map(f"10.0.0.{5 + n}", *(f"{8000 + p}:http" for p in range(ports)))
    rig.lay("hold", "app-inputs")
    hold, given = RateBucket.hold, list[tuple[int, int]]()

    def noted(bucket: RateBucket, among: int = 1, *, alone: bool = False) -> Part | None:
        if (part := hold(bucket, among, alone=alone)) is not None:
            with bucket._lock:
                given.append((part.rate, bucket._held()))
        return part
    monkeypatch.setattr(RateBucket, "hold", noted)

    async def go() -> None:
        await rig.passes(lambda: len(rig.ran("app-inputs")) == len(together))
        await ticks(rig, 20)
        assert (rig.ws / "app-inputs.rate").read_text().split() == [str(n) for n in together]
        rig.lift("hold", "app-inputs")
        await rig.passes(lambda: len([r for r in rig.runs() if r[3] == "ended 0"]) == hosts * ports)
    asyncio.run(go())
    assert max(held for _, held in given) <= 20
    assert sorted(part for part, _ in given) == sorted(
        e["share"] for e in rig.c.store.log.events(kinds=("pipeline.run",)) if e["status"] == "started")
    assert len(given) == len(rig.ran("app-inputs")) == hosts * ports


@pytest.mark.security
def test_s1_a_run_that_waits_for_its_share_starts_by_the_scope_of_when_the_share_comes(make):
    """S1: a run that waited for its share of the rate starts by the scope as it is when the share comes."""
    hosts = (SI, "10.0.0.6")
    rig = make([INPUTS], {"app-inputs": {}}, scope=tuple(("host", h) for h in hosts), roe={"rate_limit_rps": 10})
    rig.lay("hold", "app-inputs")
    for h in hosts:
        rig.map(h, "80:http")

    async def go() -> None:
        await rig.passes(lambda: rig.ran("app-inputs") and len(rig.c.effects.driving) == 2)
        [waits] = {h for h in hosts if f"{h}:80" not in rig.ran("app-inputs")}
        operator(rig.d, "scope remove", section="in", entry=f"host {waits}")
        await ticks(rig)
        rig.lift("hold", "app-inputs")
        await rig.passes(lambda: not rig.c.effects.driving)
        await ticks(rig)
    asyncio.run(go())
    assert len(rig.ran("app-inputs")) == 1 and len([r for r in rig.runs() if r[3] == "started"]) == 1


@pytest.mark.parametrize("reap", (False, True), ids=("killed", "stopped"))
def test_a_restart_with_three_runs_of_one_row_in_flight_follows_each_once_and_each_closes_its_own_step(make, reap):
    """A killed coordinator's jobs go on: the next one starts none a second time. A stop's reap ended them: each is started
    again, once."""
    keys = [f"{n}/tcp" for n in (80, 8080, 8443)]
    rig = make([INPUTS], {"app-inputs": {}}, budgets={"max_concurrent_handlers": 3})
    rig.map(SI, "80:http", "8080:http", "8443:https")
    rig.lay("hold", "app-inputs")

    async def before() -> None:
        await rig.passes(lambda: len(rig.ran("app-inputs")) == 3)
        await rig.killed(reap=reap)

    async def after() -> None:
        rig.again()
        await rig.passes(lambda: len(rig.ran("app-inputs")) == (6 if reap else 3))
        await ticks(rig, 20)
        assert len([k for k in rig.c.effects.works if k.startswith(DV.KEY)]) == len(rig.c.effects.driving) == 3
        rig.lift("hold", "app-inputs")
        await rig.passes(lambda: all(rig.standing("inputs-listed", subject=k) == FC.CLOSED for k in keys))
    asyncio.run(before())
    asyncio.run(after())
    of = {k: [r[3].split()[0] for r in rig.runs() if r[2] == k] for k in keys}
    assert of == dict.fromkeys(keys, ["started", "ended"] * (2 if reap else 1))
    assert all(rig.line("inputs-listed", subject=k).startswith("closed by app-inputs") for k in keys)


def test_the_end_of_a_run_wakes_the_pass_and_one_a_working_session_holds_does_not(make, monkeypatch):
    """The end of a run wakes the pass at once; a run a working session still holds is waited for at the poll's pace."""
    rig = make([INPUTS, REACTS], BOTH)
    rig.map(SI, "80:http")
    rig.c.poll = 60

    async def followed() -> None:
        await asyncio.wait_for(rig.passes(lambda: rig.standing("inputs-probed") == FC.CLOSED), 30)
        monkeypatch.setattr(DV, "adopt", lambda ctx, jid: DV.BUSY)
        rig.map(SI, "8080:http")
        rig.c.poll = 0.2
        await rig.passes(lambda: rig.ran("app-inputs")[1:])
        began = asyncio.get_running_loop().time()
        await ticks(rig, 6)
        assert asyncio.get_running_loop().time() - began >= 1.0
    asyncio.run(followed())
    assert rig.ran("app-inputs") == [f"{SI}:80", f"{SI}:8080"] and rig.ran("app-react") == [f"{SI}:80"]


NET, HOST = "10.0.0.0/24", "10.0.0.20"
STAGES = {"skill": "external-methodology", "refs": ["asm-inventory"],
          "objective_inventory": ["passive {item}", "class {item}", "census {item}"],
          "stop_inventory": ["names recorded", "names classed", "names probed"]}


def seed_step(id_: str, run: str) -> dict:
    """The step `id_` of a seed's census whose pipeline is `run`."""
    return row_step(id_, run, per="seed", closes={"record": "run"})


@pytest.fixture
def census(make) -> Callable[..., StepRig]:
    """`census(steps, pipes, *scouts)`: a rig whose one row is the range NET, worked by its inventory, one host of it
    mapped, its three scouts answering `scouts` in order. Each pipeline takes the range unless `pipes` says otherwise."""
    def one(steps: list[dict], pipes: Mapping[str, Mapping[str, Any]], *scouts: Any, **kw: Any) -> StepRig:
        rig = make(steps, {n: {"stage": "census", "input": "cidrs", "rate": "tcp_pps", **keys} for n, keys in pipes.items()},
                   scope=(("cidr", NET),), type_="client", mode="supervised",
                   rt=FakeRuntime(scout_script(*(scouts or (reads_part,)))[0]), **kw)
        rig.c.cfg["coordinator"]["default_objectives"]["cidr"] = STAGES
        rig.map(HOST, "22:ssh")
        return rig
    return one


def stages(rig: StepRig) -> list[str]:
    """The inventory stage of each scout session the range had, by the first word of its objective."""
    return [x["objective"].split()[0] for x in rig.sessions("scout", NET)]


def verdict(rig: StepRig) -> tuple[str, str | None]:
    row = TR.coverage_row(rig.st, NET)
    assert row is not None
    return row["state"], row.get("verdict")


@pytest.mark.security
def test_r4_a_seeds_steps_run_at_its_census_in_order_and_close_on_their_runs_records_alone(census):
    """R4: a seed's step closes on the record of its run alone; the runs wait for the census stage and its scout for the
    runs."""
    rig = census([seed_step("detected", "t-detect"), seed_step("web", "t-web"), seed_step("ssh", "t-ssh")],
                 {"t-web": {}, "t-detect": {"stage": "detection", "after": ["t-web"]}, "t-ssh": {"input": "ldap"}})
    seen: list[tuple[int, int]] = []
    real = rig.c.rt.script

    def script(role: str, call: dict) -> dict:
        seen.append((len(rig.runs()), sum(r[3] in ("ended 0", "empty") for r in rig.runs())))
        return real(role, call)
    rig.c.rt.script = script
    asyncio.run(rig.passes(lambda: verdict(rig)[0] == "covered"))
    assert stages(rig) == ["passive", "class", "census"] and seen == [(0, 0), (0, 0), (5, 3)]
    assert [r for r in rig.runs() if r[1] != "t-ssh"] == [
        (NET, n, "", how) for n in ("t-web", "t-detect") for how in ("started", "ended 0")]
    assert [r for r in rig.runs() if r[1] == "t-ssh"] == [(NET, "t-ssh", "", "empty")]
    assert {rig.standing(n, NET) for n in ("web", "detected", "ssh")} == {FC.CLOSED}
    assert verdict(rig) == ("covered", "enumerated")


ARCHIVE, INSIDE, ASTRAY = "web.archive.org", "10.0.0.9", "192.168.7.9"


@pytest.mark.parametrize(("host", "vpn", "rule", "again"), [
    (ARCHIVE, "down", True, True), (INSIDE, "up", False, True), (INSIDE, "down", False, False), (ASTRAY, "up", False, False)],
    ids=("a rule admits the host", "the VPN is back", "the VPN stays down", "the VPN is back, the host outside the scope"))
def test_a_seeds_run_the_gateway_cut_holds_no_row_and_goes_again_once_the_gateway_opens_the_host_and_not_before(
        census, host, vpn, rule, again):
    """The VPN is down as the run is cut. `vpn` and `rule`: how it stands later, and whether a rule then admits `host`."""
    rig = census([seed_step("web", "t-web"), seed_step("last", "t-last")],
                 {"t-web": {}, "t-last": {"after": ["t-web"], "needs": ["t-web"]}})
    amend_engagement(rig.d, pod={"gateway": "record", "vpn": "vpn/lab.ovpn"})
    gateway_says(rig.d, vpn={"state": "down"})
    why = RN.UNLISTED if host == ARCHIVE else RN.UNROUTED
    cut = lambda: (run := rig.run("t-web", NET)) is not None and run.cut

    async def go() -> None:
        for name in ("t-web", "t-last"):
            rig.lay("hold", name)
        await rig.passes(lambda: rig.ran("t-web"))
        refuses(rig.d, ARCHIVE, **({} if host == ARCHIVE else {"dst": host, "reason": keeper.NO_WAY}))
        rig.lift("hold", "t-web")
        await rig.passes(lambda: rig.ran("t-last"))                 # what needs it starts
        for _ in range(20):
            await rig.c.tick()
        assert cut() and len(rig.ran("t-web")) == 1 and rig.standing("web", NET) == FC.CLOSED
        (rig.d / "gateway/out/contacts.jsonl").unlink()
        gateway_says(rig.d, vpn={"state": vpn})
        if rule:
            rig.c.store.apply({"kind": "scope.rule", "host": host, "action": "allow"}, actor="operator")
        if again:
            await rig.passes(lambda: len(rig.ran("t-web")) == 2 and rig.run("t-web", NET).settles and not cut())
        else:
            for _ in range(20):
                await rig.c.tick()
        rig.lift("hold", "t-last")
        await rig.passes(lambda: verdict(rig)[0] == "covered" and G.end_hold(rig.c) is None)
    asyncio.run(go())
    assert len(rig.ran("t-web")) == 1 + again and len(rig.ran("t-last")) == 1
    assert (RN.refused([host], why) in viewed(rig.c.store, "debrief").split("-- Not tested --")[1]) is not again


def test_a_step_closed_by_the_table_of_a_run_the_gateway_cut_has_it_run_again_once_the_host_is_admitted(make):
    rig = make([INPUTS, REACTS], BOTH)
    rig.map(SI, "80:http")
    state = lambda: (run := rig.run("app-inputs", subject=WEB)) is not None and (run.settles, run.cut)

    async def go() -> None:
        for name in ("app-inputs", "app-react"):
            rig.lay("hold", name)
        await rig.passes(lambda: rig.ran("app-inputs"))
        refuses(rig.d, "tracker.example.net")
        rig.lift("hold", "app-inputs")
        await rig.passes(lambda: rig.ran("app-react"))               # the row stays open while it goes
        for _ in range(5):
            await rig.c.tick()
        assert state() == (True, True) and rig.standing("inputs-listed") == FC.CLOSED and len(rig.ran("app-inputs")) == 1
        (rig.d / "gateway/out/contacts.jsonl").unlink()
        rig.c.store.apply({"kind": "scope.rule", "host": "tracker.example.net", "action": "allow"}, actor="operator")
        await rig.passes(lambda: state() == (True, False))
        rig.lift("hold", "app-react")
        await rig.passes(lambda: ended(rig, "app-react"))
    asyncio.run(go())
    assert len(rig.ran("app-inputs")) == 2 and len(rig.ran("app-react")) == 1


TUNNEL = Job("handler-a", {"10.0.0.0/24": True}, (8443,), ("172.16.0.9",))


def pod_shows(rig: StepRig, **jobs: Job) -> None:
    """A look at the pod is due, and each from here on shows `jobs` as the jobs that carry something."""
    rig.c.exec().look = lambda: Look(jobs, frozenset())
    rig.c.looked = ((0, 0, False), 0.0)


def path(rig: StepRig) -> list[tuple[str, str]]:
    return [(s["job"], s["state"]) for s in rig.st.get("supports") or ()]


def path_was(rig: StepRig, state: str) -> None:
    """The ledger holds a tunnel to 10.0.0.0/24 in `state` as the run begins, and the pod shows it so."""
    pod_shows(rig, **({"j1": TUNNEL} if state == "up" else {}))
    rig.c.store.apply({"kind": "support.set", "id": "su-1", "job": "j1", "nets": {NET: state}, "stands_on": ["172.16.0.9"], "state": state})


def test_no_run_starts_behind_a_path_that_is_down_and_it_starts_once_the_path_is_up_with_nothing_recorded_meanwhile(make):
    rig = make([INPUTS], {"app-inputs": {}})
    rig.map(SI, "80:http")
    path_was(rig, "down")

    async def go() -> None:
        await rig.passes(lambda: rig.steps("inputs-listed"))
        await ticks(rig, 20)
        assert rig.runs() == [] and rig.sessions("handler") == [] and not rig.c.effects.driving
        with pytest.raises(PathWaits, match="10.0.0.0/24 is down"):      # as one whose path went down while it waited for its rate
            TP.start(TP.PipelineTools(DV.context(rig.c, SI)), PX.load_pipelines()["app-inputs"], WEB)
        assert rig.runs() == []
        pod_shows(rig, j2=TUNNEL)
        await rig.passes(lambda: rig.standing("inputs-listed") == FC.CLOSED)
    asyncio.run(go())
    assert rig.runs() == [(SI, "app-inputs", WEB, "started"), (SI, "app-inputs", WEB, "ended 0")]


@pytest.mark.parametrize("loss", ["shown after its end", "shown while it runs", "a job in the other's place", "none"])
def test_a_run_whose_path_went_down_under_it_is_made_again_once_the_path_is_up_and_no_session_starts_on_its_result(make, loss):
    """What it did see is kept. One whose path stood is the only one."""
    rig = make([INPUTS], {"app-inputs": {}})
    rig.map(SI, "80:http")

    async def go() -> None:
        rig.lay("hold", "app-inputs")
        pod_shows(rig, j1=TUNNEL)
        await rig.passes(lambda: rig.runs() and path(rig) == [("j1", "up")])
        if loss == "shown while it runs":
            pod_shows(rig)
            await rig.passes(lambda: path(rig) == [("j1", "down")])
        if loss in ("shown while it runs", "a job in the other's place"):
            pod_shows(rig, j2=TUNNEL)
            await rig.passes(lambda: path(rig) == [("j2", "up")])
        if loss == "shown after its end":
            def slow() -> Look:
                over = ended(rig, "app-inputs")
                time.sleep(0.3 * over)
                return Look({} if over else {"j1": TUNNEL}, frozenset())
            rig.c.exec().look = slow
        rig.lift("hold", "app-inputs")
        if loss == "shown after its end":
            await rig.passes(lambda: path(rig) == [("j1", "down")])
            await ticks(rig, 20)
            run = rig.run("app-inputs", subject=WEB)
            assert run is not None and run.cut and run.table and RN.LOST in RN.stands(run)
            assert len(rig.ran("app-inputs")) == 1 and rig.sessions("handler") == []
            pod_shows(rig, j2=TUNNEL)
        await rig.passes(lambda: rig.sessions("handler"))
    asyncio.run(go())
    assert len(rig.ran("app-inputs")) == (1 if loss == "none" else 2)
    run = rig.run("app-inputs", subject=WEB)
    assert run is not None and run.settles and not run.cut and rig.standing("inputs-listed") == FC.CLOSED and rig.c.store.verify()


@pytest.mark.parametrize(("after", "times"), [("it was lost again", 2), ("the operator ended the support", 1)])
def test_a_run_is_made_again_for_its_path_once_and_not_where_no_support_leads_there_any_more(make, after, times):
    """The row goes on with its session, and the run stays told as one that says nothing of what it did not find."""
    rig = make([INPUTS], {"app-inputs": {}})
    rig.map(SI, "80:http")

    async def go() -> None:
        for n in range(1, times + 1):
            rig.lay("hold", "app-inputs")
            pod_shows(rig, j1=TUNNEL)
            await rig.passes(lambda n=n: [r[3] for r in rig.runs()].count("started") == n and path(rig) == [("j1", "up")])
            if times == 1:
                rig.c.store.apply({"kind": "support.end", "id": "su-1"}, actor="operator")
            pod_shows(rig)
            rig.lift("hold", "app-inputs")
            await rig.passes(lambda: ended(rig, "app-inputs") and path(rig) != [("j1", "up")])
        if times == 2:
            pod_shows(rig, j1=TUNNEL)
        await rig.passes(lambda: rig.sessions("handler"))
    asyncio.run(go())
    run = rig.run("app-inputs", subject=WEB)
    assert len(rig.ran("app-inputs")) == times and run is not None and run.cut and rig.c.store.verify()


@pytest.mark.parametrize("waits", [True, False], ids=["another row waits for the path", "nobody does"])
def test_a_run_goes_by_the_path_to_the_address_its_subject_names_and_not_by_its_rows(make, waits):
    """SI, which the tunnel stands on, holds an address behind it with no row of its own. The run there waits for the path with
    the other row behind it, which has it repaired. Alone it would wait for good: it goes twice, and is told as lost."""
    held, there, at = "10.99.6.7", f"10.99.6.7:{WEB}", Job("handler-a", {"10.99.6.0/24": True}, (8443,), (SI,))
    rig = make([INPUTS], {"app-inputs": {}}, scope=(("host", SI), ("cidr", "10.99.6.0/24"), *([("host", "10.99.6.8")] if waits else [])))
    hold_target(rig.c.rt, "10.99.6.8")                                 # its repair stays at work
    rig.c.store.apply({"kind": "coverage.close", "scope_item": "10.99.6.0/24", "verdict": "enumerated"})
    rig.map(SI, "80:http", addresses=[held])
    rig.map(held, "80:http")
    rig.c.store.apply({"kind": "support.set", "id": "su-1", "job": "j1", "nets": {"10.99.6.0/24": "down"}, "stands_on": [SI], "state": "down"})
    pod_shows(rig, j1=at._replace(nets={}, peers=()))

    async def go() -> None:
        if waits:
            await rig.passes(lambda: ended(rig, "app-inputs"))
            await ticks(rig, 20)
            assert [r[2] for r in rig.runs()] == [WEB, WEB]
            with pytest.raises(PathWaits, match="10.99.6.0/24 is down"):
                TP.start(TP.PipelineTools(DV.context(rig.c, SI)), PX.load_pipelines()["app-inputs"], there)
            pod_shows(rig, j1=at)
        await rig.passes(lambda: (run := rig.run("app-inputs", subject=there)) is not None and run.status == "ended"
                         and (waits or run.lost == 2))
        await rig.passes(lambda: rig.sessions("handler", SI))
    asyncio.run(go())
    run, own = rig.run("app-inputs", subject=there), rig.run("app-inputs", subject=WEB)
    assert run is not None and own is not None and (run.lost, own.lost) == (0 if waits else 2, 0) and rig.c.store.verify()


def test_a_range_behind_a_path_that_is_down_starts_neither_its_sweep_nor_its_scout_and_pauses_the_run_by_name(make):
    rig = make([seed_step("swept", "t-sweep")], {"t-sweep": {"stage": "discovery", "input": "cidrs", "rate": "tcp_pps"}},
               scope=(("cidr", NET),), rt=FakeRuntime(scout_script()[0]), wait_for_operator=False)
    path_was(rig, "down")

    async def go() -> None:
        ends: list[str] = []
        for _ in range(20):
            ends.append(str(await rig.c.tick()))
        assert ends[-1] == "paused" and [x for x in ST.unmet_waits(rig.c) if x.startswith(f"{NET} waits for su-1")]
        assert rig.runs() == [] and rig.sessions("scout") == []
        pod_shows(rig, j2=TUNNEL)
        await rig.passes(lambda: verdict(rig) == ("covered", "enumerated"))
    asyncio.run(go())
    assert [r[3] for r in rig.runs()] == ["started", "ended 0"] and len(rig.sessions("scout")) == 1


@pytest.mark.parametrize("row", [SI, NET])
def test_no_session_starts_on_a_scan_through_a_tunnel_while_the_pod_cannot_be_asked_and_the_run_pauses_by_name(make, monkeypatch, row):
    """A look that fails is made again, and only a number of them in a row ends the wait. The next one that is answered
    lets the row go on."""
    role, step, name = ("scout", seed_step("swept", "t-run"), {"stage": "discovery", "input": "cidrs", "rate": "tcp_pps"}) if row == NET else (
        "handler", {**INPUTS, "run": "t-run"}, {})
    rig = make([step], {"t-run": name}, rt=FakeRuntime(scout_script()[0]), wait_for_operator=False,
               **({"scope": (("cidr", NET),)} if row == NET else {}))
    if row == SI:
        rig.map(SI, "80:http")
    asked: list[bool] = []

    def fails() -> Look:
        asked.append(rig.runs()[-1][3] == "ended 0")
        raise OSError("the pod does not answer")

    async def go() -> None:
        rig.lay("hold", "t-run")
        pod_shows(rig, j1=TUNNEL)
        await rig.passes(lambda: rig.runs() and path(rig) == [("j1", "up")] and REAP not in rig.c.effects.works)
        monkeypatch.setattr(ST, "PORT_LOOK_S", 0.0)
        rig.c.exec().look = fails
        rig.lift("hold", "t-run")
        for _ in range(1500):
            if await rig.c.tick() == "paused":
                break
        assert asked.count(True) >= DV.CUT_TRIES and rig.sessions(role) == []
        assert [x for x in ST.unmet_waits(rig.c) if x.startswith(f"{row} waits for a look at the pod") and "su-1" in x]
        pod_shows(rig, j1=TUNNEL)
        await rig.passes(lambda: rig.sessions(role))
    asyncio.run(go())
    assert len(rig.ran("t-run")) == 1


def test_a_range_whose_path_is_down_as_its_scout_ends_is_scouted_again_once_the_path_is_up(make):
    rt = FakeRuntime(scout_script()[0])
    rig = make([], {}, scope=(("cidr", NET),), rt=rt)

    async def go() -> None:
        hold = hold_role(rt, "scout")
        path_was(rig, "up")
        await rig.passes(lambda: list(rig.c.effects.scouting))
        pod_shows(rig)
        await rig.passes(lambda: path(rig) == [("j1", "down")])
        hold.set()
        await rig.passes(lambda: not rig.c.effects.scouting)
        await ticks(rig, 20)
        assert verdict(rig) == ("untouched", "not_reached") and len(rig.sessions("scout")) == 1
        pod_shows(rig, j2=TUNNEL)
        await rig.passes(lambda: verdict(rig) == ("covered", "enumerated"))
    asyncio.run(go())
    assert len(rig.sessions("scout")) == 2


@pytest.mark.security
def test_s2_a_range_is_scanned_only_once_the_pod_says_what_each_excluded_name_resolves_to(census, monkeypatch):
    """S2: no census run starts until the pod says what each excluded name resolves to, and the try is no empty run."""
    rig = census([seed_step("web", "t-web")], {"t-web": {}}, out=(("host", "dev.acme.test"),))
    real_context, real_answer, asked = DV.context, rig.net.resolve_many, []

    def context(c: Any, si: str | None) -> Any:
        ctx = real_context(c, si)
        scope_of(ctx).resolve_retry = 0.0
        return ctx

    def answer(names: Any) -> dict:
        names = list(names)
        asked.extend(n for n in names if n == "dev.acme.test")
        return {} if len(asked) == 1 else real_answer(names)
    monkeypatch.setattr(DV, "context", context)
    monkeypatch.setattr(rig.net, "resolve_many", answer)
    rig.net.dns["dev.acme.test"] = (["10.0.0.6"], "")
    asyncio.run(rig.passes(lambda: rig.standing("web", NET) == FC.CLOSED))
    assert [r[3] for r in rig.runs()] == ["ended", "started", "ended 0"] and len(rig.ran("t-web")) == 1
    assert (rig.ws / "t-web.excluded").read_text() == "10.0.0.6\n"


def test_a_stage_whose_scout_names_a_host_another_closed_is_run_again_and_asks_nothing(census):
    """A scout that names a host already closed has its stage run again: no gate opens, and no host the operator reopened
    is closed."""
    rig = census([seed_step("web", "t-web")], {"t-web": {}},
                 handback("stopped", blocked_on="403 on every path", blocked_host=HOST), handback("done"))
    rig.c.store.apply({"kind": "scope.rule", "host": HOST, "action": "deny", "group": HOST}, actor="coordinator")
    rig.c.store.apply({"kind": "inventory.upsert", "asset": "own.acme.test", "resolves_to": [HOST], "run": "ext-resolve"},
                      actor="coordinator")
    rig.c.store.apply({"kind": "scope.rule", "host": "own.acme.test", "action": "allow"}, actor="operator")
    asyncio.run(rig.passes(lambda: verdict(rig)[0] == "covered"))
    assert {r["host"]: r["action"] for r in rig.st["scope_rules"]} == {HOST: "deny", "own.acme.test": "allow"}
    assert stages(rig) == ["passive", "passive", "class", "census"]
    assert not [e for e in rig.c.store.log.events(kinds=("gate.open",)) if e["scope_item"] == NET]


@pytest.mark.security
@pytest.mark.parametrize("closed", ("dev.acme.test", "10.0.0.6"))
def test_s2_a_closed_host_is_left_out_of_a_ranges_scan_and_the_rest_of_the_range_is_scanned(census, closed):
    """S2: a range with a closed host is scanned less that host's address, or the one its name resolves to."""
    rig = census([seed_step("web", "t-web")], {"t-web": {}})
    rig.net.dns["dev.acme.test"] = (["10.0.0.6"], "")
    rig.c.store.apply({"kind": "scope.rule", "host": closed, "action": "deny", "group": closed}, actor="coordinator")
    asyncio.run(rig.passes(lambda: rig.standing("web", NET) == FC.CLOSED))
    [given] = rig.ran("t-web")
    nets = [ipaddress.ip_network(x) for x in given.split(",")]
    assert sum(n.num_addresses for n in nets) == 255 and not any(ipaddress.ip_address("10.0.0.6") in n for n in nets)
    assert (rig.ws / "t-web.excluded").read_text() == "10.0.0.6\n"


@pytest.mark.security
def test_r4_a_seeds_step_reopened_after_its_run_is_closed_by_a_newer_run_alone(census):
    """R4: a run closes a step only while it is newer than the step's last reopening, which asks the harness for another."""
    rig = census([seed_step("web", "t-web"), seed_step("detected", "t-detect")], {"t-web": {}, "t-detect": {}})

    async def go() -> None:
        rig.lay("hold", "t-detect")
        await rig.passes(lambda: rig.ran("t-detect") and rig.standing("web", NET) == FC.CLOSED)
        [f] = rig.steps("web", NET)
        rig.c.store.apply({"kind": "facet.rule", "scope_item": NET, "reopen": [{"id": f["id"], "reason": "hosts came up"}]},
                          actor="operator")
        assert rig.standing("web", NET) == FC.OPEN
        rig.lift("hold", "t-detect")
        await rig.passes(lambda: verdict(rig)[0] == "covered")
    asyncio.run(go())
    assert len(rig.ran("t-web")) == 2 and rig.standing("web", NET) == FC.CLOSED


@pytest.mark.security
def test_r4_a_seeds_run_that_failed_closes_its_step_with_no_result_until_the_operator_asks_it_again(census):
    """R4: past its retries a run closes its step as failed and the row goes on; asked again, it and its follower run anew.
    No session starts a step's pipeline, before its run or once it failed."""
    rig = census([seed_step("web", "t-web"), seed_step("detected", "t-detect"), seed_step("ssh", "t-ssh")],
                 {"t-web": {}, "t-detect": {"after": ["t-web"], "needs": ["t-web"]}, "t-ssh": {}, "t-free": {}})

    def result(name: str) -> tuple[str, str]:
        run = rig.run(name, NET)
        assert run is not None
        return run.status, run.reason or ""

    async def go() -> None:
        await rig.passes(lambda: stages(rig))
        helper_session(rig.c.store, "scout", NET, "scout-9")
        scout = async_text_caller(build_worker_mcp(context_of(rig.d, "scout", "scout-9", store=rig.c.store, scope_item=NET)))
        listed = await scout("pipeline_list")
        assert "t-free" in listed and "t-web" not in listed and rig.run("t-web", NET) is None
        assert "t-web is the harness's to run" in await scout("pipeline_start", pipeline="t-web", seed=NET)
        rig.lay("hold", "t-ssh")
        await rig.passes(lambda: rig.ran("t-ssh") and rig.standing("web", NET) == FC.CLOSED)
        assert result("t-web")[0] == "failed"
        said = await scout("pipeline_start", pipeline="t-web", seed=NET)
        assert "t-web is the harness's to run" in said and rig.steps("web", NET)[0]["id"] in said
        assert "job_wait" in await scout("pipeline_start", pipeline="t-free", seed=NET)
        rig.lift("hold", "t-ssh")
        await rig.passes(lambda: verdict(rig)[0] == "covered")
    rig.lay("fail", "t-web")
    asyncio.run(go())
    assert [r[3] for r in rig.runs() if r[1] == "t-web"] == [*["started", "ended 1"] * 2, "failed 1"]
    assert result("t-web")[1].endswith("ended with exit 1: it did not complete")
    assert result("t-detect")[0] == "refused" and "follows t-web" in result("t-detect")[1]
    assert result("t-ssh")[0] == "ended" and len(rig.ran("t-ssh")) == 1 and verdict(rig) == ("covered", "enumerated")
    rig.lift("fail", "t-web")
    operator(rig.d, "facet reopen", target=NET, id=rig.steps("web", NET)[0]["id"], reason="the scanner is mended")
    operator(rig.d, "reopen", target=NET)
    asyncio.run(rig.passes(lambda: verdict(rig)[0] == "covered"))
    assert result("t-web") == result("t-detect") == ("ended", "") and len(rig.ran("t-ssh")) == 1


def test_a_host_recorded_after_a_ranges_runs_is_unseen_by_those_that_read_its_hosts_and_by_no_other(census):
    """A host recorded after a range's runs is unseen by those that read the ledger's hosts, not by a sweep of the range."""
    late = "10.0.0.77"
    rig = census([seed_step("sweep", "t-sweep"), seed_step("ports", "t-ports")], {"t-sweep": {}, "t-ports": {"input": "addresses"}})
    asyncio.run(rig.passes(lambda: verdict(rig)[0] == "covered"))
    for host in (HOST, late):
        rig.c.store.apply({"kind": "inventory.upsert", "asset": host, "live": True}, actor="coordinator")
    [seed] = RCN.recon(rig.c.store)
    assert {s.pipeline: s.unseen for s in seed.steps} == {"t-sweep": (), "t-ports": (late,)}


@pytest.mark.security
def test_s3_under_recon_the_sweep_of_file_shares_waits_for_testing_and_no_host_of_the_range_is_signed_in_to(census):
    """S3: under `recon` the shipped `int-smb`, which signs in, waits: nxc is never called and the row still closes. Set to
    `testing` and reopened, it runs."""
    rig = census([seed_step("smb", "int-smb"), seed_step("ssh", "t-ssh")], {"t-ssh": {}}, admission="inventory",
                 roe={"depth": "recon"})
    (PX.pipelines_dir() / "int-smb.yaml").write_text((CONTENT / "pipelines/int-smb.yaml").read_text())
    nxc = rig.root / "bin" / "nxc"
    nxc.write_text(f'#!/bin/sh\necho "$*" >> {rig.ws}/nxc.said\necho --no-write-check\n')
    nxc.chmod(0o700)
    asyncio.run(rig.passes(lambda: verdict(rig)[0] == "covered"))
    assert rig.standing("smb", NET) == FC.DORMANT and rig.standing("ssh", NET) == FC.CLOSED
    assert not (rig.ws / "nxc.said").exists() and {r[1] for r in rig.runs()} == {"t-ssh"}
    assert stages(rig)[-1] == "census" and verdict(rig) == ("covered", "enumerated")
    assert [x for x in RCN.words(RCN.recon(rig.c.store)) if "int-smb" in x and RN.LOOKS in x]

    change_settings(rig.d, rig.c.store, {"roe.depth": "testing"}, cfg=rig.c.cfg)
    rig.c.reload_engagement()
    operator(rig.d, "reopen", target=NET)
    asyncio.run(rig.passes(lambda: rig.standing("smb", NET) == FC.CLOSED))
    assert [r[3] for r in rig.runs() if r[1] == "int-smb"] == ["started", "ended 0"]
    assert [x for x in (rig.ws / "nxc.said").read_text().splitlines() if "-u guest" in x]


def test_a_seeds_step_ruled_out_before_the_census_starts_no_run_and_one_ruled_out_as_it_runs_leaves_it_followed(census):
    rig = census([seed_step("web", "t-web"), seed_step("ssh", "t-ssh"), seed_step("smb", "t-smb")],
                 {"t-web": {}, "t-ssh": {}, "t-smb": {}})

    def rules_out(id_: str) -> None:
        operator(rig.d, "facet rule-out", target=NET, id=rig.steps(id_, NET)[0]["id"], why="barred",
                 reason="the client asked for no such scan")

    async def go() -> None:
        rig.lay("hold", "t-ssh")
        rig.lay("hold", "t-smb")
        await rig.passes(lambda: stages(rig))
        rules_out("web")
        await rig.passes(lambda: rig.run("t-ssh", NET))
        rules_out("ssh")
        await ticks(rig)
        run = rig.run("t-ssh", NET)
        assert run is not None and run.status == "started" and DV.driving(rig.c)
        assert "census" not in stages(rig)
        rig.lift("hold", "t-smb")
        rig.lift("hold", "t-ssh")
        await rig.passes(lambda: verdict(rig)[0] == "covered")
    asyncio.run(go())
    assert rig.ran("t-web") == [] and [r[3] for r in rig.runs() if r[1] == "t-ssh"] == ["started", "ended 0"]
    assert [rig.standing(n, NET) for n in ("web", "ssh", "smb")] == [FC.RULED_OUT, FC.RULED_OUT, FC.CLOSED]
    assert verdict(rig) == ("covered", "enumerated")


def test_the_runs_of_a_row_go_side_by_side_and_one_waits_for_those_it_follows_alone(census):
    """The runs of a row go side by side, each waiting only for those it follows, and the census's scout for all."""
    names = ("t-slow", "t-web", "t-ssh", "t-detect")
    rig = census([seed_step(n[2:], n) for n in names], {n: {"after": ["t-web"]} if n == "t-detect" else {} for n in names},
                 budgets={"max_concurrent_handlers": 4})

    async def go() -> None:
        for n in ("t-slow", "t-web"):
            rig.lay("hold", n)
        await rig.passes(lambda: rig.ran("t-slow") and rig.ran("t-web") and rig.standing("ssh", NET) == FC.CLOSED)
        await ticks(rig, 20)
        assert rig.run("t-detect", NET) is None
        rig.lift("hold", "t-web")
        await rig.passes(lambda: rig.standing("detect", NET) == FC.CLOSED)
        slow = rig.run("t-slow", NET)
        assert slow is not None and slow.status == "started" and "census" not in stages(rig)
        rig.lift("hold", "t-slow")
        await rig.passes(lambda: verdict(rig)[0] == "covered")
    asyncio.run(go())
    assert all(len(rig.ran(n)) == 1 for n in names) and stages(rig)[-1] == "census"


def test_a_run_of_a_later_phase_holds_no_stage_and_the_hosts_are_read_and_the_range_closes_once_it_is_over(census):
    """A later phase's run holds no stage: the row stays open, with no more sessions, while it goes, across a restart, and
    once it is over its hosts are read and the row closes."""
    rig = census([seed_step("web", "t-web"), {**seed_step("slow", "t-slow"), "phase": "sweep"}], {"t-web": {}, "t-slow": {}})
    rig.c.store.apply({"kind": "inventory.upsert", "asset": HOST}, actor="coordinator")
    rig.c.store.apply({"kind": "map.upsert_host", "host": HOST, "ports": ["22/tcp:ssh"], "run": "t-web"}, actor="coordinator")

    async def before() -> None:
        rig.lay("hold", "t-slow")
        await rig.passes(lambda: rig.standing("web", NET) == FC.CLOSED and stages(rig)[-1:] == ["census"]
                         and kept_in(rig.st, NET).inventory_stages == 3)
        await rig.killed(reap=False)

    async def after() -> None:
        rig.again(FakeRuntime(scout_script(reads_part)[0]))
        began = len(stages(rig))
        await rig.passes(lambda: rig.c.effects.driving)
        await ticks(rig, 20)
        assert len(stages(rig)) == began and verdict(rig)[0] != "covered" and not _checkpoint(rig)
        assert any("t-slow has no result" in x and "job " in x for x in RCN.words(RCN.recon(rig.c.store)))
        rig.lift("hold", "t-slow")
        await rig.passes(lambda: verdict(rig)[0] == "covered")
        assert [part_of(x) for x in rig.sessions("scout", NET)[began:]] == [[HOST]]
    asyncio.run(before())
    asyncio.run(after())
    assert verdict(rig) == ("covered", "enumerated") and len(rig.ran("t-slow")) == 1


LOGINS = {"t-logins": {"stage": "detection", "input": "products", "rate": "login_rps", "gate": "default_credentials",
                       "depth": "testing", "after": ["t-web"]}}
CONSOLE = f"http://{HOST}:8080"


@pytest.fixture
def logins(census) -> Callable[..., StepRig]:
    """`logins(policy, **kw)`: a `census` whose range has a check for default logins after its web look, under
    `default_credentials: policy`, and holds one endpoint of a product that ships one, unless `shipped` is false."""
    def one(policy: str = "gated", *, shipped: bool = True, **kw: Any) -> StepRig:
        rig = census([{**seed_step("logins", "t-logins"), "phase": "foothold"}, seed_step("web", "t-web")], {"t-web": {}, **LOGINS},
                     roe={"scan": {"default_credentials": policy}}, **kw)
        rig.c.store.apply({"kind": "inventory.upsert", "asset": HOST, "run": "t-web"}, actor="coordinator")
        if shipped:
            ships(rig.c.store, NET, HOST, CONSOLE)
        return rig
    return one


def _logins_gate(rig: StepRig) -> list[dict]:
    return GT.of(rig.st, NET, kind="pipeline")


def _asked(rig: StepRig) -> int:
    """How often the operator was asked for the check."""
    return len([e for e in rig.c.store.log.events(kinds=("gate.open",)) if (e["scope_item"], e["gate_kind"]) == (NET, "pipeline")])


def _checks(rig: StepRig) -> list[str]:
    """The status of each run of the check for default logins."""
    return [r[3] for r in rig.runs() if r[1] == "t-logins"]


@pytest.mark.security
def test_g1_the_harness_asks_for_a_seeds_default_logins_once_its_census_ended_and_tries_them_on_his_yes_once(logins):
    """G1: the harness's one gate names each endpoint and the most logins; nothing is tried while it waits, and a yes runs
    the check once."""
    rig = logins()

    async def go() -> None:
        await rig.passes(lambda: _logins_gate(rig) and rig.sessions("scout", NET)[3:])
        assert [r[1] for r in rig.runs() if r[3] == "ended 0"] == ["ext-detect", "t-web"]
        await ticks(rig, 20)
        [g] = _logins_gate(rig)
        assert (g["status"], g["facts"]["endpoints"], g["facts"]["logins_each"]) == ("pending", [f"{CONSOLE} (jenkins)"], 2)
        assert _checks(rig) == [] and verdict(rig) == ("deferred", "enumerated") and part_of(rig.sessions("scout", NET)[-1]) == [HOST]
        operator(rig.d, "approve", target=NET)
        await rig.passes(lambda: verdict(rig)[0] == "covered")
    asyncio.run(go())
    assert _checks(rig) == ["started", "ended 0"] and rig.ran("t-logins") == [CONSOLE] and _logins_gate(rig) == []
    assert rig.standing("logins", NET) == FC.CLOSED and [e["state"] for e in rig.c.store.log.events(kinds=("coverage.close",))] == ["deferred", "covered"]
    assert (_asked(rig), len(rig.c.store.log.events(kinds=(GT.USE,)))) == (1, 1)
    assert not any("approved" in x["objective"].lower() for x in rig.sessions("scout", NET)) and verdict(rig)[1] == "enumerated"
    assert (rig.ws / "t-logins.rate").read_text().split() == ["5"]


@pytest.mark.security
@pytest.mark.parametrize("answer", ("approve", "deny"))
def test_g1_a_check_for_default_logins_that_waits_holds_no_host_and_his_answer_is_taken_up_past_the_ranges_close(logins, answer):
    """G1: a pending question holds no host of the range; an answer given after the range closed, to a new coordinator too,
    is acted on once and recorded."""
    rig = logins()

    async def go() -> None:
        await rig.passes(lambda: verdict(rig)[1] == "enumerated")
        [g] = _logins_gate(rig)
        assert g["status"] == "pending" and IV.ask_refusal(rig.st, [HOST], rig.c.store.inventory.get_many([HOST]).values()) is None
        operator(rig.d, "inventory promote", asset=HOST, reason="it answers")
        assert TR.coverage_row(rig.st, HOST) is not None and _checks(rig) == [] and [GT.identity(x) for x in _logins_gate(rig)] == [GT.identity(g)]
        await rig.killed()
        operator(rig.d, answer, target=NET)
        rig.again(FakeRuntime(scout_script(reads_part)[0]))
        await rig.passes(lambda: verdict(rig)[0] == "covered")
    asyncio.run(go())
    assert _checks(rig) == (["started", "ended 0"] if answer == "approve" else ["refused"]) and _asked(rig) == 1
    assert rig.ran("t-logins") == [CONSOLE] * (answer == "approve") and _logins_gate(rig) == []
    assert rig.standing("logins", NET) == FC.CLOSED and verdict(rig)[1] == "enumerated"


@pytest.mark.security
@pytest.mark.parametrize(("closed", "words"), [
    ("by the harness", "approve defer"), ("by the harness", "approve wait defer"), ("by the harness", "defer approve"),
    ("by nobody", "approve defer"), ("by nobody", "defer approve"), ("by nobody", "hold approve defer")])
def test_g1_his_yes_starts_nothing_on_a_range_he_set_aside_himself_until_he_reopens_it(logins, monkeypatch, closed, words):
    """G1: `/defer` on a range takes back a yes not yet acted on, and a yes on a range the operator set aside starts
    nothing until `/reopen`."""
    rig, start = logins(), DV.start

    async def go() -> None:
        await rig.passes(lambda: _logins_gate(rig) and (closed != "by the harness" or verdict(rig)[1] == "enumerated"))
        operator(rig.d, "inventory promote", asset=HOST, reason="it answers")
        operator(rig.d, "hold", target=HOST)
        [g] = _logins_gate(rig)
        if "wait" in words:
            monkeypatch.setattr(DV, "start", Mock(side_effect=RateWaits("the runs in flight hold the share")))
        else:
            monkeypatch.setattr(rig.c, "roe_hold", lambda: HD.RoeHold("the window is closed", datetime.now(UTC) + timedelta(hours=1)))
        for word in words.split():
            if word == "wait":
                await rig.passes(lambda: rig.c.effects.driving)
            else:
                operator(rig.d, word, target=NET, **({"step": g["next_step"]} if word == "approve" else {}))
        await ticks(rig, 20)
        monkeypatch.setattr(DV, "start", start)
        monkeypatch.setattr(rig.c, "roe_hold", lambda: None)
        await ticks(rig, 40)
        assert (_checks(rig), verdict(rig)[0], _logins_gate(rig)) == ([], "deferred", [])
        operator(rig.d, "reopen", target=NET)
        await rig.passes(lambda: _checks(rig) == ["started", "ended 0"])
    asyncio.run(go())
    assert rig.ran("t-logins") == [CONSOLE] and _asked(rig) == 1


def test_a_closed_range_is_asked_for_no_run_the_operator_never_answered_for(logins):
    """A step reopened there, and a question that ended with no answer, start nothing and ask nothing until `/reopen`."""
    rig = logins()

    async def go() -> None:
        await rig.passes(lambda: verdict(rig)[1] == "enumerated")
        [g] = _logins_gate(rig)
        rig.c.store.apply({"kind": "gate.close", "scope_item": NET, "next_step": g["next_step"]}, actor="coordinator")
        operator(rig.d, "facet reopen", target=NET, id=rig.steps("web", NET)[0]["id"], reason="the web look is asked once more")
        before = rig.runs()
        await ticks(rig, 20)
        assert (rig.runs(), _logins_gate(rig), _asked(rig)) == (before, [], 1)
        operator(rig.d, "reopen", target=NET)
        await rig.passes(lambda: _logins_gate(rig) and len(rig.ran("t-web")) == 2)
    asyncio.run(go())


@pytest.mark.security
def test_g3_a_denied_check_for_default_logins_closes_its_step_for_good_and_a_failed_one_asks_again(logins):
    """G3: a failed run is not repeated on its spent approval but asks again; a denial closes the step on the seed for good,
    with no host counted as unseen."""
    rig = logins()

    async def go() -> None:
        rig.lay("fail", "t-logins")
        await rig.passes(lambda: _logins_gate(rig))
        operator(rig.d, "approve", target=NET)
        await rig.passes(lambda: _checks(rig) and _logins_gate(rig))
        rig.lift("fail", "t-logins")
        await ticks(rig, 20)
        assert _checks(rig) == ["started", "ended 1"]
        operator(rig.d, "deny", target=NET)
        await rig.passes(lambda: verdict(rig)[0] == "covered")
        operator(rig.d, "facet reopen", target=NET, id=rig.steps("logins", NET)[0]["id"], reason="the client changed his mind")
        operator(rig.d, "reopen", target=NET)
        await rig.passes(lambda: verdict(rig)[0] == "covered")
    asyncio.run(go())
    assert _checks(rig) == ["started", "ended 1", "refused", "refused"] and len(rig.ran("t-logins")) == 1 and _asked(rig) == 2
    [seed] = RCN.recon(rig.c.store)
    [step] = [x for x in seed.steps if x.pipeline == "t-logins"]
    assert (step.why, step.unseen) == (RN.DENIED, ()) and any(x.endswith(f"t-logins has no result ({RN.DENIED})") for x in RCN.words([seed]))


@pytest.mark.parametrize(("policy", "shipped", "standing", "ran"), [
    ("off", True, "", []), ("gated", False, FC.CLOSED, ["empty"])], ids=("off", "nothing-ships"))
def test_a_seed_whose_policy_or_census_gives_no_default_login_to_try_opens_no_gate_and_closes(logins, policy, shipped, standing, ran):
    rig = logins(policy, shipped=shipped)
    asyncio.run(rig.passes(lambda: verdict(rig)[0] == "covered"))
    assert (rig.standing("logins", NET), _checks(rig), verdict(rig)) == (standing, ran, ("covered", "enumerated"))
    assert _asked(rig) == 0


@pytest.mark.security
def test_s3_under_recon_a_seeds_check_for_default_logins_waits_for_testing_and_asks_nothing(logins):
    """S3: under `recon` a range's check for default logins asks nothing; set to `testing` and reopened, it asks."""
    rig = logins(admission="inventory")
    change_settings(rig.d, rig.c.store, {"roe.depth": "recon"}, cfg=rig.c.cfg)
    rig.c.reload_engagement()
    asyncio.run(rig.passes(lambda: verdict(rig)[0] == "covered"))
    assert (rig.standing("logins", NET), _checks(rig), _logins_gate(rig)) == (FC.DORMANT, [], [])
    change_settings(rig.d, rig.c.store, {"roe.depth": "testing"}, cfg=rig.c.cfg)
    rig.c.reload_engagement()
    operator(rig.d, "reopen", target=NET)
    asyncio.run(rig.passes(lambda: _logins_gate(rig)))
    assert _checks(rig) == []


def test_an_unattended_run_reads_the_hosts_past_the_gate_of_a_check_for_default_logins_and_pauses_at_it(logins):
    """An unattended run reads the hosts, pauses at the pending gate and takes up the answer at its next run."""
    rig = logins(wait_for_operator=False)
    assert rig.ends() == "paused"
    assert [g["status"] for g in _logins_gate(rig)] == ["pending"] and _checks(rig) == []
    assert part_of(rig.sessions("scout", NET)[-1]) == [HOST]
    operator(rig.d, "approve", target=NET)
    rig.c.close()
    rig.again(FakeRuntime(scout_script(reads_part)[0]))
    rig.ends()
    assert _checks(rig) == ["started", "ended 0"] and verdict(rig) == ("covered", "enumerated")


@pytest.mark.parametrize("how", ("failed", "refused"))
@pytest.mark.parametrize("needed", (False, True), ids=("followed", "needed"))
def test_a_run_whose_forerunner_came_to_nothing_is_refused_where_it_needs_it_and_goes_on_where_it_only_follows_it(
        census, how, needed):
    first = {"after": ["t-ports"], "needs": ["t-ports"]} if how == "refused" else {}
    rig = census([seed_step("detect", "t-detect"), seed_step("web", "t-web"), seed_step("ports", "t-ports")],
                 {"t-ports": {}, "t-web": first, "t-detect": {"after": ["t-web"], "needs": ["t-web"] if needed else []}})
    rig.lay("fail", "t-ports" if first else "t-web")
    asyncio.run(rig.passes(lambda: verdict(rig)[0] == "covered"))
    before, after = rig.run("t-web", NET), rig.run("t-detect", NET)
    assert before is not None and after is not None and before.status == how and before.seq < after.seq
    assert after.said == ("refused" if needed else "ended 0") and len(rig.ran("t-detect")) == (not needed)
    assert ("follows t-web" in (after.reason or "")) == needed


PORTAL, SHOP, ADDR = "portal.other.test", "shop.else.test", "192.0.2.7"
AT = {PORTAL: "198.51.100.10", SHOP: "198.51.100.11"}
NAMES = ("/.env", "/.git/config")           # those the look for files asks before its list
SHIPPED_CENSUS = ("ext-resolve", "ext-archive", "ext-tenant", "ext-ports", "ext-web", "ext-tls", "ext-js", "ext-archive-check",
                  "int-ssh", "ext-auth-surface", "ext-detect", "ext-takeover", "ext-exposed")
# a scanner that keeps its input as `<its name>.in` and answers with what `$answer` prints of each line
TOOL = """#!/bin/sh
me=$(basename "$0"); of="$*"; to=/dev/null; from=/dev/null; [ "$me" != httpx ] || to=
while [ $# -gt 0 ]; do case "$1" in -l|-list) from=$2;; -o) to=$2;; -tgl) printf '%s\n' 'grafana (9)' 'login (9)' 'nginx (9)' 'panel (9)'; exit;; -tl) printf '%s\n' 'Listing available  nuclei templates for {ws}/../templates' http/default-logins/x/x-default-login.yaml; exit;; esac; shift; done
echo "$(paste -sd, "$from")" >> "{ws}/$me.in"; echo "$of" >> "{ws}/$me.args"
[ ! -e "{ws}/$me.fail" ] || exit 1
[ -z "$to" ] || exec > "$to"
while read -r x; do {answer}; done < "$from"
"""
# gau and curl over archives that hold one address a name, and one of FORGOTTEN under a domain; curl is Microsoft's sign-in
# service too. Nothing answers for a name while `<name>.silent` is laid, nor Microsoft while `microsoft.silent` is
ARCHIVES = """#!/bin/sh
for a; do case "$last" in -D) head=$a;; -o) body=$a;; esac; last=$a; done
case $last in --version|*/collinfo.json) exit;; *login.microsoftonline.com*)
  echo "$last" >> "{ws}/microsoft.in"; [ ! -e "{ws}/microsoft.silent" ] || exit 28
  echo '{"error":"invalid_tenant","NameSpaceType":"Unknown"}' > "$body"; printf '400 '; exit;; esac
name=${last##*url=}; name=${name##*page.domain:}; name=${name%%&*}
echo "$name" >> "{ws}/archives.in"
[ ! -e "{ws}/$name.silent" ] || { echo "level=warning msg=\\"$name - failed to fetch\\" provider=x" >&2; exit; }
held="https://$name/old/.env"
case "$*" in *--subs*|*matchType=domain*) held="$held https://forgotten.$name/old/.env";; esac
[ -n "$head" ] || { printf '%s\\n' $held; exit; }
echo HTTP/2 200 > "$head"
case $last in *urlscan*) echo '{"results":[],"total":0}';; *) printf '%s\\n' $held;; esac > "$body"
"""


@pytest.fixture
def named(make, monkeypatch) -> StepRig:
    """A rig of the shipped steps and pipelines (`_shipped`) over the hosts scope.in names, PORTAL, SHOP and ADDR."""
    return _shipped(make, monkeypatch, *(("host", h) for h in (PORTAL, SHOP, ADDR)))


def _shipped(make: Callable[..., StepRig], monkeypatch, *scope: tuple[str, str], script: Any = None, more: tuple[str, ...] = (),
             roe: Mapping[str, Any] | None = None) -> StepRig:
    """A rig over `scope` with the shipped census steps (and `more`'s), scanners stood in for, sessions answering `script`.
    `sign-in.fail` laid fails the sign-in scan; `cname.gone` makes SHOP's CNAME name a host that is gone."""
    shipped = PX.pipelines_dir()
    declared = yaml.safe_load((CONTENT / "skills/external-methodology/checklist.yaml").read_text())
    rig = make([{**seed_step(s["id"], s["run"]), "phase": s["phase"]} for s in declared if s["run"] in (*SHIPPED_CENSUS, *more)], {},
               scope=scope, roe=roe, type_="external-surface/client", mode="supervised", admission="inventory",
               rt=FakeRuntime(script or scout_script(reads_part)[0]))
    monkeypatch.setattr(PX, "pipelines_dir", lambda: shipped)
    rig.net.dns.update({name: ([a], "") for name, a in AT.items()})
    given = " ".join(f"{n}) a={a};;" for n, a in AT.items())
    answers = {"dnsx": f"case $x in {given} esac; [ $x = {SHOP} ] && c='\"cname\":[\"gone.example\"],' || c=; "
                       r"""printf '{"host":"%s","a":["%s"],%s"resolver":["1.1.1.1:53"],"status_code":"NOERROR"}\n' $x $a "$c" """,
               "naabu": f"[ $x = {AT[SHOP]} ] || " + r"""printf '{"ip":"%s","port":8443,"protocol":"tcp"}\n' $x""",
               "httpx": f"""case "$of $x" in *-json*{PORTAL}:8443) """
                        r"""printf '{"timestamp":"2026-12-26T10:00:00Z","url":"https://%s","input":"%s","status_code":200,"failed":false,"tech":["Nginx"]}\n' """
                        r"""$x $x;; *live.json*) printf '{"url":"https://%s"}\n' $x;; *-json*) ;; *) echo https://$x;; esac""",
               "nuclei": f"""case "$of $x" in *login,panel*' https://{SHOP}') [ ! -e "{rig.ws}/sign-in.fail" ] || exit 1; """
                         r"""printf '{"template-id":"x","info":{"tags":["panel","grafana","login"]},"type":"http","matched-at":"%s/login"}\n' $x;; """
                         f"""*'/dns -tags takeover '*' {SHOP}') [ ! -e "{rig.ws}/cname.gone" ] || """
                         r"""printf '{"template-id":"detect-dangling-cname","info":{"tags":["dns","takeover"]},"type":"dns","host":"%s","matched-at":"%s"}\n' $x $x;; esac""",
               **dict.fromkeys(("tlsx", "katana"), ":")}
    for name in ("x-detect", "http/default-logins/x/x-default-login"):
        path = rig.ws / f"../templates/{name}.yaml"
        path.parent.mkdir(parents=True)
        path.write_text(f"id: {path.stem}\ninfo:\n  name: X\n  severity: info\n  tags: nginx\nhttp:\n  - method: GET\n"
                        '    path:\n      - "{{BaseURL}}/"\n')
    for tool, answer in answers.items():
        path = rig.root / "bin" / tool
        path.write_text(TOOL.replace("{ws}", str(rig.ws)).replace("{answer}", answer))
        path.chmod(0o700)
    exists = "#!/bin/sh\necho ';; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 7'\n"           # of every domain dig is asked for
    for tool, text in (("gau", ARCHIVES), ("curl", ARCHIVES), ("dig", exists)):
        (rig.root / "bin" / tool).write_text(text.replace("{ws}", str(rig.ws)))
        (rig.root / "bin" / tool).chmod(0o700)
    return rig


def _read(rig: StepRig, tool: str) -> list[list[str]]:
    """The input of each call of the stand-in `tool`, its lines sorted."""
    at = rig.ws / f"{tool}.in"
    return [sorted(filter(None, x.split(","))) for x in at.read_text().splitlines()] if at.exists() else []


@pytest.mark.parametrize("signs", (True, False), ids=("recognised", "failed"))
def test_the_census_of_the_named_hosts_reads_what_each_step_before_it_recorded_of_them(named, signs):
    """The shipped census on the named hosts under `recon`: each run after those it follows and on what they recorded, one
    scout once all are over; a failed sign-in scan stops nothing."""
    seen: list[int] = []
    real = named.c.rt.script

    def script(role: str, call: dict) -> dict:
        seen.append(sum(named.standing(n, RW.HOSTS) == FC.CLOSED for n in SHIPPED_CENSUS))
        return real(role, call)
    named.c.rt.script = script
    named.lay("gone", "cname")
    if not signs:
        named.lay("fail", "sign-in")
    asyncio.run(named.passes(lambda: _checkpoint(named)))
    assert named.c.store.state["engagement"]["roe"]["depth"] == "recon"
    assert (TR.coverage_row(named.st, RW.HOSTS) or {}).get("verdict") == "enumerated"
    assert [x["assignment"] for x in named.sessions("scout", RW.HOSTS)] == [SCOUT_LIST]
    assert ("ext-auth-surface has no result" in _checkpoint(named)) is not signs and "no reading" not in _checkpoint(named)
    assert seen == [len(SHIPPED_CENSUS)]
    over = list(dict.fromkeys(r[1] for r in named.runs() if r[3] != "started"))
    assert {r[1]: r[3] for r in named.runs() if r[3] != "started"} == {
        **dict.fromkeys(SHIPPED_CENSUS, "ended 0"), "int-ssh": "empty", "ext-auth-surface": "ended 0" if signs else "failed 1"}
    assert over.index("ext-resolve") < over.index("ext-ports") and over.index("ext-web") < min(map(over.index, ("ext-tls", "ext-detect")))
    assert over.index("ext-auth-surface") < over.index("ext-detect")
    assert max(map(over.index, ("ext-archive", "ext-web", "ext-auth-surface"))) < over.index("ext-archive-check")
    assert over[-1] == "ext-exposed"            # what it sends may earn a block, so no look at the web comes after it
    assert sorted(_read(named, "archives")) == [[PORTAL]] * 3 + [[SHOP]] * 3
    old = [f"https://{x}/old/.env" for x in (PORTAL, SHOP)]
    assert [x for x in _read(named, "httpx") if x == old] == [old]
    web = [f"{ADDR}:8443", PORTAL, f"{PORTAL}:8443", SHOP]
    found = [f"https://{PORTAL}:8443", *([f"https://{SHOP}"] if signs else [])]       # each by its product, then all for files
    records = sorted(f"{x}.{d}" for x in ("autodiscover", "selector1._domainkey", "selector2._domainkey") for d in ("other.test", "else.test"))
    # the resolution, the look for takeovers twice, and what the domains' own records say of their tenant
    assert sorted(_read(named, "dnsx")) == [records, *[[PORTAL, SHOP]] * 3]
    dangling = named.c.store.ranking().get(SHOP)
    assert dangling is not None and (dangling.band.id, dangling.signals[0].id) == ("seen", "dangling-name")
    assert _read(named, "naabu") == [sorted([ADDR, AT[PORTAL], AT[SHOP]])]
    bare = [f"{ADDR}:8443", PORTAL, SHOP]             # no scan had an answer from these: the sign-in scan asks which scheme they answer
    assert all(read in (web, old, bare, found[:1], *([f"{x}{name}" for x in found] for name in NAMES)) for read in _read(named, "httpx"))
    assert _read(named, "tlsx") == [web]
    assert _read(named, "katana") == [sorted(f"https://{x}" for x in web)]
    signed = sorted(f"https://{x}" for x in web)
    takeover = [[PORTAL, SHOP], *([[f"https://{SHOP}"]] if signs else [])]
    assert sorted(x for x in _read(named, "nuclei") if x != signed) == sorted([*([x] for x in found), found, *takeover])


def test_a_name_a_firewall_refuses_is_asked_once_of_the_hosts_behind_it_and_they_are_told_as_not_seen(named):
    """A name a firewall refuses is asked once, of one host behind it, and those hosts are told as not seen; a server that
    refuses every dot name is asked the rest of the list, and told which names it was not asked."""
    twin, dots = "twin.other.test", "dots.other.test"
    amend_engagement(named.d, scope=lambda was: {"in": [*was["in"], *({"kind": "host", "value": h} for h in (twin, dots))]})
    named.net.dns.update({twin: ([AT[PORTAL]], ""), dots: ([AT[SHOP]], "")})
    refuses = (f"*https://{PORTAL}:8443/.env|*https://{twin}/.env|*https://{dots}/.*) "
               r"""printf '{"url":"%s","input":"%s","status_code":403,"failed":false}\n' $x $x;; """)
    for tool, at, text in (("dnsx", "case $x in ", f"{twin}) a={AT[PORTAL]};; {dots}) a={AT[SHOP]};; "),
                           ("httpx", 'case "$of $x" in ', refuses)):
        path = named.root / "bin" / tool
        path.write_text(path.read_text().replace(at, at + text))
    for h in (twin, SHOP, dots):
        named.c.store.apply({"kind": "map.upsert_host", "host": h, "run": "ext-web", "facts": [
            {"what": f"https://{h}", "value": "status 200", "method": "httpx"}]}, actor="coordinator")
    asyncio.run(named.passes(lambda: _checkpoint(named)))

    rows = [line.split("\t")[1] for line in (PX.pipelines_dir() / "exposed-files.tsv").read_text().splitlines() if line[0] != "#"]
    hidden = [page for pages in rows if "/." in pages for page in pages.split(",")]

    def told(runs: int) -> None:
        names = [x for read in _read(named, "httpx") for x in read if "/." in x.removeprefix("https://") and "/old/" not in x]
        first, *made_up = [x for x in names if PORTAL in x or twin in x]
        assert first == f"https://{PORTAL}:8443/.env" and len({*made_up} - {first}) == len(made_up) == runs
        assert all(x.startswith(f"https://{PORTAL}:8443/.") and not x.endswith(NAMES) for x in made_up)
        own = [x.removeprefix(f"https://{dots}") for x in names if dots in x]
        assert own[::2] == ["/.env"] * runs and len({*own[1::2], *hidden}) == runs + len(hidden)     # a name of its own a run
        assert _read(named, "nuclei")[-2:] == [[f"https://{SHOP}"], [f"https://{dots}"]]
        assert f" ext-exposed has no result for {PORTAL}, {twin} (" in _checkpoint(named)
        assert f" ext-exposed did not ask {dots} for {', '.join(hidden)} (" in _checkpoint(named)
        ranked = named.c.store.ranking()
        assert {h for h in (PORTAL, twin, SHOP, dots) if "ext-exposed" in ranked.get(h).missed} == {PORTAL, twin}  # type: ignore[union-attr]
        client = INV.document(named.c.store).text                                                    # type: ignore[union-attr]
        assert f": `{PORTAL}`, `{twin}`." in client
        assert on_a_line(client, f"`{hidden[-1]}`, ", f": `{dots}`.")
        assert any(f"{dots} not asked for {hidden[0]}, " in e["text"] for e in named.c.store.log.events(kinds=("journal",)))
    told(1)
    [step] = [f["id"] for f in FC.of(TR.coverage_row(named.st, RW.HOSTS)) if f["decl"]["run"] == "ext-exposed"]
    before = len(_read(named, "nuclei"))
    operator(named.d, "facet reopen", target=RW.HOSTS, id=step, reason="the list was changed")
    operator(named.d, "reopen", target=RW.HOSTS)
    asyncio.run(named.passes(lambda: len(_read(named, "nuclei")) > before and _checkpoint(named)))
    told(2)


DOMAIN, FORGOTTEN = "other.test", "forgotten.other.test"


@pytest.mark.parametrize("silent", (False, True), ids=("answered", "silent"))
def test_a_domains_archives_are_asked_before_its_first_scout_and_the_names_they_know_are_scanned(make, monkeypatch, silent):
    """On a wildcard the archives and the tenant are asked before the first scout; a name only the archives know is there
    for the second scout to resolve and is given to the web census."""
    row = f"*.{DOMAIN}"
    seen: list[tuple[list[tuple[str, str]], bool]] = []

    def script(role: str, call: dict) -> dict:
        entry = rig.c.store.inventory.get_many([FORGOTTEN]).get(FORGOTTEN)
        seen.append(([(r[1], r[3]) for r in rig.runs()], entry is not None))
        resolved = {"kind": "inventory.upsert", "asset": FORGOTTEN, "resolves_to": ["198.51.100.12"], "sources": ["dnsx"]}
        return handback("done", emit=[resolved] if len(seen) == 2 and entry is not None else [])
    rig = _shipped(make, monkeypatch, ("domain", row), script=script)
    if silent:
        rig.lay("silent", DOMAIN)
    asyncio.run(rig.passes(lambda: _checkpoint(rig)))
    asked = [("ext-archive", how) for how in (["started", "ended 1"] * 2 + ["failed 1"] if silent else ["started", "ended 0"])]
    tenant = [("ext-tenant", how) for how in ("started", "ended 0")]
    assert len(rig.sessions("scout", row)) == len(seen) == 3
    assert seen[0] == seen[1] and ([r for r in seen[0][0] if r not in tenant], seen[0][1]) == (asked, not silent)
    assert [r for r in seen[0][0] if r in tenant] == tenant
    assert [r for r in seen[2][0] if r[0] == "ext-archive"] == asked and len(seen[2][0]) > len(asked)
    assert [(r[1], r[3]) for r in rig.runs() if r[1] == "ext-archive"] == asked
    assert _read(rig, "archives") == [[DOMAIN]] * (3 * len([x for x in asked if x[1] == "started"]) * (2 if silent else 1))
    given = [x for call in _read(rig, "httpx") for x in call]
    assert (FORGOTTEN in given) is not silent and (f"https://{FORGOTTEN}/old/.env" in given) is not silent
    assert (TR.coverage_row(rig.st, row) or {}).get("verdict") == "enumerated"


FOUND = ("ext-passive", "ext-brute", "ext-dork", "ext-leaks")


ENGINE = "serpapi.com"                                          # the search service whose key `searches` sets


@pytest.fixture
def searches(monkeypatch) -> list[httpx.Request]:
    """The requests a search engine and GitHub got, the key of the one and the token of the other set: the engine knows one
    page of PORTAL, GitHub nothing."""
    seen: list[httpx.Request] = []

    def answer(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        page = {"link": f"https://{PORTAL}/old/db.zip", "title": "a backup", "snippet": "of it"}
        return httpx.Response(200, json={"organic_results": [page], "items": [], "public_repos": 3})
    monkeypatch.setattr(FE, "http_client", lambda: httpx.Client(transport=httpx.MockTransport(answer)))
    monkeypatch.setattr(FE, "PAUSE", 0)
    monkeypatch.setattr(FE, "SEARCH_PAUSE", 0)
    for var in ("MAGI_SERPAPI_KEY", "MAGI_GITHUB_TOKEN"):
        monkeypatch.setenv(var, "set-by-the-test")
    return seen


def _discovers(rig: StepRig) -> StepRig:
    """`rig` whose pod finds PORTAL by the public sources, guesses no name and scans an organization's repositories for as long
    as `hold` is laid on `trufflehog`."""
    for tool, text in (("subfinder", f'while [ "$1" != -o ]; do shift; done\necho {PORTAL} > "$2"\n'), ("alterx", ""),
                       ("trufflehog", f'[ "$1" = github ] || exit 0\nwhile [ -e {rig.ws}/trufflehog.hold ]; do sleep 0.02; done\necho "$3" >> {rig.ws}/trufflehog.in\n')):
        path = rig.root / "bin" / tool
        path.write_text(f"#!/bin/sh\n{text}")
        path.chmod(0o700)
    return rig


def _asked_of(searches: list[httpx.Request], host: str) -> list[str]:
    return [r.url.params["q"] for r in searches if r.url.host == host and "q" in r.url.params]


ASKED_PAGES = sum(d.pages for d in FE.load_dorks()[1])          # what one search of the curated queries asks for
ASKS = {"sources": {"github_orgs": ["acme"]}, "scan": {"brute_force": "permutations", "never": []}}


def test_a_domains_discovery_is_run_before_its_first_scout_and_the_search_of_public_code_holds_its_close_alone(
        make, monkeypatch, searches):
    """A wildcard's names are found before its first scout, the guesses and code search after the passive sources; a slow
    repository scan holds only the row's close."""
    row, seen = f"*.{DOMAIN}", list[set[tuple[str, str]]]()
    real = scout_script(reads_part)[0]

    def script(role: str, call: dict) -> dict:
        seen.append({(r[1], r[3]) for r in rig.runs()})
        return real(role, call)
    rig = _discovers(_shipped(make, monkeypatch, ("domain", row), script=script, more=FOUND, roe=ASKS))
    rig.lay("hold", "trufflehog")
    rig.map(PORTAL, "8443:https")                                     # what makes it a host due a reading
    asyncio.run(rig.passes(lambda: [x for x in rig.sessions("scout", row) if part_of(x)] and not rig.c.effects.scouting
                           and [k for k in rig.c.effects.driving] == [f"{row}|ext-leaks|"]))
    first = seen[0]
    assert {(n, "ended 0") for n in ("ext-passive", "ext-brute", "ext-dork", "ext-archive", "ext-tenant")} <= first
    order = [(r[1], r[3]) for r in rig.runs()]
    assert order.index(("ext-passive", "ended 0")) < min(order.index((n, "started")) for n in ("ext-brute", "ext-leaks"))
    assert order.index(("ext-dork", "ended 0")) < order.index(("ext-archive-check", "started"))
    assert not shut(rig, row) and not _checkpoint(rig)
    rig.lift("hold", "trufflehog")
    asyncio.run(rig.passes(lambda: _checkpoint(rig)))
    assert (TR.coverage_row(rig.st, row) or {}).get("verdict") == "enumerated"
    assert not any(n in _checkpoint(rig) for n in FOUND), _checkpoint(rig)
    assert [r[3] for r in rig.runs() if r[1] == "ext-dork"] == ["ended 0"] and _read(rig, "trufflehog") == [["acme"]]
    dorks = _asked_of(searches, ENGINE)
    assert len(dorks) == ASKED_PAGES and all(q.startswith(f"site:{DOMAIN} ") for q in dorks)
    terms = _asked_of(searches, "api.github.com")
    assert terms[:2] == [f'"{DOMAIN}"', f'"@{DOMAIN}"'] and f'"{PORTAL}"' in terms
    assert [f"https://{PORTAL}/old/db.zip"] in [[u for u in call if u.endswith("db.zip")] for call in _read(rig, "httpx")]

    ids = {f["decl"]["run"]: f["id"] for f in FC.of(TR.coverage_row(rig.st, row))}
    for name in FOUND:
        operator(rig.d, "facet reopen", target=row, id=ids[name], reason="asked again")
    operator(rig.d, "reopen", target=row)
    asyncio.run(rig.passes(lambda: len(_read(rig, "trufflehog")) == 2 and _checkpoint(rig)))
    assert {n: [r[3] for r in rig.runs() if r[1] == n].count("ended 0") for n in FOUND} == dict.fromkeys(FOUND, 2)
    assert len(_asked_of(searches, ENGINE)) == 2 * ASKED_PAGES


def test_the_named_hosts_are_searched_for_by_their_names_and_no_name_is_guessed(make, monkeypatch, searches):
    """The search engine gets the names together, GitHub the domains they were registered under, but a cloud's and one the
    scope excludes, and then the names."""
    hosted = "shop.azurewebsites.net"
    rig = _discovers(_shipped(make, monkeypatch, *(("host", h) for h in (PORTAL, SHOP, ADDR, hosted)), more=FOUND, roe=ASKS))
    amend_engagement(rig.d, scope=lambda was: {**was, "out": [{"kind": "host", "value": "else.test"}]})
    asyncio.run(rig.passes(lambda: _checkpoint(rig)))
    assert {r[1] for r in rig.runs()} & {*FOUND} == {"ext-dork", "ext-leaks"}
    sites = f"(site:{PORTAL} OR site:{hosted} OR site:{SHOP}) "
    dorks = _asked_of(searches, ENGINE)
    assert len(dorks) == ASKED_PAGES and all(q.startswith(sites) for q in dorks)
    assert _asked_of(searches, "api.github.com") == ['"other.test"', '"@other.test"', f'"{PORTAL}"', f'"{hosted}"', f'"{SHOP}"']
    assert _read(rig, "trufflehog") == [["acme"]] and rig.c.store.verify()


@pytest.mark.security
def test_s5_a_search_service_hears_of_a_client_only_once_the_operator_takes_the_search_off_his_list(make, monkeypatch, searches):
    """S5: what `roe.scan.never` lists by default for a client never runs and is said once a run; a list of the
    engagement's own replaces it."""
    row, scan = f"*.{DOMAIN}", {"brute_force": "off"}
    rig = _discovers(_shipped(make, monkeypatch, ("domain", row), more=FOUND, roe={"scan": scan}))

    def told() -> list[str]:
        return [e["text"] for e in rig.c.store.log.events(kinds=("journal",)) if "`roe.scan.never` of this engagement keeps out" in e["text"]]
    asyncio.run(rig.passes(lambda: _checkpoint(rig)))
    assert not [r for r in rig.runs() if r[1] == "ext-dork"] and _asked_of(searches, ENGINE) == []
    [line] = told()
    assert line.startswith(f"{row}: ") and "keeps out ext-dork (the automated search-engine queries)." in line and "`magi set roe.scan.never`" in line
    amend_engagement(rig.d, roe=lambda roe: {**roe, "scan": {**scan, "never": ["ext-archive"]}})
    operator(rig.d, "reopen", target=row)
    asyncio.run(rig.passes(lambda: [r for r in rig.runs() if (r[1], r[3]) == ("ext-dork", "ended 0")]))
    assert _asked_of(searches, ENGINE) and "keeps out ext-archive (" in told()[-1] and "ext-dork" not in told()[-1]


DC, FILES, CORP, INNER = "dc01.corp.local", "files.corp.test", "corp.test", "10.20.0.0/24"
OUTSIDE = {"ext-passive", "ext-archive", "ext-tenant", "ext-dork", "ext-leaks"}


def _inner(make, monkeypatch, *scope: tuple[str, str], names: str = "", network: str = INNER) -> StepRig:
    """A rig of the shipped census over `scope` beside the network `network`, `scope.names` as `names` sets it, every search asked for."""
    for name, address in ((DC, "10.20.0.7"), (FILES, "10.20.0.8")):
        monkeypatch.setitem(AT, name, address)
    rig = _discovers(_shipped(make, monkeypatch, ("cidr", network), *scope, more=("int-ports", "int-detect", *FOUND), roe=ASKS))
    (nmap := rig.root / "bin" / "nmap").write_text("#!/bin/sh\n")
    nmap.chmod(0o700)
    if names:
        amend_engagement(rig.d, scope=lambda was: {**was, "names": names})
    return rig


def _told(rig: StepRig, row: str) -> list[str]:
    """What the journal says of the internal names of `row`."""
    return [e["text"] for e in rig.c.store.log.events(kinds=("journal",)) if e.get("scope_item") == row and " as internal, since " in e["text"]]


def _outside_asked(rig: StepRig, searches: list[httpx.Request]) -> str:
    """The URLs the search services got and what the archives' and Microsoft's stand-ins were asked."""
    return "\n".join([*(str(r.url) for r in searches), *(p.read_text() for t in ("archives", "microsoft") if (p := rig.ws / f"{t}.in").exists())])


@pytest.mark.security
def test_s7_listed_names_beside_a_private_network_are_resolved_by_the_pod_scanned_as_the_inside_and_told_to_nobody(make, monkeypatch, searches):
    """S7: listed names beside a private network are resolved by the pod before the inside's port scan, no run asks a third
    party or a public resolver, and the operator is told once."""
    rig = _inner(make, monkeypatch, ("host", DC), ("host", FILES), ("host", "10.20.0.5"))
    asyncio.run(rig.passes(lambda: _checkpoint(rig)))
    ran = [r[1] for r in rig.runs() if r[0] == RW.HOSTS and r[3] != "started"]
    assert set(ran) == {"ext-resolve", "int-ports", "ext-web", "ext-tls", "int-ssh", "ext-detect", "int-detect"}
    assert ran.index("ext-resolve") < ran.index("int-ports") < ran.index("ext-web")
    assert _outside_asked(rig, searches) == "" and not (rig.ws / "trufflehog.in").exists()
    assert _read(rig, "dnsx") == [[DC, FILES]] and ["10.20.0.5", "10.20.0.7", "10.20.0.8"] in _read(rig, "naabu")
    args = [x for p in rig.ws.glob("*.args") for x in p.read_text().splitlines()]
    assert args and not any(r in x for x in args for r in PX.RESOLVERS.split(","))
    assert all(" -r " in x for t in ("httpx", "tlsx", "dnsx") for x in (rig.ws / f"{t}.args").read_text().splitlines() if RW.HOSTS.strip("+") in x)
    [line] = _told(rig, RW.HOSTS)
    assert "scope.in holds a private network" in line and "`magi set scope.names public`" in line
    assert {n for n in OUTSIDE if n in line} == OUTSIDE - {"ext-passive"}
    asyncio.run(rig.killed())
    rig.again(FakeRuntime(scout_script(reads_part)[0]))
    asyncio.run(rig.passes(lambda: True))
    assert rig.c.store.verify()


@pytest.mark.security
def test_s7_an_internal_wildcard_keeps_the_scans_that_ask_nobody_outside_and_its_scout_is_told(make, monkeypatch, searches):
    row = f"*.{CORP}"
    rig = _inner(make, monkeypatch, ("domain", row))
    rig.c.store.apply({"kind": "inventory.upsert", "asset": FILES, "resolves_to": ["10.20.0.8"], "sources": ["dnsx"], "run": "ext-brute"}, actor="coordinator")
    asyncio.run(rig.passes(lambda: _checkpoint(rig)))
    ran = {r[1] for r in rig.runs() if r[0] == row}
    assert ran.isdisjoint(OUTSIDE) and ran >= {"ext-brute", "ext-web", "ext-tls", "ext-js", "ext-detect", "ext-takeover", "ext-exposed"}
    assert _outside_asked(rig, searches) == ""
    args = [x for p in rig.ws.glob("*.args") for x in p.read_text().splitlines()]
    assert args and not any(r in x for x in args for r in PX.RESOLVERS.split(","))
    first = rig.sessions("scout", row)[0]["objective"]
    assert "ext-passive" in first and SD.INSIDE in first and "magi set" not in first


@pytest.mark.security
@pytest.mark.parametrize(("names", "why"), [("", "scope.in holds a private network or address"), ("internal", "scope.names says so"), ("public", "")])
def test_s7_each_scout_of_a_range_or_of_addresses_is_told_what_the_engagement_says_of_the_names_it_meets(make, monkeypatch, searches, names, why):
    """S7: every scout of a range or of listed addresses, those reading parts too, is told when its names are internal."""
    rig = _inner(make, monkeypatch, ("host", "10.30.0.5"), names=names)
    asyncio.run(rig.passes(lambda: _checkpoint(rig)))
    for row in (INNER, RW.HOSTS):
        given = [x["objective"] for x in rig.sessions("scout", row)]
        assert given and {(SD.INSIDE in x, f"its names count as internal, since {why}" in x) for x in given} == {(bool(why), bool(why))}, row
        assert [("`magi set scope.names public`" in x, "leaves out" in x) for x in _told(rig, row)] == [(True, False)] * bool(why)


@pytest.mark.security
@pytest.mark.parametrize(("names", "network", "line"), [
    ("public", INNER, "1 of its names (dc01.corp.local) count as internal, since they end as no public name does"), ("", "198.51.100.0/24", "1 of its names (dc01.corp.local) count")])
def test_s7_a_list_whose_names_are_public_goes_out_less_those_no_public_name_ends_as(make, monkeypatch, searches, names, network, line):
    """S7: a list taken as public goes out less the names that end as no public name does."""
    rig = _inner(make, monkeypatch, ("host", DC), ("host", FILES), names=names, network=network)
    asyncio.run(rig.passes(lambda: _checkpoint(rig)))
    asked = _outside_asked(rig, searches)
    assert {r[1] for r in rig.runs() if r[0] == RW.HOSTS} >= {"ext-archive", "ext-tenant", "ext-dork", "ext-leaks", "ext-ports"}
    assert FILES in asked and "corp.local" not in asked and [[FILES]] * 3 == _read(rig, "archives")
    [said] = _told(rig, RW.HOSTS)
    assert line in said and "magi set" not in said


def test_an_organization_listed_with_no_token_set_is_told_and_holds_no_scout(make, monkeypatch, searches):
    monkeypatch.delenv("MAGI_GITHUB_TOKEN")
    monkeypatch.setattr(DV, "RATE_RETRY_S", 3600.0)
    rig = _discovers(_shipped(make, monkeypatch, ("domain", f"*.{DOMAIN}"), more=FOUND, roe=ASKS))
    asyncio.run(rig.passes(lambda: len(rig.sessions("scout")) == 3))
    monkeypatch.setattr(DV, "RATE_RETRY_S", 0.02)
    asyncio.run(rig.killed())
    rig.again(FakeRuntime(scout_script(reads_part)[0]))
    asyncio.run(rig.passes(lambda: _checkpoint(rig)))
    assert re.search(r"ext-leaks has no result \(failed \d .*MAGI_GITHUB_TOKEN", _checkpoint(rig)), _checkpoint(rig)
    assert _asked_of(searches, "api.github.com") == [] and _read(rig, "trufflehog") == []


def test_a_search_cut_as_the_run_stops_asks_no_more_and_starts_no_job(make, monkeypatch, searches):
    """A search still in its thread, which no cancel reaches, asks no more and starts no job once the run stops."""
    rig = _discovers(_shipped(make, monkeypatch, ("domain", f"*.{DOMAIN}"), more=FOUND, roe=ASKS))
    cut = threading.Event()

    def paused(_seconds: float) -> None:
        cut.wait(10)
    monkeypatch.setattr(TP, "Job", partial(FE.Job, sleep=paused))

    async def go() -> None:
        await rig.passes(lambda: any(r.url.path == "/orgs/acme" for r in searches))
        await rig.killed()
        cut.set()
    asyncio.run(go())                                                 # waits for the threads
    assert _asked_of(searches, "api.github.com") == [] and _read(rig, "trufflehog") == []
    assert not [r for r in rig.runs() if r[1] == "ext-leaks"]
    rig.again()


def test_the_port_scan_of_the_named_hosts_waits_for_their_resolution_and_the_web_looks_do_not(named):
    """A resolution that failed past its retries leaves the names with no address: their scan is recorded as not run, with
    what it follows, and the names are still asked for their web pages."""
    named.lay("fail", "dnsx")
    asyncio.run(named.passes(lambda: (run := named.run("ext-js", RW.HOSTS)) is not None and run.status == "ended"))
    run = named.run("ext-ports", RW.HOSTS)
    assert run is not None and run.status == "refused" and "follows ext-resolve" in (run.reason or "")
    assert _read(named, "naabu") == [] and _read(named, "httpx")[0] == [PORTAL, SHOP]
    ids = {f["decl"]["run"]: f["id"] for f in FC.of(TR.coverage_row(named.st, RW.HOSTS))}
    assert list(GR.said(named.c.store, [ids["ext-ports"], ids["ext-js"]])) == [ids["ext-js"]]    # a goal is answered by a result


def test_a_last_look_that_failed_is_told_beside_what_its_run_found(named):
    """The run has its result for PORTAL: no host stands closed or unseen for a look nobody made."""
    path = named.root / "bin" / "httpx"
    path.write_text(path.read_text().replace('case "$of $x" in ', "case \"$of $x\" in *'-mc 403,429,451 -fhr '*) exit 1;; "))
    asyncio.run(named.passes(lambda: _checkpoint(named)))
    told = f" ext-auth-surface did not ask {PORTAL} for {RN.ANSWERED_PAGE} ({M.SILENT['unlooked']})"
    assert told in _checkpoint(named) and CLS.closed(named.c.store.log) == ()
    assert f"as {M.SILENT['unlooked']}: `{PORTAL}`." in INV.document(named.c.store).text                       # type: ignore[union-attr]
    assert "ext-auth-surface" not in named.c.store.ranking().get(PORTAL).missed                           # type: ignore[union-attr]


def _checkpoint(rig: StepRig) -> str:
    """The text of the pending 'Recon complete' ask, "" while there is none."""
    return next((said_of(g) for g in GT.pending(rig.st) if GK.INVENTORY.of(g)), "")


def test_recon_complete_names_the_steps_with_no_result_and_the_hosts_they_leave_unseen_until_they_are_run_again(named):
    """Recon complete names each step with no result and the hosts it leaves unseen, until the step is run again."""
    named.lay("fail", "dnsx")
    asyncio.run(named.passes(lambda: _checkpoint(named)))
    steps = {f["decl"]["run"]: f["id"] for f in FC.of(TR.coverage_row(named.st, RW.HOSTS))}
    said = _checkpoint(named)
    assert "1 of 1 lists" not in said and "the named hosts: 3 host(s): " in said
    for name, why in (("ext-resolve", "ended with exit 1"), ("ext-ports", "follows ext-resolve")):
        line = next(x for x in said.splitlines() if f" {name} has no result" in x)
        assert steps[name] in line and why in line and "every host (3)" in line
    assert "ext-web has no result" not in said
    named.lift("fail", "dnsx")
    operator(named.d, "facet reopen", target=RW.HOSTS, id=steps["ext-resolve"], reason="the resolvers answer again")
    operator(named.d, "reopen", target=RW.HOSTS)
    asyncio.run(named.passes(lambda: (x := _checkpoint(named)) and x != said))
    assert "ext-resolve" not in _checkpoint(named) and "ext-ports" not in _checkpoint(named)


def test_recon_complete_names_a_host_held_back_from_the_runs_and_one_named_after_them_as_not_surveyed(named):
    """Not surveyed are the hosts the scope did not name as the runs started, not one whose entry was recorded again;
    refused, unanswered and found-on-the-way hosts are told too."""
    web = named.root / "bin" / "httpx"
    web.write_text(web.read_text().replace('"status_code":200', '"status_code":403'))
    held, late, back = "vpn.other.test", "late.other.test", "back.other.test"

    def scope(*more: dict, less: str = "") -> None:
        amend_engagement(named.d, scope=lambda was: {"in": [*(e for e in was["in"] if e["value"] != less), *more]})
        sync_ledger(named.d, named.c.store, cfg=named.c.cfg)
    scope({"kind": "host", "value": held, "after": [ADDR]}, {"kind": "host", "value": back})
    scope(less=back)
    named.c.store.apply({"kind": "inventory.upsert", "asset": "cdn.partner.test", "run": "ext-tls"}, actor="coordinator")
    named.lay("silent", SHOP)
    named.lay("silent", "microsoft")
    asyncio.run(named.passes(lambda: named.standing("ext-detect", RW.HOSTS) == FC.CLOSED))
    scope({"kind": "host", "value": late}, {"kind": "host", "value": back}, {"kind": "url", "value": f"https://{PORTAL}/"},
          less=SHOP)
    scope({"kind": "host", "value": SHOP})
    asyncio.run(named.passes(lambda: _checkpoint(named)))
    assert f": {back}, {late}, {held}" in _checkpoint(named)
    assert re.search(rf" ext-archive has no result for {SHOP} \([^)]*wayback[^)]*commoncrawl[^)]*urlscan", _checkpoint(named))
    assert re.search(rf" ext-tenant has no result for {PORTAL}, {SHOP} \([^)]*microsoft for 2 ", _checkpoint(named))
    assert named.run("ext-archive-check", RW.HOSTS).said == "empty"                            # type: ignore[union-attr]
    assert "1 of 6 host(s) refused" in _checkpoint(named)
    [found] = RK.asks(named.c.store)
    assert f"Yours to decide: {found}\n" in f"{_checkpoint(named)}\n" and "(1 host(s): cdn.partner.test)" in found and "magi scope add" in found
    assert not [x for tool in ("dnsx", "naabu", "httpx", "tlsx") for call in _read(named, tool) for x in call if "partner" in x]
    assert "has no result (" not in _checkpoint(named)


def test_a_named_host_that_a_held_range_holds_is_not_surveyed(named):
    """A listed host under a wildcard or in a network that waits for a repository's audit gets no run and is told as not
    surveyed."""
    repo, name, address, inside = "github.com/acme/shop", "vpn.held.test", "203.0.113.9", "in.other.test"
    amend_engagement(named.d, scope=lambda was: {"in": [
        *was["in"], *({"kind": "host", "value": h} for h in (name, address, inside)), {"kind": "repo", "value": repo},
        {"kind": "domain", "value": "*.held.test", "after": [repo]}, {"kind": "cidr", "value": "203.0.113.0/24", "after": [repo]}]})
    named.net.dns.update({name: (["198.51.100.12"], ""), inside: (["203.0.113.10"], "")})
    asyncio.run(named.passes(lambda: named.standing("ext-detect", RW.HOSTS) == FC.CLOSED))
    sent = {x for tool in ("dnsx", "naabu", "httpx") for call in _read(named, tool) for x in call}
    assert PORTAL in sent and not [x for x in sent for h in (name, address, inside, "203.0.113.10") if h in x]
    [seed] = [s for s in RCN.recon(named.c.store) if s.row == RW.HOSTS]
    assert seed.unsurveyed == tuple(sorted((name, address, inside)))


def test_a_recon_whose_every_run_failed_the_same_way_says_first_that_it_is_the_harness(named):
    """Every scanner missing from the pod: the ask opens with it, though no asset of a range awaits a promotion."""
    for tool in ("dnsx", "naabu", "httpx", "tlsx", "katana", "nuclei", "gau", "curl"):
        (named.root / "bin" / tool).write_text("#!/bin/sh\nexit 127\n")
    asyncio.run(named.passes(lambda: _checkpoint(named)))
    step, *parts = _checkpoint(named).splitlines()
    assert "On 1 of 1 lists and ranges" in step
    left = "Left by the recon: "
    assert [x for x in parts if x.startswith(left)] == [x for x in parts if x.startswith(f"{left}the named hosts: ")] != []


def test_a_range_whose_run_failed_is_not_closed_out_in_silence_when_nothing_awaits_a_promotion(census):
    rig = census([seed_step("web", "t-web")], {"t-web": {}})
    rig.lay("fail", "t-web")
    asyncio.run(rig.passes(lambda: _checkpoint(rig)))
    assert "t-web has no result" in _checkpoint(rig) and " 0 assets not promoted" in _checkpoint(rig)


@pytest.mark.security
def test_r6_a_recon_approved_with_nothing_promoted_gives_the_client_its_inventory_and_no_secrets_value(named):
    """R6: a recon approved with nothing promoted writes inventory.md: what the runs recorded, a failed step's unseen hosts,
    each secret by kind and place and never its value."""
    key, token = "AKIA" + "IOSFODNN7EXAMPLE", "s3ss10n-7781"
    reply = ('{"timestamp":"2026-12-26T10:00:00Z","url":"https://%s","input":"%s","status_code":200,"failed":false,"tech":["Nginx"],'
             '"title":"Orders","location":"https://sso.other.test/in?sid=' + token + '"}\\n')
    (named.root / "bin" / "httpx").write_text(TOOL.replace("{ws}", str(named.ws)).replace("{answer}", (
        f"""case "$of $x" in *-json*{PORTAL}:8443) printf '{reply}' $x $x;; *-json*) ;; *) echo https://$x;; esac""")))
    stored = f"responses/{PORTAL}_8443"
    (named.root / "bin" / "katana").write_text(
        f"""#!/bin/sh
while [ $# -gt 0 ]; do case "$1" in -srd) at=$2;; -o) to=$2;; esac; shift; done
mkdir -p "$at/{PORTAL}_8443"; echo x > "$at/{PORTAL}_8443/66854f78a6b2.txt"
printf '{{"timestamp":"2026-12-26T10:00:00Z","request":{{"method":"GET","endpoint":"https://{PORTAL}:8443/api/orders?sid={token}"}}}}\\n' > "$to"
""")
    hog = named.root / "bin" / "trufflehog"
    hog.write_text(f"""#!/bin/sh
echo '{{"SourceMetadata":{{"Data":{{"Filesystem":{{"file":"/w/{stored}/66854f78a6b2.txt","line":21}}}}}},"DetectorName":"AWS","Verified":false,"Raw":"{key}"}}'
""")
    hog.chmod(0o700)
    named.lay("fail", "nuclei")
    asyncio.run(named.passes(lambda: _checkpoint(named)))
    assert not (named.d / "inventory.md").exists()
    operator(named.d, "approve", target="coordinator")
    assert named.ends() in ("done", "stopped")
    text = (named.d / "inventory.md").read_text()
    wrong, rest = text.split("## Hosts\n")
    assert "`AWS`, unverified, in `script 66854f78a6b2 line 21`" in wrong and f"`{PORTAL}`" in wrong
    assert f"### `{SHOP}`" in rest and f"Address: `{AT[PORTAL]}`" in rest and "`8443/tcp`" in rest
    assert f"`https://{PORTAL}:8443`: status `200`" in rest and "technologies `Nginx`" in rest
    assert f"`https://{PORTAL}:8443/api/orders`" in rest
    left = next(x for x in rest.splitlines() if "ext-detect" in x)
    assert "did not complete" in left and "every host (3)" in left and "was read" in rest
    assert not any(secret in text for secret in (key, token))
    assert [r for r in named.runs() if r[0] != RW.HOSTS] == [] and named.sessions("handler") == []


def _recorded(rig: StepRig, run: str | None, method: str, facts: Mapping[str, str], ports: tuple[str, ...] = ()) -> None:
    rig.c.store.apply({"kind": "map.upsert_host", "host": PORTAL, "ports": list(ports), "run": run, "facts": [
        {"what": what, "value": value, "method": method} for what, value in facts.items()]}, actor="coordinator")


@pytest.mark.security
def test_r6_the_clients_inventory_tells_what_the_scans_say_by_family_and_nothing_a_session_recorded(named):
    """R6: the client's inventory lists scan findings by family and not severity, an unclassed one by the tool's class, and
    nothing a session recorded."""
    base, sid = f"https://{PORTAL}:8443", "7781"
    asyncio.run(named.passes(lambda: _checkpoint(named)))
    _recorded(named, "ext-detect", "nuclei", {
        f"nuclei:odd-setup {base}/a?sid%3D{sid}": "severity critical, name Odd setup, class http/misconfiguration, tags x",
        f"nuclei:open-list {base}/b": "severity info, name Open list, class http/misconfiguration, tags listing",
        f"nuclei:some-panel {base}/c": "severity high, name Some panel, class http/exposed-panels, tags panel",
        f"nuclei:novel-thing {base}/d": "severity low, name Novel, class javascript/novel",
        f"nuclei:weak-csp-detect {base}/e": "severity info, name No CSP, class http/misconfiguration, tags headers",
        f"default-login {base}/login": "none tried, product Grafana;Kibana"})
    _recorded(named, "ext-tls", "tlsx", {"tls:8443": "issuer Some CA, not-after 2020-01-01, version tls12, expired"})
    _recorded(named, "ext-mail", "mail-records", {"mail:dmarc": "no record", "mail:spf": "-all"})
    refused = {"what": "mail:dmarc", "value": "reject", "method": "mail-records"}
    named.c.store.apply({"kind": "map.upsert_host", "host": SHOP, "run": "ext-mail", "facts": [refused]}, actor="coordinator")
    _recorded(named, "ext-ssh", "testssl", {"testssl:8443 TLS1": "low offered (deprecated)"})
    _recorded(named, "ext-js", "crawl", {
        "reply:listing": f"replies 3, status 200, urls {base}/files/?C=N&sid={sid};{base}/files/?C=M;{base}/old/",
        **dict.fromkeys(("reply:debug", "reply:error-text"), f"replies 1, status 500, urls {base}/trace")})
    _recorded(named, "ext-js", "katana", dict.fromkeys((base, f"{base}/", f"{base}/?sid%3D{sid}", f"{base}/cart"), "status 200"))
    _recorded(named, "ext-js", "trufflehog", {
        "leaked secret": f"unverified AWS: script 66854f78a6b2 line 21, at {base}/static/scripts/app.js?sid={sid}"})
    _recorded(named, "ext-js", "jsluice", {
        "scripts": "requests 6, endpoints 9, hosts 3 api.other.test;cdn.other.test, cut",
        "leaked secret": "unverified gcpKey (low): /w/scripts/portal.other.test/3.js"})
    _recorded(named, "ext-web", "httpx", {f"{base}/home": "status 200, title left out: reads as a secret"})
    helper_session(named.c.store, "scout", RW.HOSTS, "scout-9")
    scout = async_text_caller(build_worker_mcp(context_of(named.d, "scout", "scout-9", store=named.c.store, scope_item=RW.HOSTS)))

    async def forges() -> str:
        return await scout("record_map", hosts=[{"host": PORTAL, "ports": ["9443/tcp:https:Forged"], "facts": [
            {"what": f"nuclei:forged-cve {base}/", "value": "severity critical, name Forged, class http/cves", "method": "nuclei"},
            {"what": "leaked secret", "value": "verified Forged: x", "method": "trufflehog"}]}])
    said = asyncio.run(forges())
    assert "forged-cve" in str(named.c.store.map.tables.hosts()), said
    unclassed = [u.line() for u in FAM.unclassed(named.c.store.map)]
    assert unclassed == ["javascript/novel: 1 host(s), novel-thing for one"] and unclassed[0] in viewed(named.c.store, "debrief")
    operator(named.d, "approve", target="coordinator")
    assert named.ends() in ("done", "stopped")
    text = (named.d / "inventory.md").read_text()
    wrong, posture = text.split("## What looks wrong\n")[1].split("## Weak encryption and missing headers\n")
    posture, entries = posture.split("## Hosts\n")
    entry = entries.split(f"### `{PORTAL}`\n")[1].split("###")[0]
    says = {f.id: f.says for f in FAM.table().values()}
    rows = [[c.strip() for c in line.strip("|").split(" | ")] for line in wrong.splitlines() if line.startswith("| `")]
    assert [(r[1], r[2]) for r in rows] == [
        (says["leaked-secret"], "-"), (says["leaked-secret"], "`low`"), (says["listing"], "`info`"), (says["listing"], "-"),
        (says["error-text"], "-"), (says["debug"], "-"), (says["forgeable-mail"], "-"), (says["misconfiguration"], "`critical`")]
    assert rows[0][3] == f"`AWS`, unverified, in `{base}/static/scripts/app.js`"
    assert rows[1][3] == "`gcpKey`, unverified, in `portal.other.test/3.js`"
    assert rows[3][3] == f"replies: 3, the first with status `200`, at `{base}/files/`, `{base}/old/`"
    assert rows[4][3] == rows[5][3] == f"status `500`, at `{base}/trace`"
    assert rows[6][3] == "`mail:dmarc`: `no record`" and f"{says['mail-records']}: `mail:spf`: `-all`" in entry
    assert f"{says['mail-records']}: `mail:dmarc`: `reject`" in entries.split(f"### `{SHOP}`\n")[1].split("###")[0]
    assert rows[7][3] == f"`odd-setup {base}/a`: `Odd setup`"
    assert [says[i] in posture for i in ("missing-headers", "weak-tls", "panel")] == [True, True, False]
    assert "`offered (deprecated)`" in posture and "expired" in posture
    assert f"{says['panel']}: `some-panel {base}/c`: `Some panel`, severity `high`" in entry
    assert f"class `javascript/novel`: `novel-thing {base}/d`: `Novel`, severity `low`" in entry
    assert f"`{base}/login`: `Grafana, Kibana`: none tried" in entry
    assert [x.strip() for x in entry.split("- Named by its pages and scripts:\n")[1].split("\n- ")[0].splitlines() if x] == [f"- `{base}/cart`"]
    assert "take a parameter: at least 6, its endpoints: at least 9, other hosts named: at least 3 (`api.other.test`, `cdn.other.test` and 1 more)" in entry
    assert "title `left out: reads as a secret`" in entry
    assert not any(x in text for x in (sid, "forged", "Forged", "9443"))


@pytest.mark.security
def test_o5_a_run_that_waits_for_the_share_of_a_job_no_kill_ends_is_refused_and_its_row_goes_on(make, monkeypatch):
    """O5: a run that waits for a share held by a job no kill ends is recorded refused, with the job, and its row goes on."""
    hosts = (SI, "10.0.0.6")
    rig = make([INPUTS], {"app-inputs": {}}, scope=tuple(("host", h) for h in hosts), roe={"rate_limit_rps": 10},
               rt=FakeRuntime(handler_script(CLEAN)[0]))
    monkeypatch.setattr(DV, "RATE_TRIES", 10**9)
    monkeypatch.setattr(DV, "WAIT_S", 0.05)
    monkeypatch.setattr(DV, "CUT_TRIES", 3)
    monkeypatch.setattr(ExecService, "job_kill", lambda self, jid, *, worker_id="operator": False)
    rig.lay("hold", "app-inputs")
    for h in hosts:
        rig.map(h, "80:http")

    async def go() -> None:
        await rig.passes(lambda: rig.ran("app-inputs"))
        for _ in range(20):
            await rig.c.tick()
        assert len(rig.runs()) == 1 and len(rig.c.effects.driving) == 2 and not rig.sessions("handler")
        rig.c.cfg["coordinator"]["pipeline_wall_seconds"] = 0.1
        await rig.passes(lambda: rig.sessions("handler", next(h for h in hosts if h != rig.runs()[0][0])))
    asyncio.run(go())
    held, refused = sorted((r for h in hosts if (r := rig.run("app-inputs", h, WEB)) is not None), key=lambda r: r.seq)
    assert (held.status, refused.status) == ("started", "refused")
    assert refused.reason == f"not run: job {held.job} holds the rate share and outlived its kills"


def test_an_operators_hold_starts_no_run_of_the_row_and_its_release_goes_on_where_the_ledger_stands(make):
    """A held row starts no run; the one under way ends and is recorded, and the rest follow the release."""
    rig = make([INPUTS, REACTS], BOTH)
    rig.map(SI, "80:http")

    async def go() -> None:
        rig.lay("hold", "app-inputs")
        await rig.passes(lambda: rig.ran("app-inputs"))
        on_row(rig.d, "hold", SI)
        await rig.passes(lambda: not rig.c.effects.driving)
        rig.lift("hold", "app-inputs")
        await rig.passes(lambda: ended(rig, "app-inputs"))
        for _ in range(20):
            await rig.c.tick()
        assert rig.ran("app-react") == [] and not rig.sessions("scout")
        on_row(rig.d, "reopen", SI)
        await rig.passes(lambda: rig.standing("inputs-probed") == FC.CLOSED)
    asyncio.run(go())
    assert rig.ran("app-inputs") == rig.ran("app-react") == [f"{SI}:80"]


@pytest.mark.security
def test_s1_no_run_goes_to_a_host_the_scope_order_holds_back_until_those_before_it_are_finished(make):
    """S1: a host ordered after another gets no run of the harness's while that other is open."""
    first, later = SI, "10.0.0.6"
    rig = make([INPUTS], {"app-inputs": {}}, scope=(("host", first), ("host", later)))
    amend_engagement(rig.d, scope={"in": [{"kind": "host", "value": first},
                                          {"kind": "host", "value": later, "after": [first]}]})
    for h in (first, later):
        rig.map(h, "80:http")

    asyncio.run(rig.passes(lambda: rig.standing("inputs-listed", later) == FC.CLOSED))
    [closed] = [e["seq"] for e in rig.c.store.log.events(kinds=("coverage.close",)) if e["scope_item"] == first]
    starts = {e["scope_item"]: e["seq"] for e in rig.c.store.log.events(kinds=("pipeline.run",)) if e["status"] == "started"}
    assert starts[first] < closed < starts[later]


@pytest.mark.security
def test_s1_no_run_and_no_command_of_the_named_hosts_goes_to_one_the_scope_order_holds_back(named):
    """S1: the named hosts' row is not held whole, so each input leaves out, by name and address, a host ordered after
    another, and a session is refused it."""
    held, at = "vpn.other.test", "198.51.100.12"
    amend_engagement(named.d, scope=lambda was: {"in": [*was["in"], {"kind": "host", "value": held, "after": [ADDR]}]})
    named.net.dns[held] = ([at], "")
    asyncio.run(named.passes(lambda: named.standing("ext-detect", RW.HOSTS) == FC.CLOSED))
    assert IV.keyed_host(held) in IV.named_hosts(named.st)
    sent = {x for tool in ("dnsx", "naabu", "httpx", "tlsx", "katana", "nuclei") for call in _read(named, tool) for x in call}
    assert PORTAL in sent and not [x for x in sent if held in x or at in x]
    refused = scope_of(DV.context(named.c, RW.HOSTS)).held_named(f"curl https://{held}/")
    assert refused is not None and refused.held is not None and refused.held.value == held


@pytest.mark.security
def test_s2_a_host_that_begins_to_refuse_us_closes_its_group_until_the_operator_opens_it(named):
    """S2: a host that begins to refuse us closes its group, those behind its CDN and at its address and no further, to
    sessions and runs with no ask; one removal by the operator opens them all."""
    edge, twin, beyond, sign = "edge.other.test", "twin.other.test", "beyond.other.test", "a challenge page with 403 on every path"
    at = {edge: "198.51.100.12", beyond: "198.51.100.12", twin: AT[PORTAL]}
    amend_engagement(named.d, scope=lambda was: {"in": [*was["in"], *({"kind": "host", "value": h} for h in at)]})
    named.net.dns.update({h: ([a], "") for h, a in at.items()})
    dnsx = named.root / "bin" / "dnsx"
    dnsx.write_text(dnsx.read_text().replace("case $x in ", "case $x in " + " ".join(f"{h}) a={a};;" for h, a in at.items()) + " "))
    real = named.c.rt.script

    def script(role: str, call: dict) -> dict:
        if role != "scout" or len(named.sessions("scout", RW.HOSTS)) > 1:
            return real(role, call)
        return handback("stopped at the portal", blocked_on=sign, blocked_host=PORTAL)
    named.c.rt.script = script
    for h, providers in ((PORTAL, ("cdn cloudflare", "cdn azure", "cloud azure")), (edge, ("cdn cloudflare",)),
                         (SHOP, ("cdn azure",)), (ADDR, ("cloud azure",))):       # `cdn azure`: a reply whose CDN type was not read
        named.c.store.apply({"kind": "map.upsert_host", "host": h, "run": "ext-web", "facts": [
            {"what": f"https://{h}/{n}", "value": f"status 200, title Shop, {p}", "method": "httpx"}
            for n, p in enumerate(providers)]}, actor="coordinator")
    asyncio.run(named.passes(lambda: _checkpoint(named)))
    group, others = [PORTAL, edge, twin], [SHOP, ADDR, beyond]

    def refused() -> list[str]:
        with EventStore(named.d) as st:
            sessions = [scope_of(context_of(named.d, role, f"{role}-9", store=st, scope_item=RW.HOSTS)) for role in ("scout", "handler")]
            for s in sessions:
                s.bind_pod(named.net)
            return [h for h in (*group, *others, AT[PORTAL]) if all(s.verdict(f"curl https://{h}/") for s in sessions)]

    def crawled() -> set[str]:
        """The hosts of the input of a crawl asked again now."""
        before = len(_read(named, "katana"))
        [step] = [f["id"] for f in FC.of(TR.coverage_row(named.st, RW.HOSTS)) if f["decl"]["run"] == "ext-js"]
        operator(named.d, "facet reopen", target=RW.HOSTS, id=step, reason="the group's standing changed")
        operator(named.d, "reopen", target=RW.HOSTS)
        asyncio.run(named.passes(lambda: len(_read(named, "katana")) > before and _checkpoint(named)))
        return {h for h in (*group, *others) for x in _read(named, "katana")[-1] if h in x}
    assert refused() == [*group, AT[PORTAL]] and len(named.sessions("scout", RW.HOSTS)) == 2
    assert {e["ask"] for e in named.c.store.log.events(kinds=("gate.open",))} == {GK.INVENTORY.name}
    [told] = [e["text"] for e in named.c.store.log.events(kinds=("journal",)) if "began to refuse us" in e["text"]]
    assert all(x in told for x in (*group, sign, f"magi scope rule remove {PORTAL}")) and not any(h in told for h in others)
    assert "3 host(s) closed since" in _checkpoint(named) and all(x in _checkpoint(named) for x in (*group, sign))
    assert crawled() == set(others)
    opened = operator(named.d, "scope rule", action="remove", host=twin)
    assert all(h in opened for h in group)
    asyncio.run(named.passes(lambda: True))
    assert refused() == [] and named.c.store.state.get("scope_rules") is None
    [seed] = [s for s in RK.recon(named.c.store) if s.row == RW.HOSTS]
    assert seed.closed == () and seed.unsurveyed == tuple(sorted(group))
    assert crawled() == {*group, *others}


@pytest.mark.security
def test_s2_a_host_that_refuses_its_page_once_a_run_is_over_closes_its_group_and_no_later_run_asks_it(named):
    """S2: a host that refuses, after a run, the page it had answered closes its group to later runs; once the operator
    opens it, what that run saw closes it no second time."""
    twin, wall = "twin.other.test", named.ws / "wall"
    amend_engagement(named.d, scope=lambda was: {"in": [*was["in"], {"kind": "host", "value": twin}]})
    named.net.dns[twin] = ([AT[PORTAL]], "")
    refuses = (f"*'-mc 403,429,451 -fhr '*{PORTAL}:8443) [ ! -e {wall} ] || "
               r"""printf '{"url":"%s","input":"%s","status_code":403,"failed":false}\n' $x $x;; """)
    for tool, at, text in (("dnsx", "case $x in ", f"{twin}) a={AT[PORTAL]};; "), ("httpx", 'case "$of $x" in ', refuses),
                           ("nuclei", 'case "$of $x" in ', f"*login,panel*{PORTAL}*) touch {wall};; ")):
        path = named.root / "bin" / tool
        path.write_text(path.read_text().replace(at, at + text))
    for h in (twin, SHOP):
        named.c.store.apply({"kind": "map.upsert_host", "host": h, "run": "ext-web", "facts": [
            {"what": f"https://{h}", "value": "status 200, tech Nginx", "method": "httpx"}]}, actor="coordinator")
    asyncio.run(named.passes(lambda: _checkpoint(named)))

    def groups() -> list[tuple[str, tuple[str, ...]]]:
        return [(g.host, g.hosts) for g in CLS.closed(named.c.store.log)]
    [(end, turned)] = [(e, g["hosts"]) for e in named.c.store.log.events(kinds=("pipeline.run",))
                       for g in e.get("silent") or () if g["cause"] == "turned"]
    assert (end["pipeline"], turned, end["exit"]) == ("ext-auth-surface", [PORTAL], 0)
    assert groups() == [(PORTAL, (PORTAL, twin))]
    assert f" ext-auth-surface has no result for {PORTAL} (began to refuse us while it ran" in _checkpoint(named)
    later = [e for e in named.c.store.log.events(kinds=("pipeline.run",)) if e["status"] == "started" and e["seq"] > end["seq"]]
    assert {e["pipeline"] for e in later} >= {"ext-detect", "ext-takeover", "ext-exposed"}
    assert all({PORTAL, twin} <= {*e["held"]} for e in later)
    reads = _read(named, "nuclei")
    after = {x for read in reads[next(n for n, read in enumerate(reads) if f"https://{twin}" in read) + 1:] for x in read if "://" in x}
    assert after == {f"https://{SHOP}"}
    operator(named.d, "scope rule", action="remove", host=twin)
    asyncio.run(named.passes(lambda: True))
    assert groups() == [] and CLS.owed(named.c.store.log) == []


REPO = "/workspace/app"
PROBED = {"app-inputs": {}, "app-react": {**FOLLOWS, "input": "table", "reads": ["app-inputs"]}}


def test_a_target_that_waits_for_its_source_is_probed_with_the_routes_of_it_and_a_later_document_starts_no_run(make):
    """The pass that closes the repository records its routes before it starts a run of the target the order held back, so
    the first probe holds them. A table recorded once that probe ran has none started again."""
    rig = make([INPUTS, REACTS], PROBED)
    amend_engagement(rig.d, scope={"in": [{"kind": "repo", "value": REPO},
                                          {"kind": "host", "value": SI, "after": [REPO], "code": REPO}]})

    async def go() -> None:
        await rig.killed()
        rig.again()
        rig.map(SI, "80:http")
        rig.c.store.apply({"kind": "map.upsert_component", "component": "app", "scope_item": REPO,
                           "entrypoints": ["GET /download?file=1|app/files.py:78"]})
        await rig.passes(lambda: ended(rig, "app-react"))
        assert rig.ran("app-react") == [f"http://{SI}:80/download,http://{SI}:80/"]
        [recorded] = [k.what for k in SA.known(rig.st, SI)]
        seen = [(e["kind"], e.get("scope_item") or e.get("source")) for e in rig.c.store.log.events()]
        assert recorded == "source/workspace-app" and (
            seen.index(("coverage.close", REPO)) < seen.index(("endpoints.read", f"source {REPO}")) < seen.index(("pipeline.run", SI)))
        known_table(rig.c.store, SI, "80", "brief.md", "host origin method path state", f"{SI} http://{SI}:80 GET /late known")
        runs = rig.runs()
        await ticks(rig, 20)
        assert rig.runs() == runs
    asyncio.run(go())


def test_a_start_the_pod_refuses_is_tried_again_and_the_step_is_then_a_sessions(make, monkeypatch):
    rig = make([INPUTS], {"app-inputs": {}})
    rig.map(SI, "80:http")
    real = DV.start
    tried: list[str] = []

    def broken(tools: Any, p: Any, subject: str = "", among: int = 1, since: int = 0) -> str:
        tried.append(p.name)
        raise RuntimeError("the pod answered nothing")
    monkeypatch.setattr(DV, "start", broken)
    asyncio.run(rig.passes(lambda: rig.sessions("handler")))
    assert tried == ["app-inputs"] * 2 and {r[3] for r in rig.runs()} == {"ended"}
    assert all(x in rig.line("inputs-listed") for x in ("app-inputs: could not be started", "the pod answered nothing"))
    monkeypatch.setattr(DV, "start", real)
    asyncio.run(rig.passes(lambda: True))
    assert rig.ran("app-inputs") == [] and rig.standing("inputs-listed") == FC.OPEN


@pytest.mark.parametrize(("why", "steps"), [
    ("names no pipeline", [row_step("a", "app-none")]),
    ("runs as an account", [row_step("a", "ext-as")]),
    ("leaves no table to close it with", [row_step("a", "ext-web")]),
    ("is none the harness runs on a seed", [seed_step("a", "app-inputs")]),
    ("when facet reads the answer of", [row_step("a", "ext-table"), {**row_step("b", "ext-table"), "when": {"facet": "one/a is yes"}}]),
])
def test_a_checklist_whose_run_cannot_settle_its_step_does_not_load(tmp_path, why, steps):
    known = {"ext-as": CL.PipelineFacts(True, True, False), "ext-web": CL.PipelineFacts(False, False, False),
             "ext-table": CL.PipelineFacts(True, False, False),
             "app-inputs": CK.pipeline_facts()["app-inputs"]}                            # it works one host
    first, *rest = steps
    content = corpus(tmp_path, {"one": [first], "two": rest}, live=["one", "two"])
    with pytest.raises(CL.ChecklistFault, match=why):
        CL.in_force(content, "flag-hunt", None, known)
    record = row_step("a", "ext-web", closes={"record": "ports-versioned"}, per="row")
    held, _ = CL.in_force(corpus(tmp_path, {"one": [record], "two": []}, live=["one"]), "flag-hunt", None, known)
    assert [f.decl.run for f in held] == ["ext-web"]             # a record closes it: the run needs no table
