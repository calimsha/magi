"""A harness.yaml with no binding, or none for a role the code needs: every reader says so with the one text
(`schema.no_binding`), a run refuses to start, and binding selection passes over a role that names none."""
import asyncio
from pathlib import Path
from typing import Any, cast

import pytest
from fixtures.assistant import ScriptedRt
from fixtures.commands import launches
from fixtures.coordinator import (
    NET,
    FakeRuntime,
    _clean_handler,
    calls_of,
    coordinator,
    idle_runtime,
    lab,
    own_cfg,
    roles_of,
    run_to_end,
)
from fixtures.core import Core
from fixtures.engyaml import amend_engagement, load_yaml, saved_anew
from fixtures.fake_docker import MemoryRunner, ProcessRunner, docker_from_env, stack
from fixtures.frozen import frozen_cfg
from fixtures.perms import tree_digests
from fixtures.profiles import profiles
from fixtures.runtime import request_of
from fixtures.wait import until
from fixtures.web import ENG, Containers, command, seeded_client
from typer.testing import CliRunner

from magi.cli.main import app
from magi.config.schema import no_binding, roles
from magi.coordinator.planner import LlmPlanner
from magi.coordinator.startup import refusal
from magi.engagement import threads as TH
from magi.engagement.loader import load_engagement, validate_engagement
from magi.runtime import health as BH
from magi.runtime import updates as U
from magi.runtime.base import DriverError
from magi.runtime.worker_run import Runtime

FROZEN = frozen_cfg()
ROLES = tuple(FROZEN["roles"])               # the frozen configuration's roles


def but(*gone: str) -> tuple[str, ...]:
    """The frozen configuration's roles without `gone`."""
    return tuple(r for r in ROLES if r not in gone)


def configure(harness: Path, *, bindings: bool = True, roles: tuple[str, ...] = (), **coordinator: Any) -> dict:
    """Rewrite the suite's harness.yaml with no binding, or the frozen bindings with `roles` alone, plus the
    `coordinator` keys; returns it."""
    with saved_anew(harness) as doc:
        doc["bindings"] = FROZEN["bindings"] if bindings else {}
        doc["roles"] = {r: FROZEN["roles"][r] for r in roles}
        doc.setdefault("coordinator", {}).update(coordinator)
    return load_yaml(harness)


# ---------------------------------------------------------------- a run's start

def test_magi_run_with_no_binding_refuses_to_start_before_anything_is_contacted(tmp_path, harness_yaml):
    """The suite's Docker has no daemon, so reaching it would show."""
    d = lab(tmp_path)
    cfg = configure(harness_yaml, bindings=False)
    before = tree_digests(d)
    res = CliRunner().invoke(app, ["run", "-d", str(d)])
    assert (res.exit_code, res.output) == (2, f"magi: {no_binding(cfg)}\n")
    assert tree_digests(d) == before


def test_the_coordinator_refuses_to_start_while_a_role_every_run_needs_names_no_binding(tmp_path):
    """Refused before the lock or a write to the engagement; reading the ledger still leaves SQLite's side files."""
    d = lab(tmp_path)
    rt = idle_runtime()
    cfg = own_cfg(rt)
    cfg["roles"] = {r: v for r, v in cfg["roles"].items() if r not in ("reviewer", "reporter")}
    before = tree_digests(d)
    with pytest.raises(ValueError) as refused:
        coordinator(d, rt)
    assert str(refused.value) == no_binding(cfg, roles("required"))
    assert "roles reviewer, reporter: " in str(refused.value)
    assert {f: at for f, at in tree_digests(d).items() if f not in ("magi.db-wal", "magi.db-shm")} == before


def test_the_web_and_the_cli_start_refuse_with_the_runs_own_message_and_launch_nothing(tmp_path, monkeypatch,
                                                                                         harness_yaml):
    started = launches(monkeypatch)
    cfg = configure(harness_yaml, bindings=False)
    c, _root, d = seeded_client(tmp_path, browser=True)
    r = command(c, "start")
    res = CliRunner().invoke(app, ["start", "-d", str(d)])
    assert (r.status_code, r.json()) == (409, {"ok": False, "error": f"refused: {no_binding(cfg)}"})
    assert (res.exit_code, res.output) == (2, f"magi: REFUSED: {no_binding(cfg)}\n")
    assert started == [] and not (d / "coordinator.out").exists()


def test_the_start_of_an_engagement_that_does_not_load_is_refused_with_the_runs_own_message(tmp_path, monkeypatch):
    """Caught: the start launched a run that ended at once, its reason in coordinator.out alone."""
    started, d = launches(monkeypatch), lab(tmp_path)
    amend_engagement(d, budgets={"max_cost_usd": "lots"})
    ran, start = (CliRunner().invoke(app, [word, "-d", str(d)]) for word in ("run", "start"))
    assert ran.exit_code == start.exit_code == 2 and "budgets.max_cost_usd" in ran.output
    assert start.output == ran.output.replace("magi: ", "magi: REFUSED: ", 1) and started == []


def test_a_role_the_engagements_settings_bind_is_no_refusal(tmp_path, monkeypatch, harness_yaml):
    """The run goes by the engagement's own settings."""
    started = launches(monkeypatch)
    cfg = configure(harness_yaml, roles=but("handler"))
    c, _root, d = seeded_client(tmp_path, browser=True)
    refused = command(c, "start")
    amend_engagement(d, roles={"handler": {"binding": "glm"}})
    launched = command(c, "start")
    assert (refused.status_code, refused.json()["error"]) == (409, f"refused: {no_binding(cfg, roles('required'))}")
    assert "role handler: " in refused.json()["error"]
    assert launched.status_code == 200 and launched.json()["ok"] and started == [d.name]


def test_every_entry_point_refuses_the_same_engagement_for_an_unbound_role_with_the_same_message(
        tmp_path, monkeypatch, harness_yaml):
    """Validation, both CLI and web starts, the Coordinator and a session's preflight; the engagement's own binding
    lifts it at every one."""
    started = launches(monkeypatch)
    cfg = configure(harness_yaml, roles=but("reviewer", "reporter"))
    d = lab(tmp_path)
    why = no_binding(cfg, roles("required"))
    assert why is not None and "roles reviewer, reporter: " in why
    rt = idle_runtime()
    rt.cfg = cfg

    def refusals() -> list:
        with pytest.raises(ValueError) as c:
            coordinator(d, rt)
        valid = CliRunner().invoke(app, ["engagement", "validate", "-d", str(d)])
        with pytest.raises(DriverError) as w:
            Runtime(harness_yaml, client=cast(Any, object()))._preflight(d, request_of("handler"), "glm")
        return [validate_engagement(d, cfg)[-1], refusal(d, cfg), str(c.value), f"  ! {why}\n" in valid.output,
                valid.exit_code, str(w.value)]

    assert refusals() == [[why], why, why, True, 1, why]
    c, _root, _web = seeded_client(tmp_path / "web", browser=True)
    assert command(c, "start").json()["error"] == f"refused: {why}" and started == []
    both = {r: {"binding": "glm"} for r in ("reviewer", "reporter")}
    amend_engagement(d, roles=both)
    assert validate_engagement(d, cfg)[-1] == [] and refusal(d, cfg) is None
    coordinator(d, rt).close()


# ---------------------------------------------------------------- the runtime commands and the System page

def test_runtime_check_says_no_binding_is_configured_where_it_lists_a_runners_credentials(monkeypatch, harness_yaml):
    cfg = configure(harness_yaml, bindings=False)
    docker_from_env(monkeypatch, stack(MemoryRunner()))
    res = CliRunner().invoke(app, ["runtime", "check"])
    (line,) = res.output.splitlines()
    assert res.exit_code == 0 and line.split()[:3] == ["pi", "magi-runner-pi", "running"]
    assert line.endswith(f" {no_binding(cfg)}")


def test_runtime_conform_with_no_binding_checks_nothing_says_so_and_exits_2(harness_yaml):
    """An empty table would read as a pass."""
    cfg = configure(harness_yaml, bindings=False)
    res = CliRunner().invoke(app, ["runtime", "conform"])
    assert (res.exit_code, res.output) == (2, f"magi: {no_binding(cfg)}\n")


def test_the_runner_card_says_no_binding_is_configured_where_it_shows_a_runners_credentials(tmp_path, monkeypatch,
                                                                                           harness_yaml):
    cfg = configure(harness_yaml, bindings=False)
    monkeypatch.setattr(U, "versions", lambda client, hcfg, check_latest=True: [
        U.RunnerVersion(runner="pi", container="magi-runner-pi", status="running", installed="1.1.0", pinned="1.1.0",
                        latest="1.1.0")])
    monkeypatch.setattr(U, "runner_sessions", lambda client, rcfg: [])
    monkeypatch.setattr(BH, "read_runners", lambda client, hcfg: BH.Records({}))
    c, _root, _d = seeded_client(tmp_path, browser=True, harness=harness_yaml,
                                 docker_client=Containers(make=lambda _name: ProcessRunner()))
    out = c.get("/api/system/runners").json()
    (pi,) = out["runners"]
    assert out["error"] is None and out["bindings"] == []
    assert (pi["runner"], pi["status"], pi["auth"]) == ("pi", "running", no_binding(cfg))


# ---------------------------------------------------------------- the Settings page

def test_the_settings_bindings_and_roles_pages_say_what_refuses_a_run_start(tmp_path, harness_yaml):
    c, _root, _d = seeded_client(tmp_path, browser=True)

    def said() -> dict[str, Any]:
        return {s: c.get(f"/api/settings/{s}").json()["no_binding"] for s in ("bindings", "roles", "coordinator")}
    full = said()
    empty = configure(harness_yaml, bindings=False)
    unbound = said()
    partial = configure(harness_yaml, roles=("planner", "handler"))
    named = said()
    assert full == {"bindings": None, "roles": None, "coordinator": None}
    assert unbound == {"bindings": no_binding(empty), "roles": no_binding(empty), "coordinator": None}
    assert named == {"bindings": no_binding(partial, roles("required")), "roles": no_binding(partial, roles("required")),
                     "coordinator": None}
    assert "roles reviewer, reporter: " in named["roles"]


# ---------------------------------------------------------------- the planner

def test_the_planners_brief_intake_says_its_role_names_no_binding_and_asks_no_model(tmp_path, harness_yaml):
    d = lab(tmp_path)
    cfg = configure(harness_yaml, roles=but("planner"))
    rt = ScriptedRt(harness=harness_yaml)
    said: list[str] = []
    eng = load_engagement(d)
    got = asyncio.run(LlmPlanner(rt, d, log=said.append).intake(eng, *profiles("lab"), "Test 10.0.0.5."))
    assert got is None and rt.calls == []
    assert said == [f"  planner: no binding left in the planner chain — {no_binding(cfg, ('planner',))}"]


def test_the_planners_thread_refuses_a_message_while_its_role_names_no_binding(tmp_path, harness_yaml):
    cfg = configure(harness_yaml, roles=but("planner"), planner_session="shadow")
    rt = ScriptedRt(harness=harness_yaml)
    c, _root, d = seeded_client(tmp_path, browser=True, runs=Core(rt))
    with c:
        r = c.post(f"{ENG}/threads/{TH.PLANNER}/messages", json={"text": "what next?"})
    assert (r.status_code, r.json()["error"]) == (409, no_binding(cfg, ("planner",)))
    assert TH.records(d, TH.PLANNER) == [] and rt.calls == []


def test_a_waiting_message_is_answered_with_why_no_model_is_asked_while_the_planners_role_names_no_binding(
        tmp_path, harness_yaml):
    """A message taken by a run that ended before answering gets its turn's record and waits no more."""
    cfg = configure(harness_yaml, roles=but("planner"), planner_session="shadow")
    rt = ScriptedRt(harness=harness_yaml)
    c, _root, d = seeded_client(tmp_path, browser=True, runs=Core(rt))
    op = TH.post(d, "operator", "what next?")
    assert op is not None

    def turns() -> list[dict]:
        return [m for m in TH.records(d, TH.PLANNER) if m["role"] == "planner" and m.get("state") != "pending"]
    with c:
        r = c.post(f"{ENG}/threads/{TH.PLANNER}/answer")
        assert r.status_code == 200 and until(lambda: bool(turns()))
    (turn,) = turns()
    assert (turn["state"], turn["error"], turn["said"]) == ("error", no_binding(cfg, ("planner",)), [op["id"]])
    assert rt.calls == [] and not TH.waiting(TH.records(d, TH.PLANNER))


# ---------------------------------------------------------------- binding selection

def test_a_run_whose_scout_role_is_null_goes_on_without_its_scout_stage_and_says_why(tmp_path, monkeypatch):
    """`scout:` left empty: the run goes on to its handlers, reviews and close-out."""
    monkeypatch.setattr(BH, "read_runners", lambda client, hcfg: BH.Records({"mistral-large": BH.Health.FAILED_ONCE}))
    d = lab(tmp_path, hosts=(NET,))
    rt = FakeRuntime(_clean_handler)
    cfg = own_cfg(rt)
    cfg["roles"]["scout"] = None
    said: list[str] = []
    assert run_to_end(d, rt, log=said.append) == "done"
    assert f"  scout stage skipped: {no_binding(cfg, ('scout',))}" in said
    assert any(line.startswith("  conform failed once: mistral-large (") for line in said)
    assert "scout" not in roles_of(rt) and calls_of(rt, "handler", "binding") == ["glm"]
