"""The client's JSON API (`web/api`): read models as JSON, registry commands through `execute`, the change streams,
and the session, origin and audit rules on `/api`."""
import json
import os
import socket
import sqlite3
import time

import pytest
from fixtures.agent import FakeAgent, pod_job
from fixtures.audit import audit_lines
from fixtures.coordinator import admitted
from fixtures.fake_docker import FakeDocker
from fixtures.heartbeat import held_lock, live_heartbeat
from fixtures.web import (
    ENG,
    command,
    ledger_mark,
    pod_status_is,
    seed_engagement,
    seeded_client,
    signed_in,
)

from magi.config.paths import host_path
from magi.state import EventStore
from magi.state import changes as CH
from magi.state import gates as GT
from magi.state.wakes import SAID, usage_worker
from magi.web.api import stream as S
from magi.web.api.reads import BUILDERS, FRAGMENTS
from magi.web.tabs import SUBTABS


def test_every_tab_sub_tab_and_fragment_reads_as_json(tmp_path):
    """Each read model has a JSON form: a model holding a type the encoder does not know fails here before the client
    meets it."""
    c, _root, _d = seeded_client(tmp_path, browser=True)
    for tab in BUILDERS:
        for sub in SUBTABS.get(tab, {None: None}):
            r = c.get(f"{ENG}/tabs/{tab}", params={"sub": sub} if sub else {})
            assert r.status_code == 200, (tab, sub, r.text[:300])
    for name in FRAGMENTS:
        r = c.get(f"{ENG}/frags/{name}")
        assert r.status_code == 200, (name, r.text[:300])
    for url in (ENG, f"{ENG}/actions", f"{ENG}/findings/F1", f"{ENG}/targets", f"{ENG}/targets/10.0.0.5",
                f"{ENG}/settings", f"{ENG}/docs/writeup.md", "/api/engagements", "/api/archive", "/api/inbox"):
        assert c.get(url).status_code == 200, url


def test_the_inbox_lists_each_pending_gate_with_its_engagement_and_whether_a_live_run_stops_for_it(tmp_path):
    c, _root, _d = seeded_client(tmp_path, browser=True)
    gates = c.get("/api/inbox").json()["gates"]
    assert [(g["engagement"]["type"], g["engagement"]["slug"], g["handler"], g["kind"], g["next_step"]) for g in gates] \
        == [("labs", "box1", "10.0.0.5", "state-change", "write marker")]
    assert gates[0]["holds_run"] is False                                   # no run is live: nothing is held
    assert gates[0]["ctx"]["objective"] == "map the surface"


def test_a_command_decides_through_the_registry_and_a_refusal_reads_as_the_command_s_status(tmp_path):
    c, _root, d = seeded_client(tmp_path, browser=True)
    r = c.post(f"{ENG}/commands/approve", json={"target": "10.0.0.5", "step": "write marker", "note": "go"})
    assert r.status_code == 200 and r.json()["ok"] is True
    admitted(d)                                                   # no run live: the next run's pass writes it
    assert [g["status"] for g in GT.of(EventStore(d).state)] == ["approved"]
    r = c.post(f"{ENG}/commands/approve", json={"target": "10.0.0.5"})
    assert r.status_code == 409 and r.json() == {"ok": False, "error": r.json()["error"]}
    assert r.json()["error"].startswith("refused:")
    assert c.post(f"{ENG}/commands/no-such-command", json={}).status_code == 404
    assert c.post("/api/commands/steer", json={}).status_code == 404                 # an engagement's command is no root one


@pytest.mark.parametrize("path", [f"{ENG}/commands/steer", "/api/commands/restore", f"{ENG}/console"])
@pytest.mark.parametrize("sent", ["{", "[1]", b"\xff"])
def test_a_body_that_is_no_json_object_is_a_400_wherever_a_command_is_posted(tmp_path, path, sent):
    c, _root, _d = seeded_client(tmp_path, browser=True)
    r = c.post(path, content=sent, headers={"Content-Type": "application/json"})
    assert (r.status_code, r.json()) == (400, {"detail": "a JSON object is expected"})


def test_the_page_stream_names_every_source_first_and_follows_one_engagement(tmp_path, monkeypatch):
    c, _root, d = seeded_client(tmp_path, browser=True)
    monkeypatch.setattr(S, "MAX_S", 0.0)                   # one sample, then the stream ends (the test client cannot hang up)
    assert S.changed({"ledger": "1", "run": "1:0:x"}, {"ledger": "2", "run": "1:0:x"}) == ["ledger"]
    assert S.changed({"a/b": "1", "c/d": "1"}, {"a/b": "1"}) == ["c/d"]                  # an engagement gone is a change

    def first(url: str) -> list[str]:
        with c.stream("GET", url) as r:
            assert r.headers["content-type"].startswith("text/event-stream")
            lines = r.iter_lines()
            assert next(lines) == "event: change"
            return json.loads(next(lines).removeprefix("data: "))["changed"]
    assert first("/api/stream") == ["labs/box1"]
    named = first("/api/stream?engagement=labs/box1")
    assert named[:3] == ["labs/box1", "ledger", "run"] and named[-1] == "tick" and {*named[3:-1]} == CH.names()
    assert not CH.names() & {"ledger", "run", "tick"} and not any("/" in name for name in CH.names())    # a client tells them apart
    # an answer that declares what it reads says what of the stream it is asked again on, one that does not says none
    for url in (*(f"tabs/{x}" for x in ("console", "targets", "findings", "activity?sub=events", *(f"intel?sub={k}" for k in SUBTABS["intel"]))),
                *(f"frags/{x}" for x in ("counts", "findings", "chain", "chain_nodes", "events", "notes", "lead", "dead_end", "host"))):
        reads = c.get(f"{ENG}/{url}").json()["reads"]
        assert reads and {*reads} <= {*named}, url
    assert {"run", "tick", "coverage", "lines"} <= {*c.get(f"{ENG}/tabs/console").json()["reads"]}
    assert "tick" not in c.get(f"{ENG}/tabs/findings").json()["reads"]
    for url in ("tabs/findings?sub=deliverables", "tabs/activity?sub=live", "frags/brief"):
        assert c.get(f"{ENG}/{url}").json()["reads"] is None, url
    assert c.get("/api/stream", params={"engagement": "labs/nope"}).status_code == 404
    assert c.get("/api/stream", params={"engagement": "../x"}).status_code == 404
    with sqlite3.connect(d / "magi.db") as conn:             # a ledger below the floor
        conn.execute("update meta set value = '1' where key = 'schema_version'")
    assert c.get("/api/stream", params={"engagement": "labs/box1"}).status_code == 409


@pytest.fixture
def pod(monkeypatch):
    """Set the pod status the header reads: pod("exited")."""
    record: dict = {}
    pod_status_is(monkeypatch, record)

    def set_status(status: str, **extra):
        record.clear()
        record.update({"container": "exegol-box1", "status": status, "mode": "wrapper", "network": "nat", **extra})
    return set_status


def _header(c) -> dict:
    return c.get(ENG).json()["status"]


@pytest.mark.parametrize(("status", "live", "primary"), [
    ("exited", False, "pod-up"), ("absent", False, "pod-up"),         # the run needs the pod: bring it up first
    ("running", False, "start"),                                      # idle with the pod running: Start
    ("exited", True, "stop")])                                        # a live coordinator: Stop leads, even with the pod down
def test_the_header_leads_with_pod_up_start_or_stop_by_the_pod_and_the_run(tmp_path, pod, status, live, primary):
    c, _root, d = seeded_client(tmp_path, browser=True, agent_factory=FakeAgent())
    pod(status)
    if live:
        live_heartbeat(d, status="running")
    h = _header(c)
    assert h["primary"]["a"]["slug"] == primary and h["primary"]["a"]["available"]
    if primary == "pod-up":
        assert h["primary"]["then"]["slug"] == "start" and not h["primary"]["then"]["available"]
        assert status in h["primary"]["then"]["reason"]                 # the registry's reason: the pod is not running
    if live:
        assert not h["a"]["start"]["available"] and not h["a"]["archive"]["available"]
        assert h["a"]["stop"]["max_confirm"] == "confirm"              # now / signal ask for a confirmation


def test_pod_up_and_remove_are_unavailable_while_the_host_agent_is_unreachable(tmp_path, pod):
    agent = FakeAgent()
    c, _root, _d = seeded_client(tmp_path, browser=True, agent_factory=agent)
    agent.down = True
    pod("absent")                                                      # creating a pod is the agent's job
    up = _header(c)["a"]["pod-up"]
    assert not up["available"] and "connection refused" in up["reason"]
    r = command(c, "pod-up")                      # the server agrees
    assert r.status_code == 409 and "connection refused" in r.json()["error"]
    pod("exited")                                                      # removing one too, and starting one with its side container
    a = _header(c)["a"]
    for slug in ("pod-remove", "pod-up"):
        assert not a[slug]["available"] and "connection refused" in a[slug]["reason"]
    agent.down = False                                                 # the next read sees the agent back
    assert _header(c)["a"]["pod-remove"]["available"]
    pod("absent")
    agent.token = ""                                                   # no token: the agent refuses every job
    up = _header(c)["a"]["pod-up"]
    assert not up["available"] and "MAGI_AGENT_TOKEN" in up["reason"]


def test_a_pod_up_the_host_agent_refuses_says_its_reason_and_leaves_the_pod_commands_available(tmp_path, pod):
    """The agent's 400 reaches the operator in the agent's words, never as an agent that is not there, and the next
    Pod up asks it again."""
    agent = FakeAgent(refuse="engagement.yaml: pod.ports: '1:1:1:1' is malformed")
    c, _root, d = seeded_client(tmp_path / "a b", browser=True, agent_factory=agent)
    pod("absent")
    r = command(c, "pod-up")
    said = r.json()["error"]
    assert r.status_code == 409 and "host agent refused: engagement.yaml: pod.ports: '1:1:1:1' is malformed" in said
    assert "unavailable" not in said and said.endswith(f"magi pod up -d '{host_path(d)}'")
    assert _header(c)["a"]["pod-up"]["available"]
    agent.refuse = None
    assert command(c, "pod-up").status_code == 200


def test_pod_up_and_remove_go_through_the_agent(tmp_path):
    agent = FakeAgent()
    calls = agent.calls
    dk = FakeDocker()
    c, _root, _d = seeded_client(tmp_path, browser=True, agent_factory=agent, docker_client=dk)

    def post(slug: str, **body) -> tuple[int, dict]:
        r = command(c, slug, **body)
        return r.status_code, r.json()
    status, out = post("pod-up")
    assert status == 200 and "j-up" in out["message"] and calls[-1][0] == "up"
    status, out = post("pod-remove", confirm="1")
    assert status == 409 and out["ok"] is False and len(calls) == 1                # nothing to remove yet
    dk.add("exegol-box1", status="running")
    assert post("pod-up")[0] == 409 and len(calls) == 1                            # the pod exists: Pod up is refused
    assert post("pod-remove")[0] == 428 and len(calls) == 1                        # a removal asks first
    status, out = post("pod-remove", confirm="1")
    assert status == 200 and "j-rm" in out["message"] and calls[-1][0] == "remove"
    assert post("pod-explode")[0] == 404


def test_the_webs_pod_down_holds_the_lock_and_its_forced_removal_relays_the_reason_to_the_host_agent(tmp_path, monkeypatch):
    """The lock refuses `/pod down` and `/pod remove` against a run that started after the availability check. The `!`
    forms take a reason, skip the lock and are audited with it."""
    from magi.commands import core
    from magi.coordinator.lock import CoordinatorLock
    agent, dk = FakeAgent(), FakeDocker()
    dk.add("exegol-box1", status="running")
    c, root, d = seeded_client(tmp_path, browser=True, agent_factory=agent, docker_client=dk)
    run, check = CoordinatorLock(d), core._check_confirm

    def a_run_starts(*a, **kw):                    # after availability, before the pod is touched
        check(*a, **kw)
        run.acquire()
    monkeypatch.setattr(core, "_check_confirm", a_run_starts)
    refusal = (f"a coordinator is running (pid {os.getpid()} on {socket.gethostname()}): stop it before taking the pod "
               "down (/stop), or give a reason: /pod down! <reason>")
    r = command(c, "pod-down")
    run.release()
    assert r.status_code == 409 and refusal in r.json()["error"]
    out = c.post(f"{ENG}/console", json={"text": "/pod down"}).json()
    run.release()
    assert not out["ok"] and refusal in out["message"]
    assert not any(e[0] == "stop" for e in dk.log)
    monkeypatch.setattr(core, "_check_confirm", check)
    reason = "the lab is reset at noon"
    with held_lock(d):
        r = command(c, "pod-remove", confirm="1")
        assert r.status_code == 409 and "/pod remove! <reason>" in r.json()["error"] and agent.calls == []
        r = command(c, "pod-remove!", reason=reason, confirm="1")
        assert r.status_code == 200 and agent.calls == [("remove", host_path(d), reason)], r.json()
        r = command(c, "pod-down!", reason=reason)                     # forced: no lock taken, past the live run
        assert r.status_code == 200 and ("stop", "exegol-box1") in dk.log, r.json()
    assert all(reason in audit_lines(root, f"cmd.{slug}")[-1]["detail"] for slug in ("pod-remove!", "pod-down!"))


def test_the_header_carries_the_host_agent_s_recent_pod_job(tmp_path, pod):
    root, d = seed_engagement(tmp_path)
    hd = host_path(d)
    jobs = [pod_job(hd, id="ab12", started=time.time() - 42, ended=None),
            pod_job(f"{hd}0", id="zz", started=time.time(), ended=None)]
    c = signed_in(root, agent_factory=FakeAgent(listed=jobs))
    pod("absent")
    job = _header(c)["job"]
    assert job["id"] == "ab12" and job["running"]                     # the engagement's own job, never another's
    jobs[0].update(running=False, code=1, ended=time.time(), output="wrapper: image missing")
    assert _header(c)["job"]["output"] == "wrapper: image missing"
    jobs[0]["ended"] = time.time() - 3600                              # an old job is not shown
    assert _header(c)["job"] is None


def test_the_header_counts_the_pending_gates_and_lists_the_scope_and_mode(tmp_path, pod):
    c, _root, _d = seeded_client(tmp_path, browser=True)
    pod("exited")
    h = _header(c)
    assert h["gates"] == 1 and h["scope_in"] == ["host:10.0.0.5"] and h["mode"] == "ctf"
    command(c, "scope-add", section="in", entry="10.0.0.9")
    assert "host:10.0.0.9" in _header(c)["scope_in"]


def test_the_header_breaks_the_spend_down_by_model_dearest_first_and_an_engagement_without_usage_has_none(tmp_path, pod):
    c, _root, d = seeded_client(tmp_path, browser=True)
    pod("exited")
    with EventStore(d) as s:
        s.runs.record_usage(worker_id="handler-1", role="handler", binding="sonnet", input_tokens=10, output_tokens=1,
                            cost_usd=3.0, cost_source="equivalent", served_model="anthropic/claude-sonnet-5-5-20260101")
        s.runs.record_usage(worker_id="rev-1", role="reviewer", binding="glm", input_tokens=10, output_tokens=1,
                            cost_usd=1.5, cost_source="reported", served_model="mistral/zai-glm-5-3")
        s.runs.record_usage(worker_id="handler-2", role="handler", binding="ds-flash", input_tokens=10, output_tokens=1,
                            cost_usd=0.05, cost_source="list")
    h = _header(c)
    assert [(e["binding"], e["model"], e["served"], e["calls"], e["cost"], e["basis"]) for e in h["by_model"]] == [
        ("sonnet", "anthropic/claude-sonnet-5-5", ["anthropic/claude-sonnet-5-5-20260101"], 1, 3.0, "equivalent"),
        ("glm", "mistral/zai-glm-5-3", [], 2, 1.5, "invoiced"),
        ("ds-flash", "opencode-go/deepseek-v4.1-flash", [], 1, 0.05, "list")]
    assert [(r["role"], r["calls"], r["cost"], r["basis"]) for r in h["by_model"][1]["roles"]] == [
        ("handler", 1, None, None), ("reviewer", 1, 1.5, "invoiced")]
    assert (h["cost"], h["console"]) == (4.55, 0)
    with EventStore(d) as s:                             # a turn that answers the operator: no part of what the ceiling holds
        s.runs.record_usage(worker_id=usage_worker(SAID), role="planner", binding="glm", input_tokens=10, output_tokens=1,
                            cost_usd=2.0, cost_source="reported")
        spent = s.runs.cost_usd()
    h = _header(c)
    assert (h["cost"], h["console"], sum(e["cost"] for e in h["by_model"])) == (spent, 2.0, 6.55) and spent == 4.55
    c.post("/api/commands/new", json={"work": "pentest", "owner": "client", "slug": "acme", "scope": "host 10.0.0.9"})
    assert c.get("/api/e/clients/acme").json()["status"]["by_model"] == []


def test_the_overview_targets_settings_and_header_reads_leave_the_ledger_file_unchanged(tmp_path, monkeypatch):
    """A read opens the ledger read-only: its bytes and mtime stay as they were."""
    c, _root, d = seeded_client(tmp_path, browser=True)
    pod_status_is(monkeypatch, {"status": "exited"})
    before = ledger_mark(d)
    for url in (ENG, f"{ENG}/tabs/console", f"{ENG}/targets", f"{ENG}/targets/10.0.0.5",
                f"{ENG}/frags/counts", f"{ENG}/frags/findings", f"{ENG}/settings",
                f"{ENG}/actions", "/api/inbox"):
        assert c.get(url).status_code == 200, url
        assert ledger_mark(d) == before, url
