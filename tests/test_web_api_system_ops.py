"""The host commands through the web, posted to the root command route and typed in an engagement's console: conform,
runners and their rest, the stack, the prune and the audit sweep, the checks each request passes, a lingering `magi
run` as live work, and the bounds on a Docker daemon or a host agent that never answers; then the audit trail's page
and what a root command needs."""
import json
import sys
import threading
import time

import pytest
import requests
from docker.errors import NotFound
from fixtures.agent import FakeAgent
from fixtures.audit import audit_lines, long_trail, trail_action
from fixtures.conform_core import ConformCore
from fixtures.fake_docker import (
    LINGERING_RUN,
    Client,
    FakeDocker,
    MagiCore,
    MemoryRunner,
    ProcessRunner,
    docker_from_env,
)
from fixtures.heartbeat import live_heartbeat
from fixtures.hung import hung_peer
from fixtures.raw_ledger import sessions_ledger
from fixtures.wait import until
from fixtures.web import (
    ENG,
    Containers,
    actions,
    answered_while_stuck,
    seed_engagement,
    seeded_client,
    signed_in,
    stub_runner_page,
)
from fixtures.web_system import RUNNER, _actions, host
from typer.testing import CliRunner

import docker
import magi.agent as A
import magi.commands.runs as R
from magi.cli.main import app
from magi.clock import utc_precise
from magi.commands import REGISTRY
from magi.commands import audit as AU
from magi.engagement import threads as TH
from magi.exec import dockerapi
from magi.runtime import health as BH
from magi.runtime import updates as U

FAKE_MAGI = ("import pathlib, sys, time\n"
             "print('argv:', ' '.join(sys.argv[1:]), flush=True)\n"
             "if '--ack' not in sys.argv:\n"                           # the conform job waits for its marker file
             "    while not pathlib.Path(sys.argv[0] + '.go').exists():\n"
             "        time.sleep(0.02)\n")


REASON = "baseline before the next box"


def _typed(c, line: str) -> dict:
    return c.post(f"{ENG}/console", json={"text": line, "thread": TH.PLANNER}).json()


def test_the_palette_offers_a_host_command_and_a_typed_one_runs_on_the_stack_and_is_kept_in_the_thread(tmp_path):
    """The line and its outcome, a refusal included, are kept in the thread and named by an audit line."""
    runner, agent = ProcessRunner(), FakeAgent()
    c, root, d = seeded_client(tmp_path, browser=True, agent_factory=agent, docker_client=Containers(make=lambda _name: runner))
    live_heartbeat(d, "stopped")
    offered = {slug: a for slug, a in actions(c).items() if a["host"]}
    assert set(offered) == {slug for slug, cmd in REGISTRY.items() if cmd.host}
    assert all(a["root"] and a["available"] for a in offered.values()), offered
    assert offered["runtime-restart"]["choices"] == {"runner": ["pi"]}

    said = _typed(c, "/runtime restart pi --yes")
    assert said["ok"] is True and runner.calls == ["restart"]
    live_heartbeat(d, "running")
    now = actions(c)
    assert not now["runtime-restart"]["available"] and "labs/box1" in now["runtime-restart"]["reason"]
    assert now["runtime-restart!"]["available"]
    refused = _typed(c, "/runtime restart pi --yes")
    assert refused["ok"] is False and "labs/box1" in refused["message"] and runner.calls == ["restart"]
    forced = f'/stack up! magi-web --reason="{REASON}" --yes'
    assert _typed(c, forced)["ok"] is True and agent.calls == [("compose", "up", ["magi-web"], True)]

    kept = [(r["role"], r["text"], r.get("ok")) for r in TH.records(d, TH.PLANNER)]
    assert kept[0::2] == [("command", line, None) for line in ("/runtime restart pi --yes",) * 2 + (forced,)]
    assert [(role, ok) for role, _text, ok in kept[1::2]] == [("result", True), ("result", False), ("result", True)]
    lines = [a for a in audit_lines(root) if a["path"] == f"{ENG}/console"]
    assert [(a["action"], a["outcome"]) for a in lines] == [("cmd.runtime-restart", "ok"), ("cmd.runtime-restart", "refused"),
                                                            ("cmd.stack-up!", "ok")]
    assert all(a["detail"].startswith("- [console] /") for a in lines) and REASON in lines[-1]["detail"]


def test_a_typed_command_that_left_a_part_undone_is_answered_and_kept_as_a_failure(tmp_path, monkeypatch):
    """The page answers ok and incomplete for the same install, and both audit lines read `ok`: the command ran."""
    stub_runner_page(monkeypatch, versions=[
        U.RunnerVersion("pi", RUNNER, "running", "1.1.0", "1.1.0", "1.2.0"),
        U.RunnerVersion("pi", RUNNER, "running", "3.4.2", "3.4.2", "3.5.0", component="pi-auth", title="extension")])
    monkeypatch.setattr(U, "update_component", lambda _client, _rcfg, comp, version: (comp == "pi", "npm says", version))
    monkeypatch.setattr(U, "record_pin", lambda hy, name, v: "synced")
    c, root, d = seeded_client(tmp_path, browser=True, docker_client=Containers(make=lambda _name: ProcessRunner()))
    live_heartbeat(d, "stopped")
    page = host(c, "runtime-update", all=True).json()
    said = _typed(c, "/runtime update --all --yes")
    assert (page["ok"], page["incomplete"]) == (True, True) and said["ok"] is False and said["message"] == page["message"]
    assert "pi/CLI 1.1.0 → 1.2.0" in said["message"] and "pi/extension 3.4.2 → 3.5.0 FAILED" in said["message"]
    _line, result = TH.records(d, TH.PLANNER)
    assert (result["role"], result["ok"], result["text"]) == ("result", False, said["message"])
    assert [a["outcome"] for a in audit_lines(root, "cmd.runtime-update")] == ["ok", "ok"]      # it ran


def test_conform_is_one_job_guarded_by_live_work_and_an_ack_runs_where_the_job_would(tmp_path, monkeypatch):
    monkeypatch.delenv("MAGI_RUN_CONTAINER", raising=False)             # no run container: the job is a child of the web
    fake = tmp_path / "magi.py"
    fake.write_text(FAKE_MAGI)
    monkeypatch.setattr(R, "magi_argv", lambda: [sys.executable, str(fake)])
    stub_runner_page(monkeypatch, health={"opus": "ok", "glm": "failed once"})
    c, root, d = seeded_client(tmp_path, browser=True, docker_client=Containers(make=lambda _name: ProcessRunner()))
    try:
        live_heartbeat(d, "running")
        out = c.get("/api/system/conform").json()
        assert (out["job"], out["tail"], out["running"]) == (None, "", False)
        r = host(c, "conform-start")
        assert r.status_code == 409 and "labs/box1" in r.json()["error"]
        assert c.get("/api/system/conform").json()["job"] is None       # refused: no job began
        r = host(c, "conform-start!", reason=REASON)
        assert r.status_code == 200 and r.json()["ok"] is True
        live_heartbeat(d, "stopped")
        assert until(lambda: "argv: runtime conform" in c.get("/api/system/conform").json()["tail"])
        out = c.get("/api/system/conform").json()
        assert out["running"] is True
        assert (out["job"]["cmd"], out["job"]["where"], out["job"]["running"], out["job"]["code"]) == (
            "magi runtime conform", "the web process", True, None)
        said = _typed(c, "/conform start")                               # one job at a time, the page's and the console's
        assert said["ok"] is False and "already running" in said["message"]
        assert host(c, "conform-ack", binding="glm").status_code == 409  # the ack replaces the record the job writes
    finally:
        (tmp_path / "magi.py.go").touch()                                # the job ends
    assert until(lambda: not c.get("/api/system/conform").json()["running"])
    done = c.get("/api/system/conform").json()
    assert done["job"]["code"] == 0 and done["job"]["running"] is False and done["job"]["error"] is None
    assert (root / ".conform.out").read_text().count("argv: runtime conform") == 1

    r = host(c, "conform-ack", binding="glm")
    assert r.status_code == 200 and r.json()["message"] == "argv: runtime conform --ack -b glm"
    assert host(c, "conform-ack", binding="--facet").status_code == 404          # a binding of the config only
    runs = [(a["action"], a["outcome"]) for a in audit_lines(root) if a["action"].startswith("cmd.conform")]
    assert runs == [("cmd.conform-start", "refused"), ("cmd.conform-start!", "ok"), ("cmd.conform-start", "refused"),
                    ("cmd.conform-ack", "refused"), ("cmd.conform-ack", "ok"), ("cmd.conform-ack", "refused")]


def test_the_end_of_a_pause_ends_the_one_named_while_a_run_is_live_and_refuses_a_name_that_does_not_rest(
        tmp_path, harness_yaml, monkeypatch):
    """One resting model's name begins another's, and ending the first keeps the second. No answer or audit line holds
    the provider's error."""
    kimi, longer = "opencode-go/kimi-k3.1", "opencode-go/kimi-k3.1-pro"
    until = utc_precise(time.time() + 3600)
    pi = MemoryRunner(files={BH.RUNNER_STATE: json.dumps({"cooling": {
        key: {"cause": "rate_limit", "until": until, "since": until, "note": "429 their text"}
        for key in ("mistral", kimi, longer)}}).encode()})
    client = Client({RUNNER: pi})
    c, root, d = seeded_client(tmp_path, browser=True, harness=harness_yaml, docker_client=client)
    live_heartbeat(d, "running")

    def resting() -> list[str]:
        return sorted(json.loads(pi.files[BH.RUNNER_STATE])["cooling"])

    offered = actions(c)["runtime-end-cooldown"]
    assert offered["available"]
    refused = host(c, "runtime-end-cooldown", what="anthropic")
    assert refused.status_code == 404 and "anthropic does not rest" in refused.json()["error"]
    assert resting() == ["mistral", kimi, longer]
    ended = host(c, "runtime-end-cooldown", what=kimi)
    assert ended.status_code == 200 and ended.json()["ok"] is True and resting() == ["mistral", longer]

    monkeypatch.setenv("MAGI_ENGAGEMENTS_ROOT", str(root))
    monkeypatch.setenv("MAGI_HARNESS_YAML", str(harness_yaml))
    docker_from_env(monkeypatch, client)
    said = CliRunner().invoke(app, ["runtime", "cooldowns", "--clear", "mistral", "--clear", "anthropic"])
    assert said.exit_code == 2 and "anthropic does not rest" in said.output and resting() == [longer]
    assert CliRunner().invoke(app, ["runtime", "cooldowns", "--all"]).exit_code == 0 and resting() == []
    docker_from_env(monkeypatch, Client({}))             # no runner's record reads: said, and no success
    unread = CliRunner().invoke(app, ["runtime", "cooldowns", "--all"])
    assert unread.exit_code == 2 and "could be read" in unread.output
    none = host(c, "runtime-end-cooldown", what=longer)
    assert none.status_code == 404 and "does not rest" in none.json()["error"]
    lines = audit_lines(root, "cmd.runtime-end-cooldown")
    assert [a["outcome"] for a in lines] == ["refused", "ok", "ok", "refused", "ok", "refused"]
    assert "their text" not in json.dumps([offered, refused.json(), ended.json(), lines])


def test_prune_shows_its_plan_and_deletes_only_after_confirmation_and_never_while_a_run_is_live(tmp_path, harness_yaml):
    pi = MemoryRunner()
    c, root, d = seeded_client(tmp_path, browser=True, harness=harness_yaml, docker_client=Client({RUNNER: pi}))
    sessions_ledger(root / "_archive" / "labs" / "old@2026",
                    [("handler-old", "handler", "glm", "99999999-8888-7777-6666-555555555555", "done", "x")])

    def session_file(worker: str, sid: str) -> str:
        return f"/home/runner/work/{worker}/sessions/2026-10-11T07-59-38-945Z_{sid}.jsonl"

    def answer(argv, _user):
        script = argv[2] if argv[0] == "sh" and len(argv) > 2 else None
        if script and script.startswith("find /home/runner/work "):
            rows = ([(20, session_file("handler-old", "99999999-8888-7777-6666-555555555555")),
                     (30, session_file("handler-gone", "11111111-2222-3333-4444-555555555555"))]
                    if "-mindepth 3" in script else [(50, "/home/runner/work/handler-1")])
            return 0, ("\n".join(f"{s} {p}" for s, p in rows) + "\n").encode()
        return None

    def removed():
        return [e for e in pi.execs if e[0][0] == "sh" and "rm -rf" in e[0][2]]

    pi.answer = answer
    plan = c.get("/api/system/prune").json()
    (row,) = plan["rows"]                                              # an archived-owned session, an orphan, a live worker dir
    assert (row["archived"], row["orphan"], row["total"]) == ({"count": 1, "bytes": 20}, {"count": 1, "bytes": 30},
                                                              {"count": 2, "bytes": 50})
    assert plan["total"] == {"count": 2, "bytes": 50, "runners": 1} and plan["live"] == []
    assert "99999999-8888-7777-6666-555555555555" not in str(plan)     # a session id never reaches the client

    r = c.post("/api/commands/runtime-prune", json={})
    assert r.status_code == 428 and r.json()["ok"] is False and removed() == []
    r = host(c, "runtime-prune")
    assert r.status_code == 200 and r.json()["ok"] is True and r.json()["message"].startswith("2 deleted\n")
    done = audit_lines(root, "cmd.runtime-prune")[-1]
    assert "2 deleted" in done["detail"] and done["outcome"] == "ok"
    assert any("99999999-8888-7777-6666-555555555555" in e[0][2] for e in removed())    # the archived session is deleted
    assert all("handler-1" not in e[0][2] for e in removed())                          # the live worker dir never is

    live_heartbeat(d, "running")                                       # a live run refuses it outright: there is no force
    before = len(pi.execs)
    r = host(c, "runtime-prune", reason=REASON)
    assert r.status_code == 409 and "labs/box1" in r.json()["error"]
    assert host(c, "runtime-prune!", reason=REASON).status_code == 404
    assert not [e for e in pi.execs[before:] if e[0][0] == "sh" and "rm -rf" in e[0][2]]
    assert audit_lines(root, "cmd.runtime-prune")[-1]["outcome"] == "refused"
    assert "labs/box1" in c.get("/api/system/prune").json()["live"][0]


def test_the_audit_sweep_needs_confirmation_and_is_one_audit_line_with_its_counts(tmp_path):
    c, root, _d = seeded_client(tmp_path, browser=True)
    AU.write(root, {"ts": "2026-10-09T00:00:01Z", "action": "cmd.steer", "detail": "x", "engagement": "labs/gone"})
    r = c.post("/api/commands/audit-sweep", json={})
    assert r.status_code == 428 and r.json()["ok"] is False
    assert audit_lines(root)[0]["engagement"] == "labs/gone"            # nothing moved or dropped
    r = host(c, "audit-sweep")
    assert r.status_code == 200 and r.json()["ok"] is True
    assert "labs/gone" not in [x["engagement"] for x in audit_lines(root)]
    asked, swept = audit_lines(root, "cmd.audit-sweep")
    assert (asked["outcome"], swept["outcome"], swept["engagement"]) == ("refused", "ok", None)
    assert "0 line(s) moved into their archives, 1 of removed" in swept["detail"]


def _audit_root(tmp_path):
    root, _d = seed_engagement(tmp_path)
    long_trail(root)
    return root


def test_the_audit_read_filters_and_pages_the_root_trail_newest_first(tmp_path):
    c = signed_in(_audit_root(tmp_path))
    out = c.get("/api/audit").json()
    assert (out["total"], out["pages"], out["page"], out["size"]) == (120, 3, 1, 50)
    assert _actions(out) == [trail_action(i) for i in range(119, 69, -1)]       # the newest 50, newest first; the torn line is skipped
    assert out["engagements"] == ["labs/box1", "labs/other"] and out["filtered"] is False and out["truncated"] is False
    assert out["outcomes"] == ["ok", "refused", "error", "open"] and out["no_engagement"] == "-"
    assert out["file"] == ".audit.jsonl" and out["archives"] == [] and out["filters"] == {
        "engagement": "", "action": "", "outcome": ""}
    assert out["rows"][0]["client"] == "127.0.0.1" and out["rows"][0]["detail"] == "d119"

    assert c.get("/api/audit", params={"page": "abc"}).json()["page"] == 1
    f = c.get("/api/audit", params={"engagement": "labs/box1", "action": "cmd.steer", "outcome": "refused"}).json()
    assert f["filtered"] is True and f["filters"] == {"engagement": "labs/box1", "action": "cmd.steer", "outcome": "refused"}
    names = {a["id"]: a["label"] for a in f["actions"]}                # the filter's list: every action, whatever is filtered
    assert (names["cmd.steer"], names["login0"]) == (REGISTRY["steer"].label, "login0") and f["total"] == 12
    none = c.get("/api/audit", params={"engagement": "-"}).json()
    assert none["total"] == 20 and len(none["rows"]) == 20 and all(r["engagement"] is None for r in none["rows"])


def test_the_audit_read_reads_an_archive_s_own_lines_only_through_the_archived_view_and_never_writes_them(tmp_path):
    c, root, d = seeded_client(tmp_path, browser=True)
    live_heartbeat(d, "stopped")
    AU.write(root, {"ts": "2026-10-09T00:00:01Z", "action": "cmd.steer", "detail": "box1", "engagement": "labs/box1"})
    AU.write(root, {"ts": "2026-10-09T00:00:02Z", "action": "login", "detail": "ok", "engagement": None})
    assert c.post("/api/e/labs/box1/commands/archive", json={"confirm": "yes"}).json()["ok"] is True
    (arc,) = (root / "_archive" / "labs").iterdir()
    name, own = f"labs/{arc.name}", (arc / AU.ENGAGEMENT_TRAIL).read_bytes()

    view = c.get("/api/audit", params={"engagement": name}).json()
    assert _actions(view) == ["cmd.steer"] and view["file"] == f"_archive/{name}/audit.jsonl" and name in view["archives"]
    whole = c.get("/api/audit").json()                                 # the root's view keeps the archive's own line
    assert _actions(whole) == ["cmd.archive", "login"] and "1 audit line(s) moved" in whole["rows"][0]["detail"]
    assert name in whole["archives"]
    r = c.post(f"/api/e/{name}/commands/note", json={"text": "x"})     # an archive resolves for read views only
    assert r.status_code == 404 and audit_lines(root)[-1]["path"] == f"/api/e/{name}/commands/note"
    assert _actions(c.get("/api/audit", params={"engagement": name}).json()) == ["cmd.steer"]
    assert (arc / AU.ENGAGEMENT_TRAIL).read_bytes() == own             # the archive's file stays as the move left it
    assert c.get("/api/audit", params={"engagement": "labs/box1@20200101T000000Z"}).status_code == 404
    assert c.get("/api/audit", params={"engagement": "../x@20200101T000000Z"}).status_code == 404


# ---------------------------------------------------------------- runners, the stack, conform and the audit trail
def test_a_magi_run_lingering_in_the_run_container_is_live_work_for_every_host_command(tmp_path, monkeypatch):
    """Its heartbeat says `stopped` and its lock is free, yet the process refuses the commands, which name its pid and
    age."""
    monkeypatch.setenv("MAGI_RUN_CONTAINER", "magi-core")
    core, rc, agent = MagiCore(FakeDocker(), [LINGERING_RUN]), ProcessRunner(), FakeAgent()
    monkeypatch.setattr(U, "update", lambda client, cfg, name, version, **kw: (True, "ok", "9.9.9"))
    monkeypatch.setattr(U, "record_pin", lambda hy, name, v: "synced")
    docker = Containers({"magi-core": core}, make=lambda _name: rc)
    c, _root, d = seeded_client(tmp_path, browser=True, docker_client=docker, agent_factory=agent)
    live_heartbeat(d, "stopped")
    run = ("labs/box1", "1973007", "2211s")                           # the lingering run: its engagement, host pid, age
    (live,) = c.get("/api/system").json()["live"]
    assert all(token in live for token in run)
    assert all(token in c.get("/api/system").json()["a"]["stack-up"]["reason"] for token in run)
    for slug, args in (("stack-up", {"services": ["magi-core"]}), ("stack-restart", {}), ("runtime-restart", {"runner": "pi"}),
                       ("runtime-update", {"target": "pi-auth"}), ("conform-start", {})):
        r = host(c, slug, **args)
        assert r.status_code == 409 and all(token in r.json()["error"] for token in run), slug
    assert agent.calls == [] and rc.calls == []
    core.procs = []                                                   # the process ended
    assert c.get("/api/system").json()["live"] == []
    assert host(c, "runtime-restart", runner="pi").status_code == 200
    assert host(c, "stack-restart").status_code == 200
    assert agent.calls == [("compose", "restart", [], False)] and rc.calls == ["restart"]


class SlowDocker(Containers):
    """Every `get` blocks until `release`, then raises NotFound; `entered` is set once a call is in."""

    def __init__(self, entered: threading.Event, release: threading.Event):
        super().__init__()
        self.entered, self.release = entered, release

    def get(self, name: str):
        self.entered.set()
        self.release.wait(10)
        raise NotFound(name)


@pytest.mark.parametrize(("method", "path", "body"), [("get", "/api/system/prune", None),
                                                      ("post", "/api/commands/runtime-restart!",
                                                       {"runner": "pi", "reason": REASON, "confirm": "yes"})])
def test_a_slow_docker_call_does_not_block_other_requests(tmp_path, method, path, body):
    """Docker-touching handlers run off the event loop."""
    entered, release = threading.Event(), threading.Event()
    c, _root, _d = seeded_client(tmp_path, browser=True, docker_client=SlowDocker(entered, release))
    request = (lambda: c.get(path).status_code) if body is None else (lambda: c.post(path, json=body).status_code)
    with c:
        stuck = answered_while_stuck(c, request, entered, release, other="/api/audit")
    assert stuck in (200, 409), (method, stuck)                         # the container is not there: Docker's answer


def test_a_docker_daemon_that_never_answers_is_an_error_within_the_bound(tmp_path, monkeypatch):
    """`dockerapi.CALL_TIMEOUT` bounds the web's own Docker client."""
    monkeypatch.setattr(dockerapi, "CALL_TIMEOUT", 0.5)
    with hung_peer() as port:
        monkeypatch.setattr(docker, "from_env", lambda **kw: docker.DockerClient(base_url=f"tcp://127.0.0.1:{port}", **kw))
        c, _root, _d = seeded_client(tmp_path, browser=True)
        with c:
            r = c.get("/api/system/prune")
    assert r.status_code == 200 and r.json()["rows"]
    assert all("Read timed out" in row["error"] for row in r.json()["rows"]), r.json()["rows"]


class _SilentCore(ConformCore):
    """magi-core reached through a client bounded by `timeout`: the ack stays silent past `dockerapi.CALL_TIMEOUT`, so
    a client that waits no longer than that bound gives up on it as docker-py does."""

    def __init__(self, timeout: float):
        super().__init__()
        self.timeout = timeout

    def exec_start(self, exec_id, detach=False, **kw):
        if exec_id in self.answers and self.timeout <= dockerapi.CALL_TIMEOUT:
            raise requests.exceptions.ReadTimeout(f"read timed out ({self.timeout} s)")
        return super().exec_start(exec_id, detach=detach, **kw)


class _MadeClient(Containers):
    """A client the web made itself (`docker.from_env`), which it closes at its shutdown."""

    def close(self) -> None:
        """Nothing to release."""


def test_a_runner_update_and_a_conform_ack_wait_past_the_bound_every_other_docker_call_keeps(tmp_path, monkeypatch):
    """Their execs are silent until they end, so they run over the long client (`dockerapi.LONG_CALL_TIMEOUT`)."""
    monkeypatch.setenv("MAGI_RUN_CONTAINER", "magi-core")
    stub_runner_page(monkeypatch, versions=[U.RunnerVersion("pi", RUNNER, "running", "1.1.0", "1.1.0", "1.2.0")])
    made: dict[float, _MadeClient] = {}

    def from_env(*, timeout):
        made[timeout] = _MadeClient({"magi-core": _SilentCore(timeout)}, make=lambda _name: ProcessRunner())
        return made[timeout]
    monkeypatch.setattr(docker, "from_env", from_env)
    over: list[object] = []
    monkeypatch.setattr(U, "update_component",
                        lambda client, rcfg, comp, version: (over.append(client), (True, "ok", version))[1])
    monkeypatch.setattr(U, "record_pin", lambda hy, name, v: "synced")
    c, _root, d = seeded_client(tmp_path, browser=True)
    live_heartbeat(d, "stopped")
    with c:
        r = host(c, "conform-ack", binding="glm")
        assert r.status_code == 200 and r.json()["ok"] is True
        r = host(c, "runtime-update", all=True)
    assert r.status_code == 200 and r.json()["ok"] is True
    assert sorted(made) == [dockerapi.CALL_TIMEOUT, dockerapi.LONG_CALL_TIMEOUT]
    assert over == [made[dockerapi.LONG_CALL_TIMEOUT]]


def test_a_host_agent_that_never_answers_is_an_error_within_the_bound(tmp_path, monkeypatch):
    """`agent.CALL_TIMEOUT` bounds the agent client."""
    monkeypatch.setattr(A, "CALL_TIMEOUT", 0.5)
    with hung_peer() as port:
        monkeypatch.setenv("MAGI_AGENT_URL", f"http://127.0.0.1:{port}")
        c, _root, _d = seeded_client(tmp_path, browser=True)
        with c:
            r = c.get("/api/system/agent/jobs")
    assert r.status_code == 200 and r.json()["jobs"] == [] and "timed out" in r.json()["error"], r.json()


def test_conform_runs_as_one_job_in_the_run_container_and_the_ack_runs_there_too(tmp_path, monkeypatch):
    """The job replaces the record an ack writes to, so the ack is refused while it runs."""
    monkeypatch.setenv("MAGI_RUN_CONTAINER", "magi-core")
    monkeypatch.setattr(R, "EXEC_POLL", 0.02)
    stub_runner_page(monkeypatch, health={"opus": "ok", "glm": "failed once", "ds-flash": "failed", "sonnet": "stale"})
    core = ConformCore()
    c, root, d = seeded_client(tmp_path, browser=True,
                               docker_client=Containers({"magi-core": core}, make=lambda _name: ProcessRunner()))
    live_heartbeat(d, "running")
    out = c.get("/api/system/conform").json()
    assert out["job"] is None and out["running"] is False
    r = host(c, "conform-start")
    assert r.status_code == 409 and "labs/box1" in r.json()["error"] and core.execs == []

    r = host(c, "conform-start!", reason=REASON)
    assert r.status_code == 200 and core.execs == [["magi", "runtime", "conform"]]
    r = host(c, "conform-start!", reason="again")
    assert r.status_code == 409 and "already running" in r.json()["error"] and len(core.execs) == 1
    assert until(lambda: "opus: open ok" in c.get("/api/system/conform").json()["tail"], 5)
    out = c.get("/api/system/conform").json()
    assert out["running"] is True and out["job"]["cmd"] == "magi runtime conform" and out["job"]["running"] is True
    assert out["job"]["where"] == "magi-core"
    r = host(c, "conform-ack", binding="glm")
    assert r.status_code == 409 and "running" in r.json()["error"] and len(core.execs) == 1     # the run replaces the record

    core.release.set()
    assert until(lambda: not c.get("/api/system/conform").json()["running"], 5)
    done = c.get("/api/system/conform").json()
    assert done["job"]["code"] == 0 and done["job"]["error"] is None and "conform finished: 7 binding(s)" in done["tail"]
    assert (root / ".conform.out").read_text().count("conform finished") == 1
    runs = [a for a in audit_lines(root) if a["action"].startswith("cmd.conform-start")]
    assert [(a["action"], a["outcome"]) for a in runs] == [("cmd.conform-start", "refused"), ("cmd.conform-start!", "ok"),
                                                            ("cmd.conform-start!", "refused")]
    assert "labs/box1" in runs[0]["detail"] and REASON in runs[1]["detail"]

    bindings = {b["name"]: b["conform"] for b in c.get("/api/system/runners").json()["bindings"]}
    assert [n for n, v in bindings.items() if v.startswith("failed")] == ["ds-flash", "glm"]     # the rows an ack is offered on
    r = host(c, "conform-ack", binding="glm")
    assert r.status_code == 200 and r.json()["message"] == "glm: failed conform acknowledged"
    assert core.execs[-1] == ["magi", "runtime", "conform", "--ack", "-b", "glm"] and len(core.execs) == 2
    assert host(c, "conform-ack", binding="--facet").status_code == 404 and len(core.execs) == 2
    (acked,) = [a for a in audit_lines(root, "cmd.conform-ack") if a["outcome"] == "ok"]
    assert "glm" in acked["detail"]

    live_heartbeat(d, "stopped")
    assert host(c, "conform-start").status_code == 200                                            # the next job may start
    assert core.execs[-1] == ["magi", "runtime", "conform"] and len(core.execs) == 3


def test_an_audit_line_older_than_the_engagement_field_is_filed_under_the_engagement_its_detail_names(tmp_path):
    c, root, _d = seeded_client(tmp_path, browser=True)
    AU.write(root, {"ts": "2026-10-08T21:50:22Z", "action": "coordinator.start", "detail": "labs/lab-vega mode=run"})
    AU.write(root, {"ts": "2026-10-08T21:51:00Z", "action": "steer", "detail": "10.129.114.85/24: look"})
    AU.write(root, {"ts": "2026-10-08T21:52:00Z", "action": "login", "detail": "ok", "engagement": None})
    named = c.get("/api/audit", params={"engagement": "labs/lab-vega"}).json()
    assert _actions(named) == ["coordinator.start"] and named["engagements"] == ["labs/lab-vega"]
    assert _actions(c.get("/api/audit", params={"engagement": "-"}).json()) == ["login", "steer"]
    assert "labs/lab-vega" in c.get("/api/audit").json()["engagements"]
