"""The operator CLI minimum: root commands, state, gate decisions, scope rules, the web's token, engagement selection,
usage and retention. Every engagement lives in tmp_path; no Docker and no model."""

import logging

import click
import pytest
from fixtures.coordinator import FakeRuntime, admitted, open_gate
from fixtures.engyaml import doc_of, edit_doc
from fixtures.heartbeat import live_heartbeat, worker_status
from fixtures.ledger_seed import mk, on_a_line, seed, spawn
from fixtures.perms import read_only_copy
from fixtures.raw_ledger import below_the_floor
from fixtures.web import ledger_mark, seed_engagement
from typer.testing import CliRunner

from magi.cli.main import app
from magi.engagement.loader import load_engagement
from magi.runtime import worker_run
from magi.runtime.ending import Limiter, limiter_tag
from magi.state import EventStore
from magi.state.wakes import SAID, usage_worker

runner = CliRunner()


@pytest.fixture(autouse=True)
def _logging_left_as_found():
    """The root logger and uvicorn's as they were before the test (`magi web` routes them to its JSON handler:
    `web/logs.configure`)."""
    loggers = [logging.getLogger(n) for n in ("", "uvicorn", "uvicorn.error", "uvicorn.access")]
    saved = [(lg.handlers[:], lg.level, lg.propagate) for lg in loggers]
    yield
    for lg, (handlers, level, propagate) in zip(loggers, saved, strict=True):
        lg.handlers[:] = handlers
        lg.setLevel(level)
        lg.propagate = propagate


ROOT_COMMANDS = ["run", "agent", "web", "status", "gates", "ls",
                 "start", "stop", "cancel", "finish", "finish-withdraw", "steer", "steer!", "handback", "budget", "retire", "hold", "reopen",
                 "close",
                 "open-surface",
                 "defer", "deadend", "met", "prioritise", "prioritise-clear",
                 "approve", "deny", "answer", "note", "order", "order-withdraw", "stage", "stage-clear", "picture-reset", "picture-render", "set", "reset",
                 "new", "archive", "delete", "restore", "delete-archived",
                 "state", "engagement", "pod", "runtime", "scope", "cred", "cleanup", "goal", "finding", "findings", "report",
                 "inventory", "lead", "facet", "gateway", "eval",
                 "config",
                 "audit", "conform", "stack", "wrapper"]


def test_help_lists_the_root_commands():
    """main.py registers the root commands, then the operator command registry; a split or rename must not lose
    one."""
    res = runner.invoke(app, ["--help"])
    assert res.exit_code == 0
    names, in_cmds = [], False
    for ln in click.unstyle(res.output).splitlines():      # typer colours its help under a CI's variables
        if "Commands" in ln:
            in_cmds = True
            continue
        if in_cmds and ln.startswith("╰"):
            break
        if in_cmds and ln.startswith("│"):
            body = ln[1:].rstrip()
            if body.strip() and not body.startswith("   "):        # first line of a command row: name in the left column
                names.append(body.split()[0])
    assert set(names) == set(ROOT_COMMANDS) and len(names) == len(ROOT_COMMANDS), names


def _engagement(tmp_path, name="cli"):
    d = tmp_path / name
    d.mkdir()
    s = mk(d, mode="supervised", slug=name, container="")
    seed(s, "10.0.0.5")
    s.apply({"kind": "journal", "category": "operator", "text": "from the cli"})
    s.close()
    return d


def test_state_verify_round_trip_exit_codes(tmp_path):
    d = _engagement(tmp_path)
    res = runner.invoke(app, ["state", "verify", "--dir", str(d)])
    assert res.exit_code == 0, res.output

    res = runner.invoke(app, ["state", "verify", "--dir", str(tmp_path / "empty")])
    assert res.exit_code == 2 and "magi.db" in res.output


def test_state_transcripts_lists_the_exec_calls_and_no_issued_proof_marker(tmp_path):
    d = _engagement(tmp_path)
    with EventStore(d) as s:
        s.runs.record_transcript(ts=0, worker_id="w", tool="exec", summary="id", path="/workspace/jobs/j1.out",
                                 exit_code=0, duration_ms=1)
        marker = s.runs.issue_marker("w")
    res = runner.invoke(app, ["state", "transcripts", "--dir", str(d)])
    assert res.exit_code == 0, res.output
    assert len(res.output.splitlines()) == 1 and "/workspace/jobs/j1.out" in res.output and marker not in res.output


def test_state_export_writes_where_it_is_told_and_says_so_where_there_is_no_such_directory(tmp_path):
    _root, d = seed_engagement(tmp_path)
    (tmp_path / "out").mkdir()
    res = runner.invoke(app, ["state", "export", "-d", str(d), "--out", str(tmp_path / "out")])
    assert res.exit_code == 0 and sorted(p.name for p in (tmp_path / "out").iterdir()) == ["map.json", "state.json"], res.output
    res = runner.invoke(app, ["state", "export", "-d", str(d), "--out", str(tmp_path / "none")])
    assert res.exit_code == 2 and res.stderr.startswith(f"magi: no directory {tmp_path / 'none'}") and res.stderr.count("\n") == 1
    assert not (tmp_path / "none").exists()


@pytest.mark.parametrize("schema", [False, True], ids=["event", "schema"])
@pytest.mark.parametrize("argv, code", [(("state", "verify"), 1), (("state", "rebuild"), 1), (("run",), 2)],
                         ids=lambda x: "-".join(x) if isinstance(x, tuple) else None)
def test_a_command_on_a_ledger_below_the_floor_ends_on_the_one_line_that_says_so(tmp_path, monkeypatch, argv, code, schema):
    """What the ledger holds, the floors and which MAGI opens it: checking it, rebuilding it and starting a run on it
    leave it as it was."""
    monkeypatch.setattr(worker_run, "default_runtime", lambda: FakeRuntime(lambda role, call: {}))
    _root, d = seed_engagement(tmp_path)
    said = below_the_floor(d, schema=schema)
    was = ledger_mark(d)
    res = runner.invoke(app, [*argv, "--dir", str(d)])
    assert res.exit_code == code and isinstance(res.exception, SystemExit), res.exception
    [line] = res.output.splitlines()
    assert line.startswith("magi: ") and line.endswith(said), line
    assert ledger_mark(d) == was


def test_gate_approve_and_deny_record_operator_decisions(tmp_path):
    d = _engagement(tmp_path)
    spawn(EventStore(d), "10.0.0.5")
    open_gate(d, "10.0.0.5", "noise", "sweep")

    res = runner.invoke(app, ["approve", "10.0.0.5", "--step", "sweep", "--dir", str(d)])
    assert res.exit_code == 0 and "recorded" in res.output, res.output
    assert EventStore(d).log.events(0, ["gate.decide"]) == []                     # no run live: the next run's pass
    admitted(d)
    ev = EventStore(d).log.events(0, ["gate.decide"])[-1]
    assert ev["actor"] == "operator" and ev["status"] == "approved"

    open_gate(d, "10.0.0.5", "noise", "louder")
    res = runner.invoke(app, ["deny", "10.0.0.5", "--dir", str(d)])
    assert res.exit_code == 0 and "recorded" in res.output, res.output
    admitted(d)
    ev = EventStore(d).log.events(0, ["gate.decide"])[-1]
    assert ev["actor"] == "operator" and ev["status"] == "denied"

    res = runner.invoke(app, ["deny", "nope", "--dir", str(d)])
    assert res.exit_code == 2 and "REFUSED" in res.output


def test_scope_rule_and_list_round_trip(tmp_path):
    d = _engagement(tmp_path)
    res = runner.invoke(app, ["scope", "rule", "allow", "api.other.example", "program FAQ", "--dir", str(d)])
    assert res.exit_code == 0, res.output
    res = runner.invoke(app, ["scope", "rule", "deny", "*.evil.example", "--dir", str(d)])
    assert res.exit_code == 0, res.output
    res = runner.invoke(app, ["scope", "list", "--dir", str(d)])
    assert res.exit_code == 0
    rules = {r["host"]: r["action"] for r in EventStore(d).state["scope_rules"]}
    assert rules == {"api.other.example": "allow", "*.evil.example": "deny"}
    assert all(on_a_line(res.output, host, action) for host, action in rules.items())
    assert "FAQ" in res.output

    res = runner.invoke(app, ["scope", "rule", "maybe", "x", "--dir", str(d)])
    assert res.exit_code == 2


def test_web_without_a_token_refuses_to_start(tmp_path, monkeypatch):
    """`magi web` exits non-zero before uvicorn is ever called when MAGI_WEB_TOKEN is unset."""
    import uvicorn

    monkeypatch.delenv("MAGI_WEB_TOKEN", raising=False)
    monkeypatch.delenv("MAGI_HARNESS_YAML", raising=False)
    calls = []
    monkeypatch.setattr(uvicorn, "run", lambda *a, **k: calls.append((a, k)))
    res = runner.invoke(app, ["web", "--root", str(tmp_path), "--harness", str(tmp_path / "harness.yaml")])
    assert res.exit_code != 0
    assert isinstance(res.exception, SystemExit)
    assert calls == [], "uvicorn.run must not be reached without a token"

    monkeypatch.setenv("MAGI_WEB_TOKEN", "t0k")
    res = runner.invoke(app, ["web", "--root", str(tmp_path), "--harness", str(tmp_path / "harness.yaml")])
    assert res.exit_code == 0 and len(calls) == 1, "with a token the server starts"


def test_agent_without_a_token_refuses_to_start(monkeypatch):
    """`magi agent` exits before binding anything when neither --token nor MAGI_AGENT_TOKEN is given."""
    monkeypatch.delenv("MAGI_AGENT_TOKEN", raising=False)
    started = []
    monkeypatch.setattr("docker.from_env", lambda *a, **k: started.append("docker"))
    monkeypatch.setattr("magi.agent.unix_listener", lambda *a, **k: started.append("socket"))
    res = runner.invoke(app, ["agent"])
    assert res.exit_code != 0 and isinstance(res.exception, SystemExit)
    assert started == [], "no docker client and no socket before the token is known"


def test_web_refuses_a_foreign_root_without_a_pinned_config(tmp_path, monkeypatch):
    """A non-default --root must not silently share the repo's live harness.yaml: without --harness or
    MAGI_HARNESS_YAML the command refuses; the startup banner names root and harness."""
    import uvicorn

    calls = []
    monkeypatch.setattr(uvicorn, "run", lambda *a, **k: calls.append((a, k)))
    monkeypatch.setenv("MAGI_WEB_TOKEN", "t0k")
    monkeypatch.delenv("MAGI_HARNESS_YAML", raising=False)
    res = runner.invoke(app, ["web", "--root", str(tmp_path / "elsewhere")])
    assert res.exit_code != 0 and isinstance(res.exception, SystemExit)
    assert "harness" in res.output and calls == []

    # MAGI_HARNESS_YAML pins the config: starts, and the banner shows both paths
    pinned = tmp_path / "pinned.yaml"
    pinned.write_text("version: 1\n")
    monkeypatch.setenv("MAGI_HARNESS_YAML", str(pinned))
    res = runner.invoke(app, ["web", "--root", str(tmp_path / "elsewhere")])
    assert res.exit_code == 0 and len(calls) == 1
    assert str((tmp_path / "elsewhere").resolve()) in res.output and str(pinned.resolve()) in res.output

    # --harness pins the config too
    monkeypatch.delenv("MAGI_HARNESS_YAML", raising=False)
    res = runner.invoke(app, ["web", "--root", str(tmp_path / "elsewhere"), "--harness", str(pinned)])
    assert res.exit_code == 0 and len(calls) == 2

    # the repo's own engagements root still starts without a pin
    from magi.web.app import _default_root
    res = runner.invoke(app, ["web", "--root", str(_default_root())])
    assert res.exit_code == 0 and len(calls) == 3


def test_new_with_a_bare_name_scopes_that_host(tmp_path):
    root = tmp_path / "engagements"
    res = runner.invoke(app, ["new", "box1", "--work", "flag-hunt", "--owner", "lab", "--root", str(root), "--scope", "app.example.com", "--scope", "10.0.0.0/24"])
    assert res.exit_code == 0, res.output
    doc = doc_of(root / "labs" / "box1")
    assert doc["scope"]["in"] == [{"kind": "host", "value": "app.example.com"},
                                  {"kind": "cidr", "value": "10.0.0.0/24"}]


def test_new_takes_a_kind_of_work_and_a_target_owner_and_no_other_word(tmp_path):
    """`magi new <slug> --work --owner`: both are required and named, a pair the owner's modes do not allow is refused
    before anything is created, and the mode left out is the owner's."""
    root = tmp_path / "engagements"
    new = ["new", "x", "--root", str(root)]
    for pair, says in ((["--work", "pentest"], "--owner"), (["--owner", "lab"], "--work"),
                       (["--work", "homelab", "--owner", "lab"], "work: Input should be 'flag-hunt'"),
                       (["--work", "pentest", "--owner", "homelab"], "owner: Input should be 'client'"),
                       (["--work", "flag-hunt", "--owner", "own", "--mode", "ctf"], "ctf")):
        res = runner.invoke(app, [*new, *pair])
        assert res.exit_code != 0 and says in res.output, res.output
    assert not root.exists() or not [d for d in root.glob("*/*") if d.name == "x"]
    assert runner.invoke(app, [*new, "--work", "flag-hunt", "--owner", "own"]).exit_code == 0
    eng = load_engagement(root / "own" / "x")
    assert (eng.work, eng.owner, eng.mode) == ("flag-hunt", "own", "supervised")


def test_new_platform_and_ineligible_set_a_bug_bountys_settings_and_are_refused_on_other_work(tmp_path):
    """They are recorded as `setting.set` changes of `deliverable.platform` and `roe.ineligible`."""
    root = tmp_path / "engagements"
    new = ["new", "--root", str(root)]
    res = runner.invoke(app, [*new, "box1", "--work", "flag-hunt", "--owner", "lab", "--platform", "hackerone"])
    assert res.exit_code != 0 and "--platform" in res.output
    res = runner.invoke(app, [*new, "prog", "--work", "bug-bounty", "--owner", "program", "--platform", "intigriti"])
    assert res.exit_code != 0 and "platform" in res.output
    assert not (root / "labs" / "box1").exists() and not (root / "programs" / "prog").exists()
    res = runner.invoke(app, [*new, "box1", "--work", "flag-hunt", "--owner", "lab", "--ineligible", "self-XSS"])
    assert res.exit_code != 0 and "--ineligible" in res.output
    res = runner.invoke(app, [*new, "prog", "--work", "bug-bounty", "--owner", "program", "--platform", "hackerone", "--scope", "host 10.0.0.9",
                              "--ineligible", "self-XSS", "--ineligible", "missing security headers"])
    assert res.exit_code == 0, res.output
    d = root / "programs" / "prog"
    assert doc_of(d)["deliverable"] == {"platform": "hackerone"}
    assert doc_of(d)["roe"]["ineligible"] == ["self-XSS", "missing security headers"]
    assert [(e["value"], e["origin"]) for e in EventStore(d).log.events() if e["kind"] == "setting.set"
            and e["key"] == "deliverable.platform"] == [("hackerone", "engagement")]
    res = runner.invoke(app, ["config", "show", "-d", str(d)])
    assert res.exit_code == 0 and on_a_line(res.output, "deliverable.platform", "engagement", '"hackerone"'), res.output


# ---------------------------------------------------------------- engagement selection, ls / archive / restore

def _root(tmp_path, monkeypatch):
    root = tmp_path / "engagements"
    res = runner.invoke(app, ["new", "box1", "--work", "flag-hunt", "--owner", "lab", "--root", str(root), "--mode", "supervised", "--scope", "host 10.0.0.5"])
    assert res.exit_code == 0, res.output
    monkeypatch.setenv("MAGI_ENGAGEMENTS_ROOT", str(root))
    monkeypatch.delenv("MAGI_ENGAGEMENT_DIR", raising=False)
    monkeypatch.chdir(tmp_path)                                  # `.` holds no ledger: only --eng/env can select
    return root, root / "labs" / "box1"


def test_every_root_level_command_honours_the_engagements_root_variable(tmp_path, monkeypatch):
    """With $MAGI_ENGAGEMENTS_ROOT set and no --root, `new` creates under it and `ls`, `runtime live`, `runtime
    prune-plan` and `web` read it: nothing falls back to ./engagements."""

    import uvicorn
    from fixtures.fake_docker import FakeDocker, docker_from_env

    import docker
    root = tmp_path / "elsewhere"
    monkeypatch.setenv("MAGI_ENGAGEMENTS_ROOT", str(root))
    monkeypatch.delenv("MAGI_ENGAGEMENT_DIR", raising=False)
    monkeypatch.chdir(tmp_path)
    res = runner.invoke(app, ["new", "box1", "--work", "flag-hunt", "--owner", "lab", "--scope", "host 10.0.0.5"])
    d = root / "labs" / "box1"
    assert res.exit_code == 0 and (d / "magi.db").exists() and not (tmp_path / "engagements").exists(), res.output
    assert runner.invoke(app, ["ls"]).output.split()[0] == "labs/box1"
    live_heartbeat(d, "running")
    docker_from_env(monkeypatch, FakeDocker())                          # no magi-core: no magi process to list
    assert runner.invoke(app, ["runtime", "live"]).output.split() == ["labs/box1"]

    def no_docker(**_kw):
        raise RuntimeError("no docker in this test")
    monkeypatch.setattr(docker, "from_env", no_docker)
    res = runner.invoke(app, ["runtime", "prune-plan"])
    assert res.exit_code == 2 and "no docker in this test" in res.output

    monkeypatch.setattr(uvicorn, "run", lambda *a, **k: None)
    monkeypatch.setenv("MAGI_WEB_TOKEN", "t0k")
    pinned = tmp_path / "pinned.yaml"
    pinned.write_text("version: 1\n")
    monkeypatch.setenv("MAGI_HARNESS_YAML", str(pinned))
    res = runner.invoke(app, ["web"])
    assert res.exit_code == 0 and str(root.resolve()) in res.output, res.output


def test_eng_and_env_select_the_engagement_for_every_dir_command(tmp_path, monkeypatch):
    _root_dir, d = _root(tmp_path, monkeypatch)
    for args in (["status"], ["gates"], ["state", "view", "brief"], ["state", "verify"], ["scope", "list"],
                 ["engagement", "validate"], ["state", "usage"]):
        assert runner.invoke(app, args).exit_code == 2, args               # nothing selected: cwd has no ledger
        res = runner.invoke(app, [*args, "--eng", "labs/box1"])
        assert res.exit_code == 0, (args, res.output)
    res = runner.invoke(app, ["scope", "rule", "allow", "mirror.example.org", "-e", "lab/box1"])   # profile type works too
    assert res.exit_code == 0, res.output
    assert [r["host"] for r in EventStore(d).state["scope_rules"]] == ["mirror.example.org"]
    monkeypatch.setenv("MAGI_ENGAGEMENT_DIR", str(d))
    res = runner.invoke(app, ["steer", "10.0.0.5", "look at 8080"])
    assert res.exit_code == 0, res.output
    assert runner.invoke(app, ["gates"]).exit_code == 0
    res = runner.invoke(app, ["gates", "--eng", "labs/box1", "-d", str(d)])
    assert res.exit_code == 2 and "--dir" in res.output and "--eng" in res.output
    for bad in ("labs", "../labs/box1", "labs/nope"):
        assert runner.invoke(app, ["status", "--eng", bad]).exit_code == 2, bad


def test_cli_read_commands_open_the_ledger_read_only(tmp_path):
    """`status`, `gates`, `scope list`, `state invariants`, `state account` and `eval report` leave the ledger file as
    it was and run against an engagement whose files and directory are read-only."""
    _root_dir, d = seed_engagement(tmp_path)
    reads = (["status"], ["gates"], ["scope", "list"], ["state", "invariants"], ["state", "account"])

    before = ledger_mark(d)
    for args in (*[[*a, "-d", str(d)] for a in reads], ["eval", "report", str(d)]):
        res = runner.invoke(app, args)
        assert res.exit_code == 0 and ledger_mark(d) == before, (args, res.output)
    with read_only_copy(d) as ro:
        for args in (*[[*a, "-d", str(ro)] for a in reads], ["eval", "report", str(ro)]):
            res = runner.invoke(app, args)
            assert res.exit_code == 0 and "readonly" not in res.output, (args, res.output, res.exception)
        gates = runner.invoke(app, ["gates", "-d", str(ro)]).output
        assert on_a_line(gates, "pending", "state-change", "10.0.0.5")


def test_the_cost_line_reads_the_ceiling_in_force_not_the_ledger_row(tmp_path, monkeypatch):
    """engagement.yaml alone sets the ceiling. The spend held against it is the run's, without the turn that answered
    the operator."""
    _root_dir, d = _root(tmp_path, monkeypatch)
    EventStore(d).runs.record_usage(worker_id="w1", role="handler", binding="glm", input_tokens=10, output_tokens=5, cost_usd=1.0)
    EventStore(d).runs.record_usage(worker_id=usage_worker(SAID), role="planner", binding="glm", input_tokens=10, output_tokens=5,
                                    cost_usd=2.0)
    for binding in ("glm", "opus"):
        EventStore(d).runs.record_usage(worker_id="w1", role="handler", binding=binding, input_tokens=10, output_tokens=5)
    with edit_doc(d) as doc:
        doc["budgets"] = {"max_cost_usd": 7.5}
    assert EventStore(d).state["control"]["max_cost_usd"] == 0
    for args in (["status"], ["state", "usage"]):
        res = runner.invoke(app, [*args, "--eng", "labs/box1"])
        assert res.exit_code == 0 and "COST $1.00 / ceiling $7.50" in res.output, (args, res.output)
        assert "2 call(s) without a cost figure" in res.output


def test_state_usage_shows_the_token_decomposition(tmp_path, monkeypatch):
    _root_dir, d = _root(tmp_path, monkeypatch)
    EventStore(d).runs.record_usage(worker_id="w1", role="handler", binding="glm", input_tokens=1000, output_tokens=40,
                                    cache_read_tokens=600, cache_write_tokens=100, thought_tokens=7, cost_usd=1.0)
    res = runner.invoke(app, ["state", "usage", "--eng", "labs/box1"])
    assert res.exit_code == 0, res.output
    assert res.output.splitlines()[1].split()[1:8] == ["1", "1", "300", "600", "100", "40", "7"]


def test_state_metrics_holds_the_model_calls_against_the_retire_lines_in_force(tmp_path, monkeypatch):
    """`magi state metrics` prints the run metrics as JSON, a role's model calls counted against the retire line of
    its binding as harness.yaml sets it: the handler's 150 K on mistral-large."""
    import json
    _root_dir, d = _root(tmp_path, monkeypatch)
    for sent in (40_000, 160_000):
        EventStore(d).runs.record_usage(worker_id="w1", role="handler", binding="mistral-large", session_id="s1",
                                        input_tokens=sent, output_tokens=10, tokens_scope="request")
    res = runner.invoke(app, ["state", "metrics", "--eng", "labs/box1"])
    assert res.exit_code == 0, res.output
    handler = json.loads(res.output)["roles"]["handler"]
    assert (handler["calls"], handler["opening_share"], handler["calls_over_line"], handler["tokens_over_line"]) == (
        2, 0.4, 1, 160_000)


def test_status_prints_the_live_workers_like_the_console(tmp_path, monkeypatch):
    """`magi status` opens with what the planner last told of the run, and prints the heartbeat's worker_status as the
    console's `/status` does; nothing once the coordinator is gone."""
    from magi.engagement.layout import coordinator_status, worker_lines
    _root_dir, d = _root(tmp_path, monkeypatch)
    ws = {"handler:10.0.0.5": worker_status(tool_calls=12, turn_age_s=30.0, turn_no=2)}
    live_heartbeat(d, "running", worker_status=ws)
    with EventStore(d) as s:
        s.apply({"kind": "picture.set", "text": "the export first", "started_at": 1,
                 "status": {"where": "2 of 5 accounts are ours", "next": "The order export"}}, actor="planner")
    res = runner.invoke(app, ["status", "--eng", "labs/box1"])
    (line,) = worker_lines(coordinator_status(d))
    assert res.exit_code == 0 and line in res.output, res.output
    assert "2 of 5 accounts are ours" in res.output.splitlines()[0] and "next: The order export" in res.output
    assert "handler:10.0.0.5" in line and "12/150" in line
    live_heartbeat(d, "stopped", worker_status=ws)
    assert line not in runner.invoke(app, ["status", "--eng", "labs/box1"]).output


def test_status_names_the_limit_that_ended_a_session(tmp_path, monkeypatch):
    _root_dir, d = _root(tmp_path, monkeypatch)
    with EventStore(d) as s:
        s.runs.upsert_session(worker_id="handler-a", role="handler", binding="glm", session_id="s1", status="retired",
                              scope_item="10.0.0.5", limiter=Limiter.STALL)
        s.runs.upsert_session(worker_id="reviewer-b", role="reviewer", binding="opus", session_id="s2", status="interrupted",
                              scope_item=None, limiter=Limiter.OPERATOR)
    out = runner.invoke(app, ["status", "--eng", "labs/box1"]).output
    assert limiter_tag(Limiter.STALL) in out and limiter_tag(Limiter.OPERATOR) in out, out


def test_ls_archive_restore_on_an_engagements_root(tmp_path, monkeypatch):
    from fixtures.fake_docker import FakeDocker, docker_from_env

    from magi.runtime import prune
    _root_dir, d = _root(tmp_path, monkeypatch)
    res = runner.invoke(app, ["ls"])
    assert res.exit_code == 0 and res.output.split()[:4] == ["labs/box1", "flag-hunt", "lab", "supervised"], res.output

    live_heartbeat(d, "running")
    assert on_a_line(runner.invoke(app, ["ls"]).output, "labs/box1", "running", "(live)")
    (d / "coordinator.state.json").unlink()

    calls: list = []
    refs = [{"worker_id": "worker:h1", "binding": "glm", "session_id": "s-1"}]

    def fake_refs(db):
        calls.append(("refs", db.exists()))                     # read while the ledger is still in place
        return refs

    def fake_prune(client, cfg, got):
        calls.append(("prune", client, got, d.exists(), "runtime" in cfg))
    monkeypatch.setattr(prune, "engagement_refs", fake_refs)
    monkeypatch.setattr(prune, "prune_engagement", fake_prune)
    client = docker_from_env(monkeypatch, FakeDocker())
    res = runner.invoke(app, ["archive", "-e", "labs/box1"])
    assert res.exit_code == 2 and "REFUSED" in res.output and d.is_dir()
    res = runner.invoke(app, ["archive", "-e", "labs/box1", "--yes"])
    assert res.exit_code == 0, res.output
    assert calls == [("refs", True), ("prune", client, refs, False, True)]
    assert not d.exists()
    archived = runner.invoke(app, ["ls", "--archived"]).output.split()
    assert len(archived) == 1 and archived[0].startswith("labs/box1@")
    res = runner.invoke(app, ["ls"])
    assert res.exit_code == 0 and "labs/box1" not in res.output

    res = runner.invoke(app, ["restore", archived[0]])
    assert res.exit_code == 0 and (d / "magi.db").exists(), res.output
    assert EventStore(d).verify()
    runner.invoke(app, ["archive", "-e", "labs/box1", "--yes"])
    again = runner.invoke(app, ["ls", "--archived"]).output.split()[0]
    d.mkdir(parents=True)                                         # the slug is taken again
    res = runner.invoke(app, ["restore", again])
    assert res.exit_code == 2 and "REFUSED" in res.output and list(d.iterdir()) == []
    assert again in runner.invoke(app, ["ls", "--archived"]).output.split()
    assert runner.invoke(app, ["restore", "labs/nope@x"]).exit_code == 2
    assert runner.invoke(app, ["restore", "../x"]).exit_code == 2


# ---------------------------------------------------------------- retention: private files, archive --purge-evidence

def test_files_a_cli_command_creates_are_private(tmp_path, monkeypatch):
    """Any file a magi process creates is 0600, also through writers that never set a mode (coordinator.cmd)."""
    import json
    import os
    from datetime import UTC, datetime
    _root_dir, d = _root(tmp_path, monkeypatch)
    (d / "coordinator.state.json").write_text(json.dumps({"status": "running", "last_tick_ts": datetime.now(UTC).isoformat()}))
    os.umask(0o022)
    res = runner.invoke(app, ["stop", "--eng", "labs/box1"])
    assert res.exit_code == 0 and "stop requested" in res.output, res.output
    assert (d / "coordinator.cmd").stat().st_mode & 0o777 == 0o600


def test_archive_purge_evidence_through_the_cli_purges_the_archive(tmp_path, monkeypatch):
    from fixtures.fake_docker import FakeDocker, docker_from_env

    root, d = _root(tmp_path, monkeypatch)
    (d / "evidence").mkdir(exist_ok=True)
    (d / "evidence" / "x.password").write_text("loot")
    docker_from_env(monkeypatch, FakeDocker())
    res = runner.invoke(app, ["archive", "-e", "labs/box1", "--purge-evidence", "--confirm", "box1"])   # purging: the typed slug
    assert res.exit_code == 0, res.output
    (arc,) = (root / "_archive" / "labs").iterdir()
    assert not (arc / "evidence").exists() and not d.exists()


def test_bounded_exit_closes_the_loop_within_its_grace_and_names_the_threads_left_running():
    import asyncio
    import threading

    import typer

    from magi.cli.common import BoundedExit, exit_status
    release = threading.Event()

    async def stopped() -> str:
        call = asyncio.ensure_future(asyncio.to_thread(release.wait))      # a tool body no cancellation reaches
        await asyncio.sleep(0.05)
        call.cancel()
        return "stopped"

    end = BoundedExit(grace=0.5)
    try:
        assert end.run(stopped()) == "stopped"
        assert [t.name for t in end.left if t.name.startswith("asyncio_")] and all(t.is_alive() for t in end.left)
    finally:
        release.set()
    with BoundedExit(grace=0.5) as clean:
        assert clean.run(asyncio.sleep(0, "done")) == "done"
    assert clean.left == []
    assert [exit_status(e) for e in (None, typer.Exit(1), SystemExit(2), SystemExit(None), KeyboardInterrupt(),
                                     ValueError("x"))] == [0, 1, 2, 0, 130, 1]
