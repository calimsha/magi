"""The host commands (`commands/host.py`), run over stand-ins (`Stand`) and from the CLI. `runtime.maintenance`,
which they act through, is tested on its own, and so is the audit sweep."""
import re
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path

import httpx
import pytest
from fixtures.agent import FakeAgent
from fixtures.audit import audit_lines
from fixtures.engyaml import load_yaml
from fixtures.fake_docker import PI_SESSION, Client, MemoryRunner, ProcessRunner, docker_from_env, stack
from fixtures.frozen import frozen_cfg, frozen_harness_in
from fixtures.heartbeat import live_heartbeat
from fixtures.raw_ledger import sessions_ledger
from fixtures.runner import Launcher
from typer.testing import CliRunner

from magi.cli import registry as CLI
from magi.cli.main import app
from magi.commands import REGISTRY, CommandError, Ctx, available_actions, execute
from magi.commands import cards as CA
from magi.commands.runs import RunManager
from magi.mcp.refusal import ToolRefused
from magi.runtime import maintenance as M
from magi.runtime import updates as U

REASON = "the proxies' config must go out now"
# Each command a live run refuses, with the arguments it is given here.
GUARDED = {
    "runtime update": {"target": "pi", "no_pin": True},
    "runtime restart": {"runner": "pi"},
    "runtime stop": {"runner": "pi"},
    "conform start": {},
    "stack up": {"services": ["magi-web", "docker-proxy"]},
    "stack restart": {"services": ["magi-web"]},
}
HOST = [c for c in REGISTRY.values() if c.host]


class Stand:
    """One front-end's stack over stand-ins: `runner` is every runner's container, `launcher` runs the conform job,
    `reached` lists what an act came to, `audit` the audit lines."""

    def __init__(self, root, monkeypatch, *, runner=None, agent=None):
        root.mkdir(exist_ok=True)
        self.root, self.runner, self.agent, self.launcher = root, runner or ProcessRunner(), agent or FakeAgent(), Launcher()
        self.audit: list[tuple[str, str, bool]] = []
        self.updated: list[tuple] = []
        monkeypatch.setattr(U, "update", lambda _client, _cfg, name, version: (
            self.updated.append((name, version)), (True, "added 1 package", version or "9.9.9"))[1])
        self.stack = M.Stack(lambda: stack(self.runner), root, agent=lambda: self.agent)
        self.jobs = M.ConformJobs(self.stack, self.launcher, root / M.CONFORM_LOG)

    def ctx(self) -> Ctx:
        return Ctx(root=self.root, eng_dir=None, source="web", runs=RunManager(), cfg=frozen_cfg, docker=self.stack.docker,
                   stack=self.stack, conform=self.jobs, audit=lambda *line: self.audit.append(line))

    def run(self, name: str, *, confirm: str | None = "yes", ctx: Ctx | None = None, **raw) -> str:
        return execute(ctx or self.ctx(), name, raw, confirm=confirm)

    @property
    def reached(self) -> list:
        return [*self.updated, *getattr(self.runner, "calls", []), *self.agent.calls, *self.launcher.runs]


@pytest.fixture
def stand(tmp_path, monkeypatch):
    s = Stand(tmp_path / "engagements", monkeypatch)
    yield s
    s.launcher.done.set()


# ---------------------------------------------------------------- never proposable, and the guard


@pytest.mark.security
@pytest.mark.parametrize("cmd", HOST, ids=lambda c: c.slug)
def test_no_card_may_propose_a_host_command(stand, cmd):
    """The command is available here, so the refusal is the proposal's alone."""
    line = " ".join([f"/{cmd.name}", *("pi" for p in cmd.params if p.positional and p.required)])
    assert cmd.root and cmd.available(stand.ctx()) == (True, "")
    with pytest.raises(ToolRefused, match=re.escape(f"/{cmd.slug} is not a command you may propose")):
        CA.check_proposal(stand.ctx(), line)
    assert stand.reached == []


def test_every_forced_host_command_is_the_other_form_of_a_guarded_one():
    assert {c.name for c in HOST if c.name.endswith("!")} == {f"{name}!" for name in GUARDED}


@pytest.mark.security
@pytest.mark.parametrize("name", GUARDED)
def test_a_guarded_host_command_is_refused_while_a_run_is_live_and_its_forced_form_runs_with_the_reason_audited(
        stand, name):
    live_heartbeat(stand.root / "labs" / "box1", "running")
    ok, why = REGISTRY[name.replace(" ", "-")].available(stand.ctx())
    assert not ok and "labs/box1" in why
    with pytest.raises(CommandError, match="labs/box1") as refused:
        stand.run(name, **GUARDED[name])
    assert refused.value.status == 409 and f"/{name}!" in str(refused.value) and stand.reached == []
    assert [ok for _a, _d, ok in stand.audit] == [False]

    with pytest.raises(CommandError) as bare:                               # a forced form without its reason
        stand.run(f"{name}!", **GUARDED[name])
    assert bare.value.status == 400 and stand.reached == []

    stand.run(f"{name}!", reason=REASON, **GUARDED[name])
    assert len(stand.reached) == 1
    action, detail, ok = stand.audit[-1]
    assert action == f"cmd.{name.replace(' ', '-')}!" and ok and REASON in detail


@pytest.mark.security
@pytest.mark.parametrize("name", GUARDED)
def test_a_run_that_starts_after_the_availability_was_read_still_refuses_the_command(stand, name):
    ctx = stand.ctx()
    assert REGISTRY[name.replace(" ", "-")].available(ctx) == (True, "")
    live_heartbeat(stand.root / "labs" / "box1", "running")
    with pytest.raises(CommandError, match="labs/box1"):
        stand.run(name, ctx=ctx, **GUARDED[name])
    assert stand.reached == []


@pytest.mark.parametrize("name", ["runtime update", "runtime restart", "runtime stop"])
def test_a_session_on_the_runner_refuses_a_runner_command_with_no_run_live_and_the_forced_form_runs(
        tmp_path, monkeypatch, name):
    stand = Stand(tmp_path / "engagements", monkeypatch, runner=ProcessRunner(PI_SESSION))
    with pytest.raises(CommandError, match="pi: 2 live session") as refused:
        stand.run(name, **GUARDED[name])
    assert refused.value.status == 409 and f"/{name}!" in str(refused.value) and stand.reached == []
    stand.run(f"{name}!", reason=REASON, **GUARDED[name])
    assert len(stand.reached) == 1


def test_what_breaks_no_live_work_runs_while_a_run_is_live(stand):
    live_heartbeat(stand.root / "labs" / "box1", "running")
    assert "j1" in stand.run("stack build") and "j1" in stand.run("stack pull", services=["docker-proxy"])
    assert "j3" in stand.run("wrapper upgrade")
    assert stand.run("runtime start", runner="pi") == "pi: start done"
    assert stand.agent.calls == [("compose", "build", [], False), ("compose", "pull", ["docker-proxy"], False),
                                 ("wrapper_upgrade",)] and stand.runner.calls == ["start"]


def test_a_command_that_needs_a_confirmation_does_nothing_without_it(stand):
    free = {"runtime prune-plan", "runtime end-cooldown", "conform start", "conform start!", "conform ack"}
    assert {c.name for c in HOST if c.confirm == "none"} == free
    with pytest.raises(CommandError) as asked:
        stand.run("stack restart", confirm=None)
    assert asked.value.status == 428 and stand.reached == []


def test_a_front_end_that_does_not_reach_the_stack_says_where_the_commands_run(tmp_path):
    ctx = Ctx(root=tmp_path, eng_dir=None, source="web", runs=RunManager(), cfg=frozen_cfg, docker=lambda: None)
    listed = {a["name"]: a for a in available_actions(ctx) if a["host"]}
    assert set(listed) == {c.name for c in HOST}
    away = {name for name, a in listed.items() if not a["available"]}
    assert away == set(listed) - {"audit sweep"} and all("on the host" in listed[n]["reason"] for n in away)


# ---------------------------------------------------------------- the update


def test_an_update_of_one_component_answers_its_version_and_output_and_asks_for_the_model_test(stand):
    said = stand.run("runtime update", target="pi-auth", version="1.2.3", no_pin=True)
    assert stand.updated == [("pi-auth", "1.2.3")] and stand.launcher.runs == []
    assert "pi/Anthropic auth extension - → 1.2.3" in said and "added 1 package" in said and "conform start" in said
    for raw, status in (({"target": "nothing"}, 404), ({}, 400)):
        with pytest.raises(CommandError) as refused:
            stand.run("runtime update", **raw)
        assert refused.value.status == status
    assert len(stand.updated) == 1


def test_an_update_with_conform_starts_the_one_job_and_stands_when_the_job_cannot_start(stand):
    said = stand.run("runtime update", target="pi", no_pin=True, conform=True)
    assert stand.launcher.runs == [["runtime", "conform"]] and stand.jobs.job is not None and stand.jobs.job.id in said
    ctx = stand.ctx()
    said = stand.run("runtime update", ctx=ctx, target="pi", no_pin=True, conform=True)   # the first job still runs
    assert ctx.incomplete and "conform not started" in said
    assert len(stand.updated) == 2 and len(stand.launcher.runs) == 1 and stand.audit[-1][2] is True


def test_an_update_of_all_takes_the_outdated_goes_on_past_a_failure_and_is_refused_when_none_was_updated(stand, monkeypatch):
    fails = {"pi-auth"}
    asked: list[tuple] = []
    latest = {"pi": "1.2.0", "pi-auth": "1.3.0"}
    monkeypatch.setattr(U, "installed_version", lambda _client, _rcfg, _name: U.Installed("running", "1.1.0", None))
    monkeypatch.setattr(U, "latest_version", lambda name, **_kw: latest[name])
    monkeypatch.setattr(U, "update_component", lambda _client, _rcfg, comp, version: (
        asked.append((comp, version)), (comp not in fails, "npm ERR! 404" if comp in fails else "added", version))[1])
    ctx = stand.ctx()
    said = stand.run("runtime update", ctx=ctx, all=True, no_pin=True)
    outcome, _, output = said.partition("\n")                               # the page's toast keeps the first line
    assert asked == [("pi", "1.2.0"), ("pi-auth", "1.3.0")] and ctx.incomplete
    assert "pi/CLI 1.1.0 → 1.2.0; " in outcome and "FAILED" in outcome and "conform start" in outcome
    assert "added" in output and "npm ERR! 404" in output and "npm ERR!" not in outcome
    fails.add("pi")
    with pytest.raises(CommandError, match="FAILED") as failed:
        stand.run("runtime update", all=True, no_pin=True)
    assert failed.value.status == 502 and "npm ERR! 404" in str(failed.value) and stand.audit[-1][2] is False
    latest.update({"pi": "1.1.0", "pi-auth": "1.1.0"})
    assert "nothing to update" in stand.run("runtime update", all=True) and len(asked) == 4


def _versions(monkeypatch, latest: Mapping[str, str | None], installed: str | None = "1.1.0") -> None:
    """Every component at `installed` (None: its probe failed), its release registry answering `latest`."""
    monkeypatch.setattr(U, "installed_version", lambda _client, _rcfg, _name: U.Installed("running", installed, None))
    monkeypatch.setattr(U, "latest_version", lambda name, **_kw: latest[name])
    monkeypatch.setattr(U, "update_component", lambda _client, _rcfg, _comp, version: (True, "added", version))


def test_an_update_of_all_names_what_it_could_not_compare_and_leaves_the_command_unfinished(stand, monkeypatch):
    _versions(monkeypatch, {"pi": None, "pi-auth": "1.3.0"})
    ctx = stand.ctx()
    outcome = stand.run("runtime update", ctx=ctx, all=True, no_pin=True).split("\n")[0]
    assert ctx.incomplete and "1.1.0 → -" in outcome and "1.1.0 → 1.3.0" in outcome
    assert "FAILED" not in outcome and "nothing to update" not in outcome

    for latest, installed in (({"pi": None, "pi-auth": None}, "1.1.0"), ({"pi": "1.2.0", "pi-auth": "1.3.0"}, None)):
        _versions(monkeypatch, latest, installed)
        with pytest.raises(CommandError) as nothing:                        # nothing compared: nothing is said to be current
            stand.run("runtime update", all=True, no_pin=True)
        assert str(nothing.value).count("not compared") == 2 and "nothing to update" not in str(nothing.value)

    _versions(monkeypatch, {"pi": None, "pi-auth": "1.1.0"})                # one is current, the other unknown
    with pytest.raises(CommandError, match="1.1.0 → -"):
        stand.run("runtime update", all=True, no_pin=True)


# ---------------------------------------------------------------- the model test


def test_one_conform_job_runs_at_a_time_and_an_ack_waits_for_its_end(stand):
    started = stand.run("conform start", confirm=None)
    assert stand.launcher.runs == [["runtime", "conform"]] and str(stand.root / ".conform.out") in started
    with pytest.raises(CommandError, match="already running"):
        stand.run("conform start!", reason=REASON)
    binding = next(iter(frozen_cfg()["bindings"]))
    with pytest.raises(CommandError, match="replaces its record"):
        stand.run("conform ack", binding=binding)
    stand.launcher.done.set()
    stand.jobs.job.ended = 1.0
    live_heartbeat(stand.root / "labs" / "box1", "running")                 # an ack is allowed while a run is live
    assert stand.run("conform ack", binding=binding, confirm=None) == f"{binding}: failed conform acknowledged"
    with pytest.raises(CommandError) as refused:                            # a binding of the configuration only
        stand.run("conform ack", binding="--facet")
    assert refused.value.status == 404 and len(stand.launcher.runs) == 1


# ---------------------------------------------------------------- the prune


SID = "99999999-8888-7777-6666-555555555555"
SESSION = f"/home/runner/work/handler-old/sessions/2026-10-11T07-59-38-945Z_{SID}.jsonl"


def _session_runner() -> MemoryRunner:
    """A runner that holds one session, SESSION, which no live ledger names."""
    def answer(argv, _user):
        script = argv[2] if argv[0] == "sh" and len(argv) > 2 else ""
        return (0, f"20 {SESSION}\n".encode() if "-mindepth 3" in script else b"") if script.startswith("find ") else None
    return MemoryRunner(answer)


def _removed(runner: MemoryRunner) -> list[str]:
    return [cmd[2] for cmd, _user in runner.execs if cmd[0] == "sh" and "rm -rf" in cmd[2]]


def test_a_prune_deletes_what_its_plan_shows_and_a_live_run_refuses_the_prune_alone(tmp_path, monkeypatch):
    runner = _session_runner()
    stand = Stand(tmp_path / "engagements", monkeypatch, runner=runner)
    d = stand.root / "labs" / "box1"
    sessions_ledger(d, [])
    live_heartbeat(d, "running")
    assert "prunable 1 (20B)" in stand.run("runtime prune-plan", confirm=None)
    with pytest.raises(CommandError, match="labs/box1") as refused:
        stand.run("runtime prune")
    assert "prune!" not in str(refused.value) and "runtime-prune!" not in REGISTRY and _removed(runner) == []
    live_heartbeat(d, "stopped")
    assert stand.run("runtime prune", runner="pi").startswith("1 deleted\n")
    (script,) = _removed(runner)
    assert SESSION in script


def test_a_prune_of_a_root_that_is_not_there_deletes_nothing(tmp_path, monkeypatch):
    """With no ledger to read, every session would be one no ledger names."""
    runner = _session_runner()
    stand = Stand(tmp_path / "engagements", monkeypatch, runner=runner)
    stand.root.rmdir()
    for name in ("runtime prune", "runtime prune-plan"):
        with pytest.raises(CommandError, match="no engagements root"):
            stand.run(name)
    assert _removed(runner) == []


# ---------------------------------------------------------------- the host agent's answers


LONG = "the agent's own reason, " * 50                                      # 1,200 characters


@pytest.mark.parametrize(("answer", "said", "status"), [
    ("compose up refused: at work: labs/box1", "host agent refused: compose up refused: at work: labs/box1", 409),
    (httpx.Response(403, json={"detail": LONG}), f"host agent refused: {LONG[:M.AGENT_REASON]}", 409),
    (httpx.Response(409, json={"error": "a job holds the host"}), "host agent refused: a job holds the host", 409),
    (httpx.Response(500, text="<html>"), "host agent refused: HTTP 500", 409),
    (httpx.Response(500, json=[]), "host agent refused: HTTP 500", 409),
    (httpx.Response(418, json={"hint": "ask again"}), "host agent refused: HTTP 418", 409),
    (httpx.Response(422, json={"detail": [{"msg": "field required"}]}), "host agent refused: HTTP 422", 409),
    (httpx.Response(302), "host agent unavailable: HTTP 302", 502)])
def test_the_host_agents_refusal_is_relayed_in_its_words_and_any_other_answer_is_no_answer(
        tmp_path, monkeypatch, answer, said, status):
    stand = Stand(tmp_path / "engagements", monkeypatch, agent=FakeAgent(refuse=answer))
    for name in ("stack build", "wrapper upgrade"):
        with pytest.raises(CommandError) as refused:
            stand.run(name)
        assert (str(refused.value), refused.value.status) == (said, status)
    assert stand.audit[-1][2] is False


def test_an_agent_that_is_down_or_has_no_token_here_is_said_and_without_a_token_nothing_is_sent(tmp_path, monkeypatch):
    stand = Stand(tmp_path / "engagements", monkeypatch)
    stand.agent.down = True
    with pytest.raises(CommandError, match="host agent unavailable: connection refused") as down:
        stand.run("stack pull")
    assert down.value.status == 502
    stand.agent.token = ""                                  # still down: a request would say so
    with pytest.raises(CommandError, match="MAGI_AGENT_TOKEN unset"):
        stand.run("stack pull")


# ---------------------------------------------------------------- the CLI


@dataclass
class Cli:
    root: Path
    agent: FakeAgent
    harness: Path
    monkeypatch: pytest.MonkeyPatch

    def __call__(self, client: Client, *args: str):
        docker_from_env(self.monkeypatch, client)
        return CliRunner().invoke(app, list(args))


@pytest.fixture
def cli(tmp_path, monkeypatch):
    """`magi <args>` on a root of its own with a pinned harness.yaml, over `client` and a recording host agent."""
    root = tmp_path / "engagements"
    root.mkdir()
    frozen_harness_in(tmp_path)
    monkeypatch.setenv("MAGI_ENGAGEMENTS_ROOT", str(root))
    monkeypatch.setenv("MAGI_HARNESS_YAML", str(tmp_path / "harness.yaml"))
    agent = FakeAgent()
    monkeypatch.setattr(CLI, "_agent", agent)

    return Cli(root, agent, tmp_path / "harness.yaml", monkeypatch)


def test_the_cli_runs_the_host_commands_in_their_groups(cli):
    runner = ProcessRunner()
    res = cli(stack(runner), "stack", "up", "magi-web", "docker-proxy", "--yes")
    assert res.exit_code == 0 and cli.agent.calls == [("compose", "up", ["magi-web", "docker-proxy"], False)], res.output
    live_heartbeat(cli.root / "labs" / "box1", "running")
    res = cli(stack(runner), "runtime", "restart", "pi", "--yes")
    assert res.exit_code == 2 and "labs/box1" in res.output and runner.calls == []
    res = cli(stack(runner), "runtime", "restart!", "pi", "--reason", REASON, "--yes")
    assert res.exit_code == 0 and runner.calls == ["restart"], res.output
    assert REASON in (cli.root / ".audit.jsonl").read_text()


@pytest.mark.security
def test_a_root_command_leaves_its_audit_line_in_the_root_it_acts_on(cli, tmp_path):
    """`--root` names another root than this process's: each line lands there, a refused one too, and none here."""
    other = tmp_path / "other"
    at = ("--root", str(other))
    idle = stack(ProcessRunner())
    assert cli(idle, "new", "box1", "--work", "flag-hunt", "--owner", "lab", "--scope", "host 10.0.0.5", *at).exit_code == 0
    assert cli(idle, "archive", "-d", str(other / "labs" / "box1"), "--yes").exit_code == 0
    (archive,) = (other / "_archive" / "labs").iterdir()
    assert cli(idle, "restore", f"labs/{archive.name}", *at).exit_code == 0
    live_heartbeat(other / "labs" / "box1", "running")
    assert cli(idle, "stack", "restart", "--yes", *at).exit_code == 2
    assert cli(idle, "stack", "restart!", "--reason", REASON, "--yes", *at).exit_code == 0
    assert cli(idle, "audit", "sweep", "--yes", *at).exit_code == 0
    lines = audit_lines(other)
    assert [(a["action"], a["engagement"], a["outcome"]) for a in lines] == [
        ("cmd.new", "labs/box1", "ok"), ("cmd.restore", "labs/box1", "ok"), ("cmd.stack-restart", None, "refused"),
        ("cmd.stack-restart!", None, "ok"), ("cmd.audit-sweep", None, "ok")]
    assert REASON in lines[3]["detail"] and audit_lines(cli.root) == []


def test_the_cli_exits_2_on_a_command_that_left_a_part_undone(cli, monkeypatch):
    _versions(monkeypatch, {"pi": None, "pi-auth": "1.3.0"})
    res = cli(stack(ProcessRunner()), "runtime", "update", "--all", "--no-pin", "--yes")
    assert res.exit_code == 2 and "1.1.0 → 1.3.0" in res.stdout and "REFUSED" not in res.output


def test_the_cli_records_an_updates_pin_unless_told_not_to(cli, monkeypatch):
    monkeypatch.setattr(U, "update", lambda _client, _cfg, _name, _version: (True, "ok", "9.9.9"))

    def pinned() -> str:
        return load_yaml(cli.harness)["runtime"]["runners"]["pi"]["cli_version"]
    before = pinned()
    assert cli(stack(ProcessRunner()), "runtime", "update", "pi", "--no-pin", "--yes").exit_code == 0 and pinned() == before
    res = cli(stack(ProcessRunner()), "runtime", "update", "pi", "--yes")
    assert res.exit_code == 0 and pinned() == "9.9.9" != before, res.output
