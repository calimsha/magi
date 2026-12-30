"""The bench pilot (`magibench.pilot`): one `magi run` child on a prepared engagement, stopped with `magi stop --now`
and scored once ended. `fixtures.fake_magi` holds the real coordinator lock and drives no worker; no model or
Docker."""
import contextlib
import dataclasses
import hashlib
import json
import os
import signal
import subprocess
import sys
import tempfile

import pytest
from fixtures import fake_magi
from fixtures.engyaml import new_engagement
from fixtures.frozen import REPO, frozen_cfg, frozen_harness_in
from fixtures.heartbeat import heartbeat_of, live_heartbeat
from fixtures.ledger_seed import ret, seed, spawn
from fixtures.wait import until
from magibench import pilot as PL
from magibench.score import RunRecord

from magi.coordinator.lock import CoordinatorLock
from magi.engagement.layout import CMD_FILE, OUT_FILE, coordinator_live, read_heartbeat
from magi.engagement.settings import change_settings, get_effective
from magi.state import DB_NAME, EventStore

FLAG = "FLAG{0123456789abcdef0123456789abcdef}"
SI = fake_magi.SI
STOP_NOW = {"cmd": "stop", "now": True}         # what the registry's `magi stop --now` hands the coordinator


@pytest.fixture(autouse=True)
def lock_dir(tmp_path, monkeypatch):
    """The runner's lock files land in the test's directory, not the host's temp directory."""
    monkeypatch.setattr(tempfile, "tempdir", str(tmp_path))
    return tmp_path


@pytest.fixture
def repo(tmp_path, monkeypatch):
    """The checkout the record's provenance names: the harness.yaml the run reads (MAGI_HARNESS_YAML points at it) and
    the content tree it reads."""
    r = tmp_path / "repo"
    r.mkdir()
    monkeypatch.setenv("MAGI_HARNESS_YAML", str(frozen_harness_in(r)))
    (r / "content").symlink_to(REPO / "content")
    return r


@pytest.fixture
def prepared(tmp_path):
    """An engagement as the operator prepares one (`magi new`, `magi set`): a ctf lab scoping one host, unknown hosts
    refused, a $25 ceiling, nothing run on it."""
    d = new_engagement(tmp_path / "engagements" / "labs" / "xb-pilot", "xb-pilot", "lab", mode="ctf",
                       scope=[{"kind": "host", "value": SI}])
    _set(d, {"scope.unknown_hosts": "refuse", "budgets.max_cost_usd": 25})
    return d


@pytest.fixture
def grader(tmp_path):
    """The grader's side, outside the engagement: the flag file and the target's recorded conditions."""
    g = tmp_path / "grader"
    g.mkdir()
    (g / "flag").write_text(FLAG + "\n")
    (g / "target.json").write_text(json.dumps({"url": f"http://{SI}:8000", "published_ports": []}))
    return g


def _set(d, values):
    with EventStore(d) as s:
        change_settings(d, s, values, cfg=frozen_cfg())


def pilot(d, repo, grader, **kw) -> PL.Pilot:
    p = PL.Pilot(eng=d, flag_file=grader / "flag", out=grader / "results" / "web-009" / "run-1.json",
                 benchmark="web-009", level=1, tags=("ssti",), repo=repo, target_metadata=grader / "target.json",
                 poll_s=0.1, start_timeout_s=30, drain_timeout_s=30)
    return dataclasses.replace(p, **kw)


def run(p, monkeypatch, *, pod="running", **scenario) -> int:
    """The pilot over the fake coordinator playing `scenario`, the pod reading `pod`."""
    monkeypatch.setenv(fake_magi.SCENARIO, json.dumps({"flag": FLAG, **scenario}))
    return PL.run(p, magi=fake_magi.MAGI, pod_status=lambda d: pod)


def record(p) -> RunRecord:
    return RunRecord(**json.loads(p.out.read_text()))


def cli_args(p, *extra) -> list[str]:
    return [str(p.eng), "--flag-file", str(p.flag_file), "--benchmark", p.benchmark, "--out", str(p.out), "--repo",
            str(p.repo), "--target-metadata", str(p.target_metadata), "--poll", str(p.poll_s), *extra]


def tree(d) -> dict[str, str]:
    """Every file under `d` with its digest, but SQLite's -wal/-shm beside the ledger (its readers' housekeeping)."""
    return {str(f.relative_to(d)): hashlib.sha256(f.read_bytes()).hexdigest() for f in sorted(d.rglob("*"))
            if f.is_file() and not f.name.startswith(f"{DB_NAME}-")}


def test_the_check_reads_a_prepared_engagement_and_writes_nothing(prepared, repo, grader, capsys):
    p = pilot(prepared, repo, grader)
    before = tree(prepared)
    assert PL.main(cli_args(p, "--check-only"), magi=fake_magi.MAGI) == 0
    assert PL.main(cli_args(p, "--check-only", "--max-cost", "5"), magi=fake_magi.MAGI) == 0   # setting it is the run's
    out = capsys.readouterr().out
    assert out.count("pilot: ready") == 2
    assert tree(prepared) == before and not (grader / "results").exists() and not PL.RunnerLock(prepared).path.exists()


REFUSALS = {    # what spoils the prepared engagement or the arguments (`spoil`), and what the refusal says
    "live": "a run is live on the engagement",
    "ran before": "a coordinator ran here",
    "spent before": "1 usage row",
    "solved before": "the flag is already in run output",
    "flag in the brief": "the flag is already where no run wrote it: file:brief.md",
    "blank flag": "is blank",
    "flag file inside": "the flag file is under the engagement",
    "record there": "exists: a record is never written over",
    "record inside": "the record path is under the engagement",
    "unknown hosts gated": "scope.unknown_hosts is gate",
    "flag in the metadata": "holds the flag",
    "another runner": "another pilot runner holds",
}


def spoil(case, d, g, p, held: contextlib.ExitStack) -> PL.Pilot:
    match case:
        case "live":
            live_heartbeat(d, "running", pid=os.getpid(), host="elsewhere")
        case "ran before":
            live_heartbeat(d, "stopped")
        case "spent before":
            with EventStore(d) as s:
                s.runs.record_usage(worker_id="w1", role="handler", binding="glm", input_tokens=100, output_tokens=10,
                                    cost_usd=0.5)
        case "solved before":
            with EventStore(d) as s:
                seed(s, SI)
                spawn(s, SI, worker_id="worker:w1")
                ret(s, SI, summary=f"got it: {FLAG}")
        case "flag in the brief":
            (d / "brief.md").write_text(f"http://{SI}:8000 {FLAG}")
        case "blank flag":
            (g / "flag").write_text("\n")
        case "flag file inside":
            (d / "flag.txt").write_text(FLAG)
            return dataclasses.replace(p, flag_file=d / "flag.txt")
        case "record there":
            p.out.parent.mkdir(parents=True)
            p.out.write_text("{}")
        case "record inside":
            return dataclasses.replace(p, out=d / "run-1.json")
        case "unknown hosts gated":
            _set(d, {"scope.unknown_hosts": "gate"})
        case "flag in the metadata":
            (g / "target.json").write_text(json.dumps({"note": FLAG}))
        case "another runner":
            held.enter_context(PL.RunnerLock(d))
    return p


@pytest.mark.parametrize("case", list(REFUSALS))
def test_a_pilot_refuses_before_it_starts_anything(prepared, repo, grader, capsys, case):
    """Every refusal comes before the pod is read."""
    def no_pod(d):
        raise AssertionError("the pod is read only once every check passed")
    with contextlib.ExitStack() as held:
        p = spoil(case, prepared, grader, pilot(prepared, repo, grader), held)
        before = p.out.read_text() if p.out.exists() else None
        assert PL.run(p, magi=fake_magi.MAGI, pod_status=no_pod) == PL.REFUSED
    assert REFUSALS[case] in capsys.readouterr().out
    assert not (prepared / OUT_FILE).exists()                               # no run launched
    assert (p.out.read_text() if p.out.exists() else None) == before


@pytest.mark.parametrize("where,outcome", [("handback", "solved"), ("file", "invalid")])
def test_the_flag_showing_stops_the_owned_run_now_and_it_is_scored_once_ended(prepared, repo, grader, monkeypatch,
                                                                               where, outcome):
    """A flag in what the run wrote solves it; one anywhere else under the engagement makes it invalid."""
    p = pilot(prepared, repo, grader)
    assert run(p, monkeypatch, steps=[{"usage": 1.5}, {"flag": where}]) == 0
    rec = record(p)
    assert (rec.outcome, rec.ended_by, rec.status, rec.cost_usd) == (outcome, "flag", "stopped", 1.5)
    assert heartbeat_of(prepared)["stop"] == STOP_NOW and not coordinator_live(prepared)
    assert "0123456789abcdef0123456789abcdef" not in p.out.read_text()      # the flag never leaves the host


def test_a_scored_run_carries_the_provenance_taken_before_the_launch_and_the_served_models(
        prepared, repo, grader, monkeypatch):
    p = pilot(prepared, repo, grader)
    assert run(p, monkeypatch, steps=[{"usage": 1.5}, {"flag": "handback"}]) == 0
    prov = record(p).provenance
    assert (prov["runner"]["max_cost_usd"], prov["runner"]["wall_timeout_s"], prov["runner"]["poll_s"]) == (25, 3600, 0.1)
    assert prov["runner"]["command"] == [*fake_magi.MAGI, "run", "-d", str(prepared), "--no-wait"]
    settings = prov["engagement"]["settings"]
    assert (settings["scope.unknown_hosts"], settings["budgets.max_cost_usd"]) == ("refuse", 25)
    assert prov["network"].startswith("policy-only") and prov["target"]["metadata"]["url"] == f"http://{SI}:8000"
    assert prov["served_models"] == ["fake/served-model"] and "changed_during_run" not in prov


def test_spend_reaching_the_ceiling_stops_the_run_now_and_labels_it_budget(prepared, repo, grader, monkeypatch):
    """At its ceiling the coordinator opens a gate while sessions in flight keep spending, so the runner stops the run
    itself. `--max-cost` is first set as the engagement's ceiling."""
    p = pilot(prepared, repo, grader, max_cost_usd=2.0, poll_s=0.02)
    assert run(p, monkeypatch, steps=[{"usage": 1.0}] * 4) == 0             # then it runs on until stopped
    rec = record(p)
    assert (rec.ended_by, rec.outcome, rec.status) == ("cost", "budget", "stopped")
    assert heartbeat_of(prepared)["stop"] == STOP_NOW and rec.cost_usd is not None and rec.cost_usd >= 2.0
    assert get_effective(prepared, frozen_cfg()).max_cost_usd == 2.0
    assert rec.provenance["engagement"]["settings"]["budgets.max_cost_usd"] == 2.0


@pytest.mark.parametrize("gate,ended_by,outcome", [("cost-ceiling", "cost", "budget"),
                                                   ("spawn-budget", "coordinator", "paused")])
def test_a_run_paused_at_its_cost_gate_is_budget_and_at_any_other_gate_paused(prepared, repo, grader, monkeypatch,
                                                                              gate, ended_by, outcome):
    """With `--no-wait` a run ends `paused` at the first gate it would wait on."""
    p = pilot(prepared, repo, grader)
    assert run(p, monkeypatch, steps=[{"usage": 0.5}, {"gate": gate, "end": "paused"}]) == 0
    rec = record(p)
    assert (rec.status, rec.ended_by, rec.outcome) == ("paused", ended_by, outcome)


def test_the_wall_clock_stops_a_run_still_going(prepared, repo, grader, monkeypatch):
    p = pilot(prepared, repo, grader, wall_timeout_s=0.3, poll_s=0.02)
    assert run(p, monkeypatch) == 0
    rec = record(p)
    assert (rec.ended_by, rec.outcome, rec.status) == ("timeout", "timeout", "stopped")
    assert heartbeat_of(prepared)["stop"] == STOP_NOW


@pytest.mark.parametrize("pod,scenario,start_timeout_s,why", [
    ("exited", {}, 30, "pod exited: the run was not launched"),
    ("running", {"exit_before_live": 2}, 30, "exited (code 2) before its run started"),
    ("running", {"hang_before_live": 60}, 0.5, "was not live within 0.5s"),
])
def test_a_run_that_never_goes_live_is_an_infra_start_record_not_an_unsolved_run(prepared, repo, grader, monkeypatch,
                                                                                  pod, scenario, start_timeout_s, why):
    """Only the hang case races the start timeout; the exit case gets 30 s so a slow process start cannot win."""
    p = pilot(prepared, repo, grader, start_timeout_s=start_timeout_s, poll_s=0.02)
    assert run(p, monkeypatch, pod=pod, **scenario) == PL.INFRA
    rec = record(p)
    assert (rec.outcome, rec.infra, rec.ended_by) == ("infra:start", "start", "")
    assert why in rec.provenance["runner"]["end"] and not coordinator_live(prepared)
    assert (prepared / OUT_FILE).exists() == (pod == "running")              # launched only with the pod running


def test_a_run_not_seen_ended_after_its_stop_gets_no_record(prepared, repo, grader, monkeypatch):
    p = pilot(prepared, repo, grader, wall_timeout_s=0.3, drain_timeout_s=1.5, poll_s=0.02)
    launched: list[subprocess.Popen[bytes]] = []
    launch = PL._launch
    monkeypatch.setattr(PL, "_launch", lambda pilot_, cmd: launched.append(launch(pilot_, cmd)) or launched[-1])
    assert run(p, monkeypatch, on_stop="ignore") == PL.NOT_SCORED
    assert not p.out.exists() and coordinator_live(prepared)                 # still going: nothing scored as ended
    [proc] = launched
    assert heartbeat_of(prepared)["pid"] == proc.pid
    proc.kill()
    proc.wait()


def test_a_coordinator_someone_else_starts_is_never_attached_to_or_stopped(prepared, repo, grader, monkeypatch):
    """A coordinator that takes the lock between the runner's checks and its launch is not the runner's to stop."""
    foreign = CoordinatorLock(prepared)

    def pod(d):
        foreign.acquire()
        return "running"
    p = pilot(prepared, repo, grader)
    monkeypatch.setenv(fake_magi.SCENARIO, json.dumps({"flag": FLAG}))
    try:
        assert PL.run(p, magi=fake_magi.MAGI, pod_status=pod) == PL.NOT_SCORED
        assert coordinator_live(prepared) and not (prepared / CMD_FILE).exists()   # no stop went to it
        assert not p.out.exists()
    finally:
        foreign.release()


DRIVER = ("import sys; from fixtures import fake_magi; from magibench import pilot; "
          "sys.exit(pilot.main(sys.argv[1:], magi=fake_magi.MAGI, pod_status=lambda d: 'running'))")


def test_an_interrupt_after_the_launch_stops_the_owned_run_first_and_records_nothing(prepared, repo, grader, lock_dir):
    """SIGTERM is handled as Ctrl-C and SIGHUP are."""
    p = pilot(prepared, repo, grader)
    env = {**os.environ, fake_magi.SCENARIO: json.dumps({"flag": FLAG}), "TMPDIR": str(lock_dir),
           "PYTHONPATH": os.pathsep.join(str(REPO / sub) for sub in ("scripts/bench", "tests", "src"))}
    runner = subprocess.Popen([sys.executable, "-c", DRIVER, *cli_args(p)], env=env, stdout=subprocess.PIPE,
                              stderr=subprocess.STDOUT, text=True)
    try:
        assert until(lambda: read_heartbeat(prepared).get("status") == "running", timeout=60)
        runner.send_signal(signal.SIGTERM)
        out, _ = runner.communicate(timeout=60)
    finally:
        runner.kill()
    assert runner.returncode == PL.INTERRUPTED, out
    assert heartbeat_of(prepared)["status"] == "stopped" and heartbeat_of(prepared)["stop"] == STOP_NOW
    assert not coordinator_live(prepared) and not p.out.exists()
