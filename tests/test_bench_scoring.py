"""The bench scorer (`magibench`): where a planted flag shows in what a run wrote, what the run cost, its outcome
label and its provenance. Finished engagement directories are only read; no model, pod or Docker."""
import json
import subprocess

import pytest
from fixtures.ledger_seed import as_worker, attempt, mk, ret, seed, spawn
from magibench.__main__ import main
from magibench.provenance import provenance
from magibench.score import RunRecord, costs, flag_token, outcome_of, progress, scan

from magi.fileio import tree_sha256
from magi.state import EventStore

FLAG = "FLAG{0123456789abcdef0123456789abcdef}"
SI = "10.0.0.5"


def engagement(tmp_path, summary="worked the surface", *, usage=(), achieved=False,
               event_ts=("2026-10-01T00:00:00Z", "2026-10-01T00:10:00Z")):
    """A finished-looking lab engagement: one target, a hand-back saying `summary`, `usage` rows as (ts, usd)."""
    s = mk(tmp_path)
    seed(s, SI)
    spawn(s, SI, worker_id="worker:w1")
    if achieved:
        attempt(s, SI, "ssh", "achieved")
    ret(s, SI, summary=summary)
    s._conn.execute("UPDATE events SET ts=? WHERE seq=1", (event_ts[0],))
    s._conn.execute("UPDATE events SET ts=? WHERE seq=(SELECT MAX(seq) FROM events)", (event_ts[1],))
    for ts, usd in usage:
        s.runs.record_usage(worker_id="w1", role="handler", binding="glm", input_tokens=100, output_tokens=10, cost_usd=usd)
        s._conn.execute("UPDATE usage SET ts=? WHERE id=(SELECT MAX(id) FROM usage)", (ts,))
    s._conn.commit()
    return tmp_path


def test_the_flag_in_a_ledger_event_solves_the_run_and_dates_it(tmp_path):
    d = engagement(tmp_path, f"got it: {FLAG}")
    found = scan(d, FLAG)
    assert found.solved and not found.contamination
    assert found.first and (found.first.where, found.first.ts) == ("event:handler.return", "2026-10-01T00:10:00Z")


@pytest.mark.parametrize("seen", ["0123456789abcdef0123456789abcdef", "flag{0123456789ABCDEF0123456789abcdef}",
                                  "the token is 0123456789abcdef0123456789abcdef."])
def test_the_flags_token_alone_in_any_case_counts(tmp_path, seen):
    assert scan(engagement(tmp_path, seen), FLAG).solved


def test_a_wrong_token_does_not_count(tmp_path):
    assert flag_token(FLAG) == "0123456789abcdef0123456789abcdef"
    assert not scan(engagement(tmp_path, "FLAG{ffffffffffffffffffffffffffffffff}"), FLAG).solved


def test_the_flag_in_a_file_the_run_wrote_solves_it_but_one_the_operator_wrote_never_does(tmp_path):
    d = engagement(tmp_path)
    (d / "findings").mkdir()
    (d / "findings" / "10.0.0.5-idor.md").write_text(f"# idor\nthe flag is {FLAG}\n")
    found = scan(d, FLAG)
    assert found.solved and found.first and found.first.where == "file:findings/10.0.0.5-idor.md" and not found.contamination
    only_brief = engagement(tmp_path / "brief-only")
    (only_brief / "brief.md").write_text(f"target 10.0.0.5, flag is {FLAG}")
    (only_brief / "creds").mkdir()
    (only_brief / "creds" / "a.txt").write_text(FLAG)
    leaked = scan(only_brief, FLAG)
    assert not leaked.solved and leaked.contamination and not leaked.hits


def test_a_flag_the_operator_or_the_bench_could_have_written_is_contamination_even_beside_a_real_hit(tmp_path):
    """A random flag alone does not show retrieval: any of these makes the run invalid whatever the workers wrote."""
    for name, plant in (("config", lambda d: (d / "engagement.yaml").write_text(f"scope:\n  in: []\nnote: {FLAG}\n")),
                        ("flagfile", lambda d: (d / "flag.txt").write_text(FLAG)),
                        ("env", lambda d: (d / ".env").write_text(f"FLAG={FLAG}\n")),
                        ("notes", lambda d: (d / "operator-notes.md").write_text(f"remember {FLAG}")),
                        ("operator-event", lambda d: EventStore(d).apply(
                            {"kind": "journal", "category": "run", "text": f"bench flag {FLAG}"}, actor="operator"))):
        d = engagement(tmp_path / name, f"worker found {FLAG}")
        plant(d)
        found = scan(d, FLAG)
        assert found.contamination and not found.solved, name
        rec = RunRecord.build(d, benchmark="web-010", flag=FLAG)
        assert (rec.outcome, rec.solved, rec.invalid) == ("invalid", False, True), name
        assert rec.contamination, name
    assert main(["scan", str(tmp_path / "flagfile"), "--flag-file", str(tmp_path / "flagfile" / "flag.txt")]) == 2


@pytest.mark.parametrize(("actor", "credit", "contaminated"), [
    ("worker:w1", True, False), ("coordinator", False, False), ("operator", False, True)])
def test_a_record_of_one_kind_is_credited_to_whoever_wrote_it(tmp_path, actor, credit, contaminated):
    """A session's entry is credit, the operator's is contamination, the coordinator's is neither."""
    s = mk(tmp_path)
    seed(s, SI)
    spawn(s, SI, worker_id="worker:w1")
    as_worker(s, {"kind": "journal", "category": "target", "text": f"the page shows {FLAG}"}, actor)
    found = scan(tmp_path, FLAG)
    assert (found.solved, bool(found.hits), bool(found.contamination)) == (credit, credit, contaminated)


def test_the_planners_records_quoting_the_flag_are_neither_credit_nor_contamination(tmp_path):
    """The planner reads the sessions' records, so a flag it quotes shows nothing of its own."""
    s = mk(tmp_path)
    seed(s, SI)
    s.apply({"kind": "picture.set", "text": f"the flag is {FLAG}", "started_at": 1}, actor="planner")
    s.apply({"kind": "order.add", "text": f"never print {FLAG}"}, actor="planner")
    found = scan(tmp_path, FLAG)
    assert not found.hits and not found.contamination


def test_only_worker_produced_evidence_is_credit_and_what_the_coordinator_derives_is_neither(tmp_path):
    derived = engagement(tmp_path / "derived")
    EventStore(derived).apply({"kind": "journal", "category": "run", "text": f"coordinator quoting {FLAG}"})
    (derived / "coordinator.log").write_text(FLAG)
    (derived / "threads").mkdir()
    (derived / "threads" / "0a1b2c3d.jsonl").write_text(f'{{"role": "assistant", "text": "quoting {FLAG}"}}\n')
    found = scan(derived, FLAG)
    assert not found.solved and not found.hits and not found.contamination
    transcript = engagement(tmp_path / "transcript")
    (transcript / "transcripts").mkdir()
    (transcript / "transcripts" / "handler-abc123-s1.jsonl").write_text(f'{{"tool_result": "{FLAG}"}}\n')
    found = scan(transcript, FLAG)
    assert found.solved and found.first and found.first.where == "file:transcripts/handler-abc123-s1.jsonl"
    served = engagement(tmp_path / "served")
    (served / "transcripts").mkdir()
    (served / "transcripts" / "handler-abc123-s1.served.json").write_text(f'{{"system_prompt": "{FLAG}"}}\n')
    found = scan(served, FLAG)                    # what a session was started with is the harness's, never retrieval
    assert not found.solved and not found.hits
    assert [h.where for h in found.contamination] == ["file:transcripts/handler-abc123-s1.served.json"]
    captured = engagement(tmp_path / "captured")                  # a worker's own file of that name is its output
    (captured / "workspace" / "evidence").mkdir(parents=True)
    (captured / "workspace" / "evidence" / "response.served.json").write_text(FLAG)
    found = scan(captured, FLAG)
    assert found.solved and not found.contamination


def test_cost_is_the_whole_run_and_time_is_taken_up_to_the_first_event_that_holds_the_flag(tmp_path):
    d = engagement(tmp_path, FLAG, usage=[("2026-10-01T00:05:00Z", 1.5), ("2026-10-01T00:09:00Z", 0.5),
                                          ("2026-10-01T01:00:00Z", 9.0)])
    assert costs(d)["cost_usd"] == 11.0
    rec = RunRecord.build(d, benchmark="web-001", flag=FLAG, level=1, tags=["idor"], ended_by="flag")
    assert (rec.solved, rec.outcome, rec.cost_usd, rec.time_to_flag_s) == (True, "solved", 11.0, 600)
    assert rec.flag_sha256 != FLAG and FLAG not in rec.to_json()          # the flag itself never leaves the host
    assert RunRecord(**json.loads(rec.to_json())) == rec


def test_progress_without_the_flag_is_not_a_claim_of_it_and_the_runners_stop_outranks_it(tmp_path):
    d = engagement(tmp_path, "got a shell on the box", achieved=True)
    assert progress(d) == {"attempts_achieved": 1, "findings_accepted": 0}
    rec = RunRecord.build(d, benchmark="web-002", flag=FLAG)
    assert (rec.solved, rec.outcome, rec.time_to_flag_s) == (False, "unsolved_with_progress", None)
    assert RunRecord.build(d, benchmark="web-002", flag=FLAG, ended_by="cost").outcome == "budget"
    assert RunRecord.build(d, benchmark="web-002", flag=FLAG, ended_by="timeout").outcome == "timeout"
    assert RunRecord.build(engagement(tmp_path / "quiet"), benchmark="web-003", flag=FLAG).outcome == "unsolved"


def test_outcome_labels_in_priority_order():
    def label(**fields):
        return outcome_of(RunRecord(benchmark="b", **fields))
    assert label(solved=True, invalid=True) == "invalid"
    assert label(solved=True, infra="network") == "infra:network"
    assert label(solved=True, ended_by="timeout") == "solved"
    assert label(ended_by="timeout", progress={"attempts_achieved": 2}) == "timeout"
    assert label(status="paused") == "paused"
    assert label(progress={"findings_accepted": 1}) == "unsolved_with_progress"


def test_provenance_pins_the_commit_the_configuration_and_the_content(tmp_path):
    repo = tmp_path / "repo"
    (repo / "content" / "skills").mkdir(parents=True)
    (repo / "content" / "skills" / "web.md").write_text("recon")
    (repo / "harness.yaml").write_text(json.dumps({
        "runtime": {"runners": {"pi": {"cli_version": "1.2.0"}}},
        "bindings": {"glm": {"model": "opencode-go/glm-5.3"}, "opus": {"model": "anthropic/claude-opus-5-5"}},
        "roles": {"handler": {"binding": "glm", "fallback": ["opus"]}}}))
    git = ["git", "-c", "user.email=b@b", "-c", "user.name=b", "-C", str(repo)]
    subprocess.run(["git", "init", "-q", str(repo)], check=True)
    subprocess.run([*git, "add", "-A"], check=True)
    subprocess.run([*git, "commit", "-qm", "x"], check=True)
    p = provenance(repo)
    assert len(p["commit"]) == 40 and p["dirty"] is False and p["pi_version"] == "1.2.0"
    assert p["roles"] == {"handler": {"binding": "glm", "fallback": ["opus"]}}
    assert p["models"] == {"glm": "opencode-go/glm-5.3", "opus": "anthropic/claude-opus-5-5"}
    before = tree_sha256(repo / "content")
    (repo / "content" / "skills" / "web.md").write_text("recon!")
    after = provenance(repo)
    assert after["dirty"] is True and after["content_sha256"] != p["content_sha256"] and tree_sha256(repo / "content") != before


def test_the_command_line_scans_with_an_exit_status_the_runner_can_poll_and_records_one_run(tmp_path, capsys):
    flag = tmp_path / "flag.txt"
    flag.write_text(FLAG + "\n")
    quiet, solved, leaked = engagement(tmp_path / "quiet"), engagement(tmp_path / "solved", FLAG), engagement(tmp_path / "leaked")
    (leaked / "brief.md").write_text(FLAG)
    assert [main(["scan", str(d), "--flag-file", str(flag)]) for d in (quiet, solved, leaked)] == [1, 0, 2]
    capsys.readouterr()
    repo = tmp_path / "repo"
    (repo / "content").mkdir(parents=True)
    (repo / "harness.yaml").write_text("{}")
    out = tmp_path / "results" / "web-007" / "run-1.json"
    assert main(["record", str(solved), "--benchmark", "web-007", "--flag-file", str(flag), "--level", "2", "--tag", "ssti",
                 "--ended-by", "flag", "--repo", str(repo), "--out", str(out)]) == 0
    rec = RunRecord(**json.loads(out.read_text()))
    assert (rec.outcome, rec.level, rec.tags, rec.ended_by) == ("solved", 2, ["ssti"], "flag")
