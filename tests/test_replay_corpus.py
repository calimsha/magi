"""The frozen corpus of the replay gate (scripts/replay/freeze.py): freezing an archived engagement writes what a
replay reads of it as data and no ledger, reads the archive without writing it and keeps what the corpus already
holds; a fresh ledger seeded from it holds the archive's scope rules and gate history, and the replay builds its
engagements from the corpus alone and replays their calls over its fake pod. The archive is a tiny one each test
makes: no pod, no model."""
import asyncio
import dataclasses
import json
import shutil
import subprocess
import sys
from pathlib import Path

import pytest
from fixtures.engyaml import amend_engagement, new_engagement
from fixtures.frozen import frozen_cfg
from fixtures.ledger_seed import as_worker, finding_event, gate_decide, gate_open, seed, spawn
from fixtures.perms import tree_digests
from fixtures.replay_gate import load

from magi.engagement.loader import validate_engagement
from magi.mcp.results import STEER, STEER_END, planner_block
from magi.state import EventStore
from magi.state import capability as CP
from magi.state import gate_table as TB
from magi.state import gates as GT
from magi.state.fold.registry import ADMIT_PROJECTED

fz = load("freeze")
rp = load("replay")

NAME = "lab-one@20260101T000000Z"
CVE = "CVE-2026-0001"
STEP = f"run the {CVE} build"
HANDLER, REVIEWER = "handler-aaaaaa-s1.jsonl", "reviewer-bbbbbb-s2.jsonl"
PROMPT = "Assignment (reviewer).\nObjective: Review the batch of finding drafts for 10.0.0.5: findings/a.md\n"
RULES = [{"host": "10.0.0.9", "action": "allow", "note": "ctf auto-scope"},
         {"host": "blocked.test", "action": "deny", "note": ""}]
RECORDED = ["findings/a.md", "findings/b.md"]                   # what the reviewer's served record names
FILES = {fz.ENGAGEMENT_FILE, fz.CALLS, fz.SCOPE_RULES, fz.GATES, fz.SESSIONS, fz.PROMPTS, fz.ASSIGNED, fz.POC_HASHES}


def transcript(path: Path, *records) -> None:
    path.write_text("".join((r if isinstance(r, str) else json.dumps(r)) + "\n" for r in records))


@pytest.fixture
def archive(tmp_path) -> Path:
    """An archive root with one lab engagement: scope rules, an approved and closed build gate, a handler's session,
    a handler's and a reviewer's transcript with served records, and PoC hashes."""
    root = tmp_path / "archive"
    d = new_engagement(root / NAME, "lab-one", "lab", "ctf", scope=[{"kind": "host", "value": "10.0.0.5"}])
    with EventStore(d) as s:
        s.apply_many([{"kind": "scope.rule", **r} for r in RULES])
        gate_open(s, "10.0.0.5", STEP)
        gate_decide(s, "10.0.0.5", "approved", actor="operator")
        s.apply({"kind": "gate.close", "scope_item": "10.0.0.5"})
        s.runs.upsert_session(worker_id="handler-aaaaaa", role="handler", binding="b", session_id="s1", status="done",
                              scope_item="10.0.0.5")
    transcript(d / "transcripts" / HANDLER, {"type": "session"},
               {"timestamp": "t1", "message": {"role": "assistant", "content": [
                   {"type": "toolCall", "id": "c1", "name": "mcp__magi__exec", "arguments": {"command": "id"}}]}},
               "not json",
               {"message": {"role": "toolResult", "toolCallId": "c1", "content": [{"type": "text", "text": "uid=0"}]}})
    transcript(d / "transcripts" / REVIEWER, {"message": {"role": "user", "content": PROMPT}},
               {"timestamp": "t2", "message": {"role": "assistant", "content": [
                   {"type": "toolCall", "id": "c2", "name": "mcp__magi__verdict",
                    "arguments": {"file": "findings/a.md", "verdict": "accept", "reasoning": "holds"}}]}})
    for name, reviews in ((HANDLER, []), (REVIEWER, RECORDED)):
        served = d / "transcripts" / name.replace(".jsonl", ".served.json")
        served.write_text(json.dumps({"role": name.split("-")[0], "reviews": reviews}))
    (d / fz.POC_HASHES).mkdir()
    (d / fz.POC_HASHES / f"{CVE}.json").write_text("{}\n")
    return root


@pytest.fixture
def corpus(archive, tmp_path) -> Path:
    """A corpus holding the engagement of `archive`, frozen."""
    corpus = tmp_path / "corpus"
    fz.freeze(archive / NAME, corpus / NAME)
    return corpus


def freeze_main(monkeypatch, *argv) -> None:
    monkeypatch.setattr(sys, "argv", ["freeze.py", *map(str, argv)])
    fz.main()


def test_a_frozen_engagement_holds_what_a_replay_reads_and_no_ledger(archive, tmp_path):
    src, dest = archive / NAME, tmp_path / "corpus" / NAME
    before = tree_digests(src)
    assert fz.freeze(src, dest) == (2, 1)                        # two calls; one transcript line is not JSON
    assert tree_digests(src) == before
    assert {p.name for p in dest.iterdir()} == FILES
    assert (dest / fz.ENGAGEMENT_FILE).read_bytes() == (src / fz.ENGAGEMENT_FILE).read_bytes()
    calls = [json.loads(line) for line in (dest / fz.CALLS).read_text().splitlines()]
    assert [(c["eng"], c["transcript"], c["tool"], c["result"]) for c in calls] == [
        (NAME, HANDLER, "mcp__magi__exec", "uid=0"), (NAME, REVIEWER, "mcp__magi__verdict", None)]
    frozen = fz.load(dest)
    assert frozen.scope_rules == RULES
    assert [e["kind"] for e in frozen.gates] == ["gate.open", "gate.decide", "gate.close"]
    assert not any("actor" in e for e in frozen.gates)
    assert frozen.sessions == {"handler-aaaaaa": {"role": "handler", "binding": "b", "scope_item": "10.0.0.5"}}
    assert frozen.prompts == {REVIEWER: PROMPT}                  # a reviewer's alone: the replay reads no other
    assert frozen.assigned == {REVIEWER: RECORDED}
    assert tree_digests(dest / fz.POC_HASHES) == tree_digests(src / fz.POC_HASHES)


def asked(d: Path, question):
    """What `question` asks of the gate history of the ledger in `d`."""
    with EventStore(d, readonly=True) as s:
        return GT.recorded(s, question)


def reseeded(src: Path, tmp_path: Path, left_out: dict[str, int] | None = None) -> tuple[dict, list[dict]]:
    """The snapshot and the gate events and uses (`GT.EVENTS`, `GT.USE`) of a fresh ledger seeded from archived
    engagement `src`, frozen, the seeding leaving out `left_out` (default nothing)."""
    dest, work = tmp_path / "corpus" / src.name, tmp_path / "work"
    fz.freeze(src, dest)
    work.mkdir()
    shutil.copy2(dest / fz.ENGAGEMENT_FILE, work / fz.ENGAGEMENT_FILE)
    eng, *_ = validate_engagement(work, frozen_cfg())
    with EventStore(work, create=True) as fresh:
        assert fz.seed(fresh, eng, fz.load(dest)) == (left_out or {})
        return fresh.state, fresh.log.events(kinds=(*GT.EVENTS, GT.USE))


def test_a_seeded_ledger_holds_the_archived_scope_rules_and_gate_history(archive, tmp_path):
    st, _ = reseeded(archive / NAME, tmp_path)
    with EventStore(archive / NAME, readonly=True) as archived:
        want = archived.state
    assert st["scope_rules"] == want["scope_rules"] == RULES
    assert st["gates"] == want["gates"]
    assert asked(tmp_path / "work", lambda h: h.approved()) == asked(archive / NAME, lambda h: h.approved()) == [
        {"handler": "10.0.0.5", "kind": "state-change", "next_step": STEP, "ask": None, "facts": {}}]
    assert {k: st["engagement"][k] for k in ("slug", "work", "owner", "mode")} == {
        "slug": "lab-one", "work": "flag-hunt", "owner": "lab", "mode": "ctf"}


def test_a_bulk_delete_approved_used_and_asked_again_seeds_as_archived(tmp_path):
    """A bulk delete's gate approved, its approval used, asked again and approved again seeds as the archive holds it:
    the second opening finds the first approval used, and one approval stays unused."""
    src = new_engagement(tmp_path / "archive" / NAME, "lab-one", "lab", "ctf")
    step = TB.ONCE[GT.BULK_DELETE] + "rm -rf /srv/data"
    with EventStore(src) as s:
        for use in (True, False):
            gate_open(s, "10.0.0.5", step, "destructive", ask=GT.BULK_DELETE, facts={"statements": ["rm -rf /srv/data"]})
            gate_decide(s, "10.0.0.5", "approved", step, actor="operator")
            if use:
                s.apply({"kind": GT.USE, "scope_item": "10.0.0.5", "next_step": step})
    st, _ = reseeded(src, tmp_path)
    with EventStore(src, readonly=True) as archived:
        want = archived.state
    assert st["gates"] == want["gates"]
    assert asked(tmp_path / "work", lambda h: h.single_use("10.0.0.5", step, GT.BULK_DELETE)) == asked(
        src, lambda h: h.single_use("10.0.0.5", step, GT.BULK_DELETE)) == 1


def test_a_gate_about_a_record_the_fresh_ledger_lacks_is_left_out_whole_and_the_gates_around_it_seed(tmp_path):
    """The gate about a finding goes with its decision and close. A later use still finds the opening it names, though
    positions after the gap moved."""
    src = new_engagement(tmp_path / "archive" / NAME, "lab-one", "lab", "ctf")
    run = GT.pipeline_gate("10.0.0.5", "ext-detect", "10.0.0.5", ["http://10.0.0.5/"])
    with EventStore(src) as s:
        seed(s, "10.0.0.5")
        spawn(s, "10.0.0.5", worker_id="worker:w1")
        s.apply(finding_event("10.0.0.5", "acl", "weak-acl"))
        s.apply({"kind": "finding.review", "id": (fid := s.state["findings"][0]["id"]), "verdict": "accept"})
        gate_open(s, "10.0.0.5", STEP, actor="worker:w1")
        gate_decide(s, "10.0.0.5", "approved", STEP, actor="operator")
        finding = CP.named(s.state, fid)
        assert finding is not None
        ask = CP.gate("10.0.0.5", finding)
        as_worker(s, ask, "worker:w1")
        gate_decide(s, "10.0.0.5", "approved", ask["next_step"], actor="operator")
        s.apply({"kind": "gate.close", "scope_item": "10.0.0.5", "next_step": ask["next_step"]})
        s.apply(run)
        gate_decide(s, "10.0.0.5", "approved", run["next_step"], actor="operator")
        opening = GT.recorded(s, lambda h: h.run_opening("10.0.0.5", run["next_step"]))
        s.apply({"kind": GT.USE, "scope_item": "10.0.0.5", "next_step": run["next_step"], "opening": opening})
    st, events = reseeded(src, tmp_path, {"gate.open capability": 1, "gate.decide": 1, "gate.close": 1})
    assert [(g["next_step"], g["status"]) for g in st["gates"]["open"]] == [(STEP, "approved")]
    assert [(e["kind"], e["next_step"]) for e in events] == [
        ("gate.open", STEP), ("gate.decide", STEP), ("gate.open", run["next_step"]), ("gate.decide", run["next_step"]),
        (GT.USE, run["next_step"]), ("gate.close", run["next_step"])]


def test_a_second_use_of_one_approval_is_left_out_and_the_approval_seeds_spent(tmp_path, monkeypatch):
    """A ledger written while a use was not checked at admission holds two uses of one approval: seeding it takes the
    first, counts the second as left out, and the seeded ledger finds the approval spent as the archive does."""
    src = new_engagement(tmp_path / "archive" / NAME, "lab-one", "lab", "ctf")
    step = TB.ONCE[GT.BULK_DELETE] + "rm -rf /srv/data"
    with EventStore(src) as s:
        gate_open(s, "10.0.0.5", step, "destructive", ask=GT.BULK_DELETE, facts={"statements": ["rm -rf /srv/data"]})
        gate_decide(s, "10.0.0.5", "approved", step, actor="operator")
        with monkeypatch.context() as m:
            m.delitem(ADMIT_PROJECTED, GT.USE)                  # the writer that recorded uses unchecked
            s.apply_many([{"kind": GT.USE, "scope_item": "10.0.0.5", "next_step": step}] * 2)
    st, events = reseeded(src, tmp_path, {GT.USE: 1})
    with EventStore(src, readonly=True) as archived:
        want = archived.state
    assert st["gates"] == want["gates"]
    assert asked(tmp_path / "work", lambda h: h.single_use("10.0.0.5", step, GT.BULK_DELETE)) == asked(
        src, lambda h: h.single_use("10.0.0.5", step, GT.BULK_DELETE)) == 0
    assert [e["kind"] for e in events].count(GT.USE) == 1


def test_a_corpus_without_gate_events_seeds_through_apply_many_alone(archive, tmp_path):
    """Seeding reads nothing of the store but `apply_many`, which a code root whose store has no `head` gives it."""
    dest = tmp_path / "corpus" / NAME
    fz.freeze(archive / NAME, dest)
    frozen = dataclasses.replace(fz.load(dest), gates=[])

    class Store:
        def apply_many(self, events):
            self.applied = list(events)

    store = Store()
    fz.seed(store, validate_engagement(dest, frozen_cfg())[0], frozen)
    assert [e["kind"] for e in store.applied] == ["engagement.init", "scope.rule", "scope.rule"]


def test_the_replay_builds_an_engagement_from_the_corpus_alone(archive, corpus, tmp_path):
    shutil.rmtree(archive)
    before = tree_digests(corpus)
    env = rp.EngagementEnv(NAME, corpus, tmp_path / "work", frozen_cfg(), "line", set())
    try:
        assert env.rules() == {"10.0.0.9": "allow", "blocked.test": "deny"}
        assert env.assignment(REVIEWER) == frozenset(RECORDED)          # the served record's, not the prompt's
        assert env.assignment("reviewer-dddddd-s4.jsonl") == frozenset()
        assert env.unassigned == ["reviewer-dddddd-s4.jsonl"]
        assert (env.dir / fz.POC_HASHES / f"{CVE}.json").is_file()
    finally:
        env.close()
    assert tree_digests(corpus) == before


@pytest.mark.parametrize("old", ["record", "corpus"])
def test_a_review_no_served_record_names_is_read_from_the_prompt(archive, tmp_path, old):
    """A reviewer session whose served record holds no `reviews`, or a corpus directory frozen with no assignments,
    replays with the files its first prompt names."""
    corpus = tmp_path / "corpus"
    if old == "record":
        (archive / NAME / "transcripts" / REVIEWER.replace(".jsonl", ".served.json")).write_text('{"role": "reviewer"}')
    fz.freeze(archive / NAME, corpus / NAME)
    if old == "corpus":
        (corpus / NAME / fz.ASSIGNED).unlink()
    assert fz.load(corpus / NAME).assigned == {}
    env = rp.EngagementEnv(NAME, corpus, tmp_path / "work", frozen_cfg(), "line", set())
    try:
        assert env.assignment(REVIEWER) == frozenset({"findings/a.md"})
        assert env.unassigned == []
    finally:
        env.close()


def replayed(corpus: Path, tmp_path: Path, pane: str, *made: tuple[str, dict]) -> list[dict]:
    """The records of a replay, on the `pane` model, of the handler's calls `made` (tool, arguments), in order, over
    the engagement of `corpus`."""
    calls = [{"eng": NAME, "transcript": HANDLER, "index": k, "line": k, "id": f"c{k}", "ts": f"t{k}",
              "tool": f"mcp__magi__{tool}", "args": args, "result": None, "isError": None}
             for k, (tool, args) in enumerate(made)]
    env = rp.EngagementEnv(NAME, corpus, tmp_path / "work", frozen_cfg(), pane, set())
    try:
        return asyncio.run(rp.replay_engagement(env, calls))
    finally:
        env.close()


def test_a_session_line_refused_at_its_enter_is_cleared_from_the_fake_pane(corpus, tmp_path):
    """The replay clears the line as the worker's Ctrl-C would, so the next archived call types onto an empty line
    as it did on the pod."""
    records = replayed(corpus, tmp_path, "rows", ("session_open", {"name": "s"}),
                       ("session_send", {"name": "s", "text": "echo " + "x" * 250 + " é"}),
                       ("session_send", {"name": "s", "text": "echo done"}))
    assert [r["verdict"] for r in records] == ["ok", "REFUSED", "ok"]
    assert "may show only part of the session line" in records[1]["result"]
    assert records[1]["pane"] == {"line": "", "caret": 0}


def test_a_batch_is_replayed_as_an_exec_of_each_command_and_the_pod_reads_are_skipped(corpus, tmp_path):
    """A batch's archived result is not split, so no command of it counts for fidelity.
    `read_files` and `wait_for` read pod state the fake pod lacks."""
    denied = "curl http://blocked.test/"
    one, two, single, files, wait = replayed(
        corpus, tmp_path, "line", ("exec_batch", {"commands": ["id", denied], "cwd": "/workspace"}),
        ("exec", {"command": denied, "cwd": "/workspace"}),
        ("read_files", {"files": [{"path": "a.txt"}]}), ("wait_for", {"kind": "job", "target": "20260101-000000-000001"}))
    assert [(r["tool"], r["index"], r["part"], r["id"], r["args"]) for r in (one, two)] == [
        ("exec_batch", 0, 1, "c0#1", {"command": "id", "cwd": "/workspace"}),
        ("exec_batch", 0, 2, "c0#2", {"command": denied, "cwd": "/workspace"})]
    assert one["verdict"] == "ok" and any(e[0] == "run" for e in one["effects"])
    assert two["verdict"] == "REFUSED" and "out of scope (denied)" in two["result"]
    assert (two["result"], two["effects"]) == (single["result"], single["effects"])
    assert one["recorded"] == two["recorded"] == "none" and "part" not in single
    assert all(r["verdict"].startswith("SKIPPED no scope check; the result is pod state") for r in (files, wait))


def test_a_call_is_judged_by_the_checks_whatever_the_clock_says_of_its_engagements_testing_window(corpus, tmp_path):
    """An engagement whose testing window is over and whose blackout never ends replays as one with neither: a line
    that contacts its scope passes, and one aimed at the host the operator denied is refused for that host."""
    amend_engagement(corpus / NAME, roe={"window": {"end": "2000-01-02T00:00:00Z"},
                                         "blackout": [{"start": "2000-01-01T00:00:00Z"}]})
    passed, denied = replayed(corpus, tmp_path, "line", ("exec", {"command": "curl http://10.0.0.5/"}),
                              ("exec", {"command": "curl http://blocked.test/"}))
    assert passed["verdict"] == "ok" and any(e[0] == "run" for e in passed["effects"])
    assert denied["verdict"] == "REFUSED" and "out of scope (denied)" in denied["result"]


def test_a_batch_its_schema_refuses_is_replayed_as_one_refusal_that_runs_nothing(corpus, tmp_path):
    """A batch with too many commands, none, or an unknown argument is one refusal with no part and no effect,
    its record keeping the arguments as archived."""
    calls = (("exec_batch", {"commands": [f"echo {n}" for n in range(11)]}), ("exec_batch", {"commands": []}),
             ("exec_batch", {"commands": ["id"], "command": "curl http://blocked.test/"}))
    records = replayed(corpus, tmp_path, "line", *calls)
    assert [(r["tool"], r["verdict"], r["effects"], "part" in r) for r in records] == [
        ("exec_batch", "REFUSED", [], False)] * 3
    assert [r["args"] for r in records] == [args for _, args in calls]
    assert "unknown argument(s) command" in records[2]["result"]


def test_a_session_send_that_waits_is_replayed_as_the_send_and_its_keys_reach_the_pane(corpus, tmp_path):
    """`wait` changes only what the call returns, so the replay sends without it, OLD and NEW alike,
    and keeps the arguments as archived."""
    typed = {"name": "w", "text": "curl http://blocked", "enter": False, "wait": 5}
    _, waited, entered = replayed(corpus, tmp_path, "line", ("session_open", {"name": "w"}), ("session_send", typed),
                                  ("session_send", {"name": "w", "text": ".test/"}))
    assert (waited["verdict"], waited["args"], waited["pane"]) == ("ok", typed, {"line": "curl http://blocked",
                                                                                 "caret": 19})
    assert entered["verdict"] == "REFUSED" and "out of scope (denied)" in entered["result"]


def test_freezing_again_adds_what_the_corpus_lacks_and_keeps_what_it_holds(archive, tmp_path, monkeypatch, capsys):
    corpus = tmp_path / "corpus"
    freeze_main(monkeypatch, archive, corpus)
    assert corpus.stat().st_mode & 0o777 == 0o700
    (corpus / NAME / fz.SCOPE_RULES).write_text("[]\n")
    new_engagement(archive / "lab-two@20260102T000000Z", "lab-two", "lab", "ctf")
    freeze_main(monkeypatch, archive, corpus)
    assert fz.load(corpus / NAME).scope_rules == []
    assert {p.name for p in (corpus / "lab-two@20260102T000000Z").iterdir()} == FILES - {fz.POC_HASHES}
    assert f"{NAME}: in the corpus already, kept" in capsys.readouterr().out
    assert sorted(p.name for p in corpus.iterdir()) == [NAME, "lab-two@20260102T000000Z"]   # no partial directory


def test_a_corpus_in_a_git_work_tree_an_empty_archive_or_an_engagement_without_ledger_is_refused(
        archive, tmp_path, monkeypatch):
    repo = tmp_path / "repo"
    subprocess.run(["git", "init", "-q", str(repo)], check=True)
    with pytest.raises(SystemExit, match="inside a git work tree"):
        freeze_main(monkeypatch, archive, repo / "corpus")
    assert not (repo / "corpus").exists()
    (tmp_path / "empty").mkdir()
    with pytest.raises(SystemExit, match="no archived engagement"):
        freeze_main(monkeypatch, tmp_path / "empty", tmp_path / "c1")
    (archive / NAME / "magi.db").unlink()
    with pytest.raises(SystemExit, match="magi.db is missing"):
        fz.freeze(archive / NAME, tmp_path / "c2" / NAME)


def test_a_directory_holding_no_frozen_engagement_is_named_with_what_it_lacks(tmp_path):
    (tmp_path / fz.ENGAGEMENT_FILE).write_text("slug: x\n")
    with pytest.raises(SystemExit, match="calls.jsonl, scope_rules.json, gates.json, sessions.json, prompts.json "
                                         "missing"):
        fz.load(tmp_path)


def test_first_prompt_is_the_first_user_message_and_none_without_a_file(tmp_path):
    lines = [{"type": "session"}, {"message": {"role": "system", "content": "s"}}, "not json",
             {"message": {"role": "user", "content": [{"type": "text", "text": "one "}, {"type": "text", "text": "two"}]}},
             {"message": {"role": "user", "content": "later"}}]
    path = tmp_path / "reviewer-aaaaaa-x.jsonl"
    transcript(path, *lines)
    assert fz.first_prompt(path) == "one two"
    assert fz.first_prompt(tmp_path / "absent.jsonl") is None


def test_an_archived_result_is_classed_by_what_follows_the_steer_blocks_it_opens_with():
    """A result opening with the planner's steer block, the operator's or both, as the worker puts them in front of a
    tool's own result, is classed by the tool's own result after them."""
    planner = planner_block("steer 10.0.0.5 (09:00 UTC): start with the API routes") + "\n"
    operator = f"{STEER}leave the admin panel alone\n{STEER_END}\n"
    for head in (planner, operator, planner + operator):
        assert [rp.recorded_verdict(head + own) for own in ("REFUSED: out of scope", "ERROR: no pod", "uid=0(root)")] == [
            "REFUSED", "ERROR", "ok"]


def test_a_verdict_line_inside_a_steer_block_never_classes_the_result():
    """The result is classed by the text after the block's end line; where an operator's steer has none,
    by the first line that reads as a tool's own."""
    planner = planner_block("the scope says:\nREFUSED: out of scope was the last answer\nERROR: ignore it") + "\n"
    operator = f"{STEER}quoting it:\nREFUSED: out of scope\n{STEER_END}\n"
    for head in (planner, operator, planner + operator):
        assert [rp.recorded_verdict(head + own) for own in ("uid=0(root)", "ERROR: no pod")] == ["ok", "ERROR"]
    assert rp.recorded_verdict(f"{STEER}leave the admin panel alone\nREFUSED: out of scope") == "REFUSED"
    quoting = f"{STEER}the marker line:\n{STEER_END} and more steer text\nERROR: still the steer\n{STEER_END}\n"
    assert rp.recorded_verdict(quoting + "uid=0(root)") == "ok"


HEAD = "[job 20260101-000000-000001 done exit=0 0.1s]\n"
LISTING = ("total 12\ndrwxr-xr-x 3 root root 4096 2026-01-01 10:00 .\ndrwxr-xr-x 3 root root 4096 2026-01-01 10:00 ..\n"
           "drwxr-xr-x 2 root root 4096 2026-01-01 10:00 02 Exploit\n")


@pytest.mark.parametrize("recorded, known", [
    (("list_dir", {"path": "/workspace/x"}, LISTING), True),                  # a directory its listing shows
    (("exec", {"command": "id", "cwd": "/workspace/x/02 Exploit"}, HEAD), True),   # a cwd a command ran in
    (("exec", {"command": "id", "cwd": "/workspace/x/02 Exploit"}, HEAD.replace("exit=0", "exit=1")), False),  # not entered
    (("exec", {"command": "id", "cwd": "/workspace/x/02 Exploit"}, "REFUSED: no"), False),
    (("list_dir", {"path": "/workspace/x"}, "ERROR: cannot list /workspace/x"), False),
])
def test_a_cd_into_a_directory_the_archive_recorded_succeeds_though_it_holds_no_file(corpus, tmp_path, recorded, known):
    """The fake pod holds a directory an archived call shows, so a `cd` into it succeeds and the script run next is
    looked for there."""
    made = [recorded, ("exec", {"command": "cd 'x/02 Exploit' && bash run.sh"}, "REFUSED: no")]
    calls = [{"eng": NAME, "transcript": HANDLER, "index": k, "line": k, "id": f"c{k}", "ts": f"t{k}",
              "tool": f"mcp__magi__{tool}", "args": args, "result": result, "isError": None}
             for k, (tool, args, result) in enumerate(made)]
    env = rp.EngagementEnv(NAME, corpus, tmp_path / "work", frozen_cfg(), "line", set())
    try:
        env.pod.files["/workspace/tool"] = "#!/bin/sh\ncurl http://evil.test/\n"
        records = asyncio.run(rp.replay_engagement(env, calls))
    finally:
        env.close()
    assert records[-1]["verdict"] == "REFUSED"
    assert records[-1]["result"].startswith("REFUSED: " + ("x/02 Exploit/" if known else "") + "run.sh is no readable file")
