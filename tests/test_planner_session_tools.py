"""The planner's session tools: what it is served, what a directive leaves in shadow, and the source reader."""
import json

import pytest
from fixtures import planner_session as PS
from fixtures.assistant import ScriptedRt, called
from fixtures.coordinator import SI, lab
from fixtures.ledger_seed import on_one_host, seed, seeded_store, turned
from fixtures.planner_session import OTHER, _direct, _ledger, _planner, _shadowed, _tools, _turn, _turns
from fixtures.pod import local_pod, write_tree
from fixtures.runtime import fake_hub  # noqa: F401  (autouse: an in-memory hub serves the tools)
from fixtures.worker import context_of, tools_of

from magi.config.schema import roles
from magi.coordinator import turns as TU
from magi.mcp import registry
from magi.mcp.hub import WorkerHub
from magi.mcp.worker import build_worker_mcp, make_exec
from magi.state import EventStore
from magi.state import rows as RW
from magi.state.metrics import metrics

seeded = PS.seeded  # the shared fixture of fixtures.planner_session, named here for pytest

LOOKUPS = {"ledger_view", "ledger_events", "coordinator_log", "read_engagement_file", "list_engagement_files"}
REPO = "/workspace/app"
ALIAS = "/workspace/alias"         # a repository whose checkout is a link to REPO's
STAGED = "/workspace/evidence"     # a repository whose tree holds the pod's provided credentials
SECRET = "password=Hunter2Secret!x9"


def test_the_planners_session_is_served_the_lookups_its_source_reader_its_directives_its_picture_and_propose(tmp_path):
    """No exec, write, pane, record, gate or hand-back tool, and no other role holds any of the planner's."""
    own = {"read_source_file", "picture", "classify"}
    assert registry.served("planner") == LOOKUPS | own | {"propose"} | TU.DIRECTIVES
    st = seeded_store(tmp_path / "ledger")
    ctx, _call = _tools(st, tmp_path)
    assert set(tools_of(build_worker_mcp(ctx))) == registry.served("planner")
    assert registry.served("planner", live=False) == registry.served("planner") - TU.DIRECTIVES       # outside a run
    assert {r for r in roles("session") if registry.served(r) & (LOOKUPS | {"propose"})} == {"planner"}
    assert {r for r in roles("session") if registry.served(r) & (TU.DIRECTIVES | own)} == {"planner"}


def test_the_events_of_a_target_are_found_however_many_others_were_recorded_since(seeded):
    d, st = seeded
    st.apply({"kind": "journal", "category": "target", "scope_item": SI, "text": "the oldest word"})
    st.apply_many([{"kind": "journal", "category": "target", "scope_item": OTHER, "text": f"n{i}"} for i in range(2001)])
    _ctx, call = _tools(st, d)
    assert "the oldest word" in call("ledger_events", target=SI)
    newest = call("ledger_events", limit=2).splitlines()
    assert ["n1999" in newest[0], "n2000" in newest[1], len(newest)] == [True, True, 2]


def test_an_order_may_come_from_a_lead_nobody_ruled_on_and_from_no_id_the_ledger_lacks(seeded):
    d, st = seeded
    st.apply({"kind": "lead.add", "scope_item": SI, "claim": "the export route may read another tenant's file",
              "saw": "the export route takes a file name", "topic": "other"}, actor="operator")
    _ctx, call = _tools(st, d)
    assert call("order", text="leave the export route alone", source="F-001") == "directed"
    assert call("order", text="leave it alone", source="F-002").startswith("REFUSED")


def test_a_lead_on_the_subject_of_an_open_one_is_recorded_once_the_planner_names_that_one_as_read(tmp_path):
    """Asked on a web application's row, of a lead that another row of its host was given."""
    d, st = _ledger(tmp_path)
    host, shop = on_one_host(st, SI)
    st.apply({"kind": "lead.add", "scope_item": host, "claim": "the export joins its filter into the query",
              "saw": "a 500 on a quote in the filter", "topic": "query"}, actor="operator")
    [held] = st.state["findings"]

    def lead(**given) -> str:
        TU.take(d, "what of the shop's search?")
        seen: list[str] = []
        args = {"row": shop, "claim": "the search takes a quote into its query", "basis": [held["id"]], "topic": "query", **given}
        turned(_planner(_direct(ScriptedRt({"opus": called(("lead", args), seen=seen)}), "lead"), d), st, TU.Said())
        return seen[0]
    said = lead()
    assert not said.startswith("REFUSED") and held["id"] in said and held["title"] in said and "`steer`" in said
    assert st.state["findings"] == [held]
    said = lead(apart=[held["id"]])
    assert not said.startswith("REFUSED"), said
    assert len(st.state["findings"]) == 2 and st.log.events(0, ["lead.add"])[-1]["apart"] == [held["id"]] and st.verify()


def test_a_valid_directive_is_journaled_and_leaves_the_snapshot_as_it_was(tmp_path):
    """In shadow the model is told nothing was applied; snapshot and map differ by the ledger position alone."""
    d, st = _ledger(tmp_path)
    seed(st, SI, OTHER)
    seen: list[str] = []
    rt = ScriptedRt({"opus": called(("ledger_view", {"lens": "brief"}),
                                    ("queue", {"rows": [OTHER, SI], "reason": "the second host is unworked"}),
                                    ("steer", {"row": SI, "text": "start with the API routes"}),
                                    ("ask", {"question": "Approve to test the second host first, deny to keep the order"}),
                                    seen=seen)}, cost=0.25)
    before_state, before_map = st.snapshot()
    before_map = dict(RW.materialised(before_map))
    _turn(rt, d, st)
    after_state, after_map = st.snapshot()
    after_map = dict(RW.materialised(after_map))
    assert after_state["last_seq"] > before_state["last_seq"]
    assert json.dumps([{**after_state, "last_seq": 0}, after_map], sort_keys=True) == json.dumps(
        [{**before_state, "last_seq": 0}, before_map], sort_keys=True)
    assert all(TU.SHADOWED in got for got in seen[1:]) and len(seen) == 4
    shadowed = _shadowed(st)
    assert [line.split()[:2] for line in shadowed] == [["shadow", "queue"], ["shadow", "steer"], ["shadow", "ask"]]
    assert OTHER in shadowed[0] and "start with the API routes" in shadowed[1]
    (turn,) = _turns(st)
    assert (turn["tool_calls"], turn["tool_refusals"], turn["directives"]) == (4, 0, 3)
    assert metrics(st)["planner_turns"] == {"host": {"turns": 1, "answered": 1, "seconds": turn["ms"] / 1000,
                                                      "tool_calls": 4, "tool_refusals": 0, "directives": 3,
                                                      "applied": 0, "refusals": 0, "cost_usd": 0.25}}


def test_an_invalid_directive_is_refused_to_the_model_and_journaled_as_refused(seeded):
    """The journal entry names the refused directive and nothing of its arguments or its reason."""
    d, st = seeded
    seen: list[str] = []
    rt = ScriptedRt({"opus": called(("stage", {"row": SI, "how": "replace", "of": 1, "objective": "x", "stop": "done"}),
                                    ("queue", {"rows": ["10.9.9.9"], "reason": "a row nobody seeded"}),
                                    ("meets", {"deadend": "DE-7", "condition": 1, "finding": "F-001", "reason": "it meets it"}),
                                    ("stage", {"row": SI, "how": "replace", "of": 1, "objective": "map the API", "stop": "mapped",
                                               "skill": "no-such-skill"}),
                                    seen=seen)})
    before = st.snapshot()
    _turn(rt, d, st)
    after = st.snapshot()
    assert all(got.startswith("REFUSED:") for got in seen) and len(seen) == 4
    assert "objective" in seen[0] and "10.9.9.9" in seen[1] and "DE-7" in seen[2] and "no-such-skill" in seen[3]
    assert _shadowed(st) == ["shadow refused stage", "shadow refused queue", "shadow refused meets",
                             "shadow refused stage"]
    assert {k: v for k, v in after[0].items() if k != "last_seq"} == {k: v for k, v in before[0].items() if k != "last_seq"}
    (turn,) = _turns(st)
    assert (turn["tool_calls"], turn["tool_refusals"], turn["directives"]) == (4, 4, 0)


@pytest.fixture
def source(tmp_path, monkeypatch):
    """A secret-gated repository over a real shell, with a secret, a binary file, VCS data and links in and out of it:
    (the planner's tool caller, the workspace)."""
    (tmp_path / "pod").mkdir()
    pod = local_pod(monkeypatch, tmp_path / "pod")
    st = seeded_store(tmp_path / "ledger", items=(REPO, ALIAS, STAGED, SI), type_="client", mode="supervised")
    for repo in (REPO, ALIAS, STAGED):
        st.apply({"kind": "scope.add", "section": "in", "entry_kind": "repo", "value": repo, "source": "engagement.yaml"})
    ws = tmp_path / "pod" / "workspace"
    write_tree(ws / "app", {"src/auth.py": "def check(key):\n    return key == MASTER\n",
                            "src/settings.py": f"DEBUG = True\n{SECRET}\n", "logo.bin": b"\x00\x01BINARY-TEXT",
                            ".git/config": "[remote]\n\turl = VCS-TEXT\n"})
    write_tree(ws, {"outside.txt": "OUTSIDE-TEXT\n", "evidence/provided/db.password": "PROVIDED-TEXT\n",
                    "evidence/notes.txt": "a note\n"})
    (ws / "alias").symlink_to(ws / "app")
    (ws / "app" / "inside.py").symlink_to(ws / "app" / "src" / "auth.py")
    (ws / "app" / "out.txt").symlink_to(ws / "outside.txt")
    (ws / "app" / "linked").symlink_to(ws / "app" / "src")
    return _tools(st, tmp_path, pod.adopt(make_exec(st, "local-pod")))[1], ws


def test_the_source_reader_reads_a_repository_file_by_its_path_and_refuses_each_way_out(source):
    """A hard-coded password is read, on a secret-gated engagement too."""
    call, _ws = source
    assert call("read_source_file", repo=REPO, path="src/auth.py") .startswith("def check(key):")
    assert call("read_source_file", repo=REPO, path="./src//auth.py", offset=2, limit=1).startswith("    return key == MASTER")
    assert "Hunter2Secret" in call("read_source_file", repo=REPO, path="src/settings.py")
    for path in ("/etc/hostname", "../outside.txt", "src/../../outside.txt", "inside.py", "out.txt", "linked/auth.py",
                 "src", "src/missing.py", "logo.bin", ".git/config"):
        got = call("read_source_file", repo=REPO, path=path)
        assert got.startswith(("REFUSED:", "ERROR:")), (path, got)
        assert not any(text in got for text in ("OUTSIDE-TEXT", "def check", "BINARY-TEXT", "VCS-TEXT")), (path, got)
    for path in ("/etc/hostname", "../outside.txt", "inside.py", "out.txt", "linked/auth.py", ".git/config"):
        assert call("read_source_file", repo=REPO, path=path).startswith("REFUSED:"), path
    assert call("read_source_file", repo=SI, path="src/auth.py").startswith("REFUSED:")


def test_the_source_reader_reads_no_linked_checkout_or_provided_secret(source):
    """The neighbours of a provided credential are read."""
    call, _ws = source
    linked = call("read_source_file", repo=ALIAS, path="src/auth.py")
    assert linked.startswith("REFUSED:") and "def check" not in linked
    provided = call("read_source_file", repo=STAGED, path="provided/db.password")
    assert provided.startswith("REFUSED:") and "PROVIDED-TEXT" not in provided
    assert call("read_source_file", repo=STAGED, path="notes.txt").startswith("a note")


def test_the_hub_serves_role_planner_to_the_planners_own_session_alone(tmp_path):
    d = lab(tmp_path, hosts=(SI,))
    with pytest.raises(ValueError, match="planner"):
        WorkerHub(context_of(d, "planner", scope_item=None))
    st = EventStore(d)
    assert WorkerHub(_tools(st, d)[0]).ctx.role == "planner"
