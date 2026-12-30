"""Which settings and scope a running session's calls decide by is the session's own read: `session.read`'s `terms`,
recorded as the worker's once a result told it what changed, never a control write of a tool thread. The Settings page
reads it, and what a run applied is read from the run's receipts."""
from __future__ import annotations

import json

import pytest
from fixtures.closeout_docs import _accepted
from fixtures.coordinator import coordinator, idle_runtime, lab
from fixtures.engyaml import edit_doc
from fixtures.frozen import frozen_cfg
from fixtures.heartbeat import live_heartbeat
from fixtures.ledger_seed import as_worker, helper_session, mk, ret, seed, spawn, stamp_of
from fixtures.pod import DirPod
from fixtures.web import command, seeded_client
from fixtures.web_settings import (
    no_docker,  # noqa: F401  (autouse)
    rows_of,
)
from fixtures.worker import caller, context_of, mcp_over, scaffolded, tool_text

from magi.commands import Ctx, execute
from magi.commands.runs import RunManager
from magi.engagement.deliverables import deliverable_set
from magi.engagement.loader import sync_ledger
from magi.state import EventStore, Refused, db
from magi.state import account as AC
from magi.state import invariants as INV
from magi.state import kinds as K
from magi.state import receipts as RC
from magi.state.views import plan as PL

ROW, OTHER = "10.0.0.5", "10.0.0.6"


def _narrowed(d, store, host: str = OTHER) -> int:
    """`host` excluded in engagement.yaml and recorded as the coordinator's reload records it; the record's position."""
    with edit_doc(d) as doc:
        doc["scope"].setdefault("out", []).append({"kind": "host", "value": host})
    sync_ledger(d, store, cfg=frozen_cfg())
    return store.log.last_position(("scope.add",))


@pytest.mark.parametrize("role, worker", [("handler", "w1"), ("scout", "scout-1")])
def test_a_session_told_a_narrowed_scope_records_its_own_read_of_it_and_no_control(tmp_path, role, worker):
    """The read is recorded once, under the session's own name and stamp: a control receipt from the tool's
    thread would lose the result of the call in a session served with no coordinator."""
    d = scaffolded(tmp_path / "e", mode="ctf", scope_in=(ROW, OTHER), seed=ROW)
    with EventStore(d) as store:
        if role != "handler":
            helper_session(store, role, ROW, worker)
        sync_ledger(d, store, cfg=frozen_cfg())
        call = caller(mcp_over(context_of(d, role, worker, store=store, scope_item=ROW), DirPod(tmp_path)))
        at = _narrowed(d, store)
        head = store.state["last_seq"]
        for n in range(2):
            text = tool_text(call("exec", command="id"))
            assert not text.startswith(("ERROR", "REFUSED")) and (f"scope.out +{OTHER}" in text) == (n == 0), text
        wrote = store.log.events(head)
        assert not {e["kind"] for e in wrote} & K.granted()
        assert [(e["kind"], e["actor"], e["stamp"]["session"], e["terms"]) for e in wrote] == [
            ("session.read", f"worker:{worker}", f"worker:{worker}", at)]
        [row] = [r for r in store.state["session_reads"] if r["worker_id"] == f"worker:{worker}"]
        assert (row["terms"], row["upto"]) == (at, 0)
        assert store.verify()


def test_a_result_records_the_terms_its_own_text_told_and_not_those_a_later_call_read(tmp_path):
    """Read as the result goes back, the position would mark as read a change no result had told."""
    third = "10.0.0.7"
    d = scaffolded(tmp_path / "e", mode="ctf", scope_in=(ROW, OTHER, third), seed=ROW)
    with EventStore(d) as store:
        sync_ledger(d, store, cfg=frozen_cfg())
        ctx, pod = context_of(d, "handler", "w1", store=store, scope_item=ROW), DirPod(tmp_path)
        call, run, later = caller(mcp_over(ctx, pod)), pod.run, []

        def meanwhile(*a, **kw):
            if not later:
                later.append(_narrowed(d, store, third))
                assert third in ctx.reread()                    # the other call, on its way
            return run(*a, **kw)
        pod.run = meanwhile
        first = _narrowed(d, store)
        text = tool_text(call("exec", command="id"))
        assert OTHER in text and third not in text

        def recorded() -> list[int]:
            return [e["terms"] for e in store.log.events(kinds=("session.read",)) if e.get("terms")]
        assert later[0] > first and recorded() == [first]
        assert third in tool_text(call("exec", command="id")) and recorded() == [first, *later]


@pytest.mark.parametrize("claim", [{"upto": 1}, {"upto": 0, "told": {"write marker": 1}},
                                   {"upto": 0, "worker_id": "worker:w2"}, {"upto": 0, "scope_item": OTHER}],
                         ids=["a cursor", "a decision told", "another session", "another row"])
def test_a_worker_records_of_a_read_only_the_terms_of_its_own_session(tmp_path, claim):
    """A worker's read moves no cursor, ends no gate and speaks for no other session: the texts a session was carried
    are the coordinator's to record, so no worker hides a steer or a decision from itself or another."""
    d = scaffolded(tmp_path / "e", mode="ctf", scope_in=(ROW, OTHER), seed=ROW)
    with EventStore(d) as store:
        seed(store, OTHER)
        spawn(store, OTHER, worker_id="worker:w2")
        own = {"kind": "session.read", "scope_item": ROW, "worker_id": "worker:w1", "upto": 0, "terms": 1}
        head = store.state["last_seq"]
        with pytest.raises(Refused, match="records the terms its own calls decide by|owns"):
            store.apply({**own, **claim}, actor="worker:w1", stamp=stamp_of(store, "worker:w1"))
        assert store.state["last_seq"] == head
        store.apply(own, actor="worker:w1", stamp=stamp_of(store, "worker:w1"))


def test_the_settings_page_names_the_sessions_whose_calls_read_a_setting_from_their_own_reads(tmp_path):
    """A read stays however many receipts follow; a reporter, which records none, stands as unread until it ends."""
    c, _root, d = seeded_client(tmp_path, browser=True)
    live_heartbeat(d, "running", running=(ROW,))
    with EventStore(d) as store:
        sync_ledger(d, store, cfg=frozen_cfg())
        store.runs.upsert_session(worker_id="reporter-1", role="reporter", binding="b", session_id="sess-2",
                                  status="working", scope_item=None)
        ctx = context_of(d, "handler", "handler-1", store=store, scope_item=ROW)
        assert ctx.in_force is not None
        (d / "transcripts").mkdir(exist_ok=True)
        for name in ("handler-1-sess-1", "reporter-1-sess-2"):
            (d / "transcripts" / f"{name}.served.json").write_text(json.dumps(
                {"scope_at": ctx.in_force.scope_at, "settings_at": ctx.in_force.settings_at}))

        def standing() -> tuple[list[str], list[str]]:
            mark = rows_of(c)["roe.proof_floor"]["mark"]
            return mark["read"], mark["unread"]
        assert command(c, "set", key="roe.proof_floor", value="low").status_code == 200
        assert standing() == ([], ["handler-1", "reporter-1"])
        assert "roe.proof_floor" in tool_text(caller(mcp_over(ctx, DirPod(tmp_path)))("exec", command="id"))
        assert standing() == (["handler-1"], ["reporter-1"])
        store.apply_many([RC.receipt(1, of="settings")] * db.TAIL_MAX)
        assert standing() == (["handler-1"], ["reporter-1"])


def test_another_sessions_read_of_the_terms_is_not_the_first_read_a_start_is_explained_by(tmp_path):
    """The scout's read before the handler's steer is read leaves the start's cause the steer."""
    with mk(tmp_path) as store:
        seed(store, ROW)
        spawn(store, ROW, worker_id="worker:w1", session_id="s1")
        ret(store, ROW, ending="error")
        store.apply({"kind": "steer", "scope_item": ROW, "text": "look at 8080"}, actor="operator")
        helper_session(store, "scout", ROW)
        spawn(store, ROW, worker_id="worker:w1", session_id="s1", producer="course")
        as_worker(store, {"kind": "session.read", "scope_item": ROW, "worker_id": "worker:scout-1", "upto": 0,
                          "terms": 1}, "worker:scout-1")
        store.apply({"kind": "session.read", "scope_item": ROW, "worker_id": "worker:w1",
                     "upto": store.state["steers"][0]["at"]})
        assert AC.account(INV.recorded(store))["sessions"]["handler"]["course"] == {"steer": 1}
        [start] = store.log.newest(("handler.spawn",), limit=1, scope_item=ROW)
        assert PL.start_data(start, store.log)["cause"] == "steer"


def test_a_rating_floor_raised_during_a_run_takes_a_findings_report_out_of_the_set_close_out_writes(tmp_path):
    """A bug bounty holds one accepted finding rated medium, so its set has a report of its own for it. The operator
    raises `deliverable.min_severity` to high; once the coordinator reloads, the set it reads holds none."""
    d = lab(tmp_path / "bugbounty", type_="bugbounty", mode="auto")
    c = coordinator(d, idle_runtime())
    _accepted(c, "medium bug", "medium", "evidence/f1.txt")
    c.close()                                            # no operator command runs under this coordinator's lock

    def reports() -> list[str | None]:
        return [x.finding for x in deliverable_set(c.work, c.eng.deliverable, c.store.state).docs if x.finding]
    assert reports() == ["F-001"]
    ctx = Ctx(root=tmp_path, eng_dir=d, source="cli", runs=RunManager(), cfg=frozen_cfg, docker=lambda: None)
    try:
        execute(ctx, "set", {"key": "deliverable.min_severity", "value": "high"})
    finally:
        ctx.close()
    c.reload_engagement()
    assert reports() == []


def test_a_run_receipts_each_new_settings_position_once_across_restarts(tmp_path):
    """A setting another front-end records is receipted by the next reload."""
    d = lab(tmp_path)
    seed(d, ROW).close()

    def receipts(store) -> list[int]:
        return [e["act"] for e in store.log.events(kinds=("receipt",)) if e["of"] == "settings"]
    c = coordinator(d, idle_runtime())
    c.reload_engagement()
    first = receipts(c.store)
    c.close()
    assert len(first) == 1
    c = coordinator(d, idle_runtime())
    try:
        c.reload_engagement()
        assert receipts(c.store) == first
        with edit_doc(d) as doc, EventStore(d) as other:
            doc.setdefault("roe", {})["proof_floor"] = "low"
            at = other.apply_many([{"kind": "setting.set", "key": "roe.proof_floor", "value": "low"}]).positions[-1]
        for _ in range(2):
            c.reload_engagement()
        assert receipts(c.store) == [*first, at]
    finally:
        c.close()
