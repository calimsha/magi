"""What a running session's calls decide by is read from the ledger at each call (S1, S2, S5). A handler's context is
built as a coordinator-run session's is; an edit of engagement.yaml is recorded, the session's next call reads it,
and its result tells what changed once."""
from datetime import UTC, datetime, timedelta

import pytest
from fixtures.content import real_skills
from fixtures.engyaml import edit_doc
from fixtures.frozen import frozen_cfg
from fixtures.ledger_seed import seed as seed_rows
from fixtures.linecheck_scope import passed
from fixtures.worker import context_of, refusal, scaffolded

from magi.engagement.loader import EngagementError, sync_ledger, validate_engagement
from magi.mcp import worker as W
from magi.mcp.worker import worker_context
from magi.state import EventStore

ROW, OTHER = "10.0.0.5", "10.0.0.6"
LINE = f"curl -s http://{OTHER}/"
NOW = datetime.now(UTC)


def _stamp(t: datetime) -> str:
    return t.strftime("%Y-%m-%dT%H:%M:%SZ")


def _scope_out(doc: dict) -> None:
    doc["scope"].setdefault("out", []).append({"kind": "host", "value": OTHER})


def _blackout(doc: dict) -> None:
    doc.setdefault("roe", {})["blackout"] = [{"start": _stamp(NOW - timedelta(hours=1)),
                                              "end": _stamp(NOW + timedelta(hours=1))}]


def _refuse(doc: dict) -> None:
    doc["scope"]["unknown_hosts"] = "refuse"


def _floor(doc: dict) -> None:
    doc.setdefault("roe", {})["proof_floor"] = "low"


def _supervised(doc: dict) -> None:
    doc["mode"] = "supervised"


def _scan(doc: dict) -> None:
    doc.setdefault("roe", {}).setdefault("scan", {})["default_credentials"] = "off"


# (the edit, what the session reads before it, what it reads after)
CASES = [
    pytest.param(_scope_out, lambda ctx: refusal(passed, ctx, LINE) is None,
                 lambda ctx: "excludes" in (refusal(passed, ctx, LINE) or ""), id="scope.out"),
    pytest.param(_blackout, lambda ctx: ctx.roe_refusal() is None, lambda ctx: ctx.roe_refusal() is not None,
                 id="roe.blackout"),
    pytest.param(_refuse, lambda ctx: ctx.scope_unknown != "refuse", lambda ctx: ctx.scope_unknown == "refuse",
                 id="scope.unknown_hosts"),
    pytest.param(_floor, lambda ctx: ctx.proof_floor != "low", lambda ctx: ctx.proof_floor == "low",
                 id="roe.proof_floor"),
    pytest.param(_scan, lambda ctx: ctx.pipeline_policy.scan.default_credentials != "off",
                 lambda ctx: ctx.pipeline_policy.scan.default_credentials == "off", id="roe.scan"),
    pytest.param(_supervised, lambda ctx: "cred-use" in ctx.auto_gates, lambda ctx: "cred-use" not in ctx.auto_gates,
                 id="mode: the gate kinds approved on record"),
]


def _session(tmp_path, **kw):
    d = scaffolded(tmp_path / "e", mode="ctf", scope_in=(ROW, OTHER), unknown_hosts="allow")
    store = EventStore(d)
    seed_rows(store, ROW)
    sync_ledger(d, store, cfg=frozen_cfg())
    return d, store, context_of(d, "handler", "w1", store=store, scope_item=ROW, **kw)


@pytest.mark.parametrize("edit, before, after", CASES)
def test_an_edit_the_coordinator_recorded_binds_the_running_sessions_next_call(tmp_path, edit, before, after):
    d, store, ctx = _session(tmp_path)
    assert ctx.reread() == "" and before(ctx)
    with edit_doc(d) as doc:
        edit(doc)
    assert before(ctx)                                     # an edit the ledger does not record binds nothing yet
    sync_ledger(d, store, cfg=frozen_cfg())
    told = ctx.reread()
    assert after(ctx) and told.startswith("In force for your calls from ledger #")
    ctx.told_in_force(told)
    assert ctx.reread() == "" and after(ctx)               # told once


def test_a_widening_reaches_the_running_session_the_same_way(tmp_path):
    d, store, ctx = _session(tmp_path)
    with edit_doc(d) as doc:
        _scope_out(doc)
    sync_ledger(d, store, cfg=frozen_cfg())
    ctx.reread()
    assert refusal(passed, ctx, LINE) is not None
    with edit_doc(d) as doc:
        doc["scope"]["out"] = []
    sync_ledger(d, store, cfg=frozen_cfg())
    assert f"scope.out -{OTHER}" in ctx.reread()
    assert refusal(passed, ctx, LINE) is None


def test_the_advisory_hosts_are_those_of_the_configuration_the_run_last_applied(tmp_path):
    cfg = {"pods": dict(frozen_cfg().get("pods") or {})}
    _d, _store, ctx = _session(tmp_path, pods_now=lambda: cfg["pods"])
    assert "vendor.example.net" not in ctx.vendor
    cfg["pods"] = {**cfg["pods"], "advisory_read_hosts": ["vendor.example.net"]}
    assert "advisory hosts" in ctx.reread()
    assert "vendor.example.net" in ctx.vendor


def test_a_narrowing_recorded_while_the_runner_starts_binds_the_sessions_first_call(tmp_path):
    """A narrowing recorded after the runner loaded the engagement and before the context is built binds the first
    call and is not told as a change."""
    d = scaffolded(tmp_path / "e", mode="ctf", scope_in=(ROW, OTHER), unknown_hosts="allow")
    store = EventStore(d)
    seed_rows(store, ROW)
    sync_ledger(d, store, cfg=frozen_cfg())
    eng, work, owner, _ = validate_engagement(d, frozen_cfg())                  # the runner loaded it
    with edit_doc(d) as doc:
        _scope_out(doc)
    sync_ledger(d, store, cfg=frozen_cfg())                              # recorded while the runner starts
    ctx = worker_context(eng, work, owner, frozen_cfg(), store, d, worker_id="w1", role="handler", scope_item=ROW,
                         container="magi-test-pod", skills=real_skills())
    assert "excludes" in (refusal(passed, ctx, LINE) or "")
    assert ctx.reread() == "" and "excludes" in (refusal(passed, ctx, LINE) or "")


def test_records_that_do_not_read_keep_the_scope_read_before_and_are_told_once_until_they_read(tmp_path, monkeypatch):
    """A scope change the session's read cannot rebuild (`EngagementError`) leaves its calls on the scope read before,
    is told once, and is read again at each call: once it reads, it binds and is told as a change."""
    d, store, ctx = _session(tmp_path)
    with edit_doc(d) as doc:
        _scope_out(doc)
    sync_ledger(d, store, cfg=frozen_cfg())

    def unread(*_a, **_k):
        raise EngagementError("scope.out: no such kind")
    with monkeypatch.context() as m:
        m.setattr(W, "recorded_engagement", unread)
        told = ctx.reread()
        assert "do not read (scope.out: no such kind)" in told and refusal(passed, ctx, LINE) is None
        ctx.told_in_force(told)
        assert ctx.reread() == "" and refusal(passed, ctx, LINE) is None
    told = ctx.reread()
    assert told.startswith("In force for your calls from ledger #") and f"scope.out +{OTHER}" in told
    assert "excludes" in (refusal(passed, ctx, LINE) or "")
