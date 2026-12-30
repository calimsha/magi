"""The writer's stamp (`docs/security.md` I2): the hub stamps every record of a worker session with
its session, role and row, and the store judges the stamp against that session's start, its sessions row, in one
lookup before the kind's hooks run. A record with no stamp, one whose session's start has ended, and one whose stamp
names another role or row than its start recorded are refused and record nothing; a stamp is a worker's alone."""
from types import SimpleNamespace

import pytest
from fixtures.ledger_seed import session_closed
from fixtures.worker import build_worker_mcp, text_caller, worker_ctx

from magi.state import Refused
from magi.state import kinds as K
from magi.state import rows as RW
from magi.state.fold.registry import check_actor
from magi.state.models import Stamp

FACT = "os=linux|banner"


def _recorded(ctx) -> str:
    """What the session's `record_map` of a fact on its row's host answers."""
    return text_caller(build_worker_mcp(ctx))("record_map", hosts=[{"host": "h1", "facts": [FACT]}])


def _mapped(ctx) -> bool:
    return any(FACT.partition("|")[0].partition("=")[2] in str(h.get("facts")) for h in RW.hosts(ctx.store.map))


def test_a_running_handler_sessions_record_is_admitted_under_its_stamp(tmp_path):
    ctx = worker_ctx(tmp_path, "handler")
    assert "REFUSED" not in _recorded(ctx)
    assert _mapped(ctx)


def test_a_record_of_a_session_whose_start_has_ended_is_refused_though_its_row_still_names_it(tmp_path):
    ctx = worker_ctx(tmp_path, "handler")
    session_closed(ctx.store, "worker:w1")
    assert ctx.store.state["handlers"][0]["status"] == "active"
    said = _recorded(ctx)
    assert said.startswith("REFUSED") and "runs no session" in said
    assert not _mapped(ctx)


@pytest.mark.parametrize(("role", "row"), [("scout", "h1"), ("handler", "h2")])
def test_a_stamp_naming_another_role_or_row_than_its_sessions_start_is_refused(tmp_path, role, row):
    ctx = worker_ctx(tmp_path, "handler")            # the start: a handler session of h1
    ctx.role, ctx.scope_item = role, row
    said = _recorded(ctx)
    assert said.startswith("REFUSED") and "stamp names" in said
    assert not _mapped(ctx)


def test_the_stamp_is_judged_before_the_kinds_own_hook(tmp_path):
    ctx = worker_ctx(tmp_path, "handler")
    session_closed(ctx.store, "worker:w1")
    answer = {"kind": "facet.answer", "scope_item": "h1", "facet": "FT-99", "value": "x86",
              "evidence": "evidence/arch.txt"}
    with pytest.raises(Refused, match="runs no session"):
        ctx.store.apply(answer, actor=ctx.actor, stamp=ctx.stamp)


def test_a_workers_record_without_a_stamp_and_a_stamp_on_another_writers_record_are_refused(tmp_path):
    ctx = worker_ctx(tmp_path, "handler")
    host = {"kind": "map.upsert_host", "host": "h1", "facts": [FACT]}
    with pytest.raises(Refused, match="no stamp"):
        ctx.store.apply(host, actor=ctx.actor)
    with pytest.raises(Refused, match="a stamp is a worker session's"):
        ctx.store.apply(host, actor="coordinator", stamp=Stamp(session=ctx.actor, role="handler", row="h1"))
    with pytest.raises(Refused, match="no stamp"):
        ctx.store.apply(host, actor="worker:other", stamp=ctx.stamp)
    assert not _mapped(ctx)


# What no worker may record, control kinds or not. Written by hand: the table is what this is held against.
NO_WORKERS = {"account.release", "coverage.decompose", "coverage.queue", "coverage.review", "coverage.scouted", "coverage.stage", "coverage.tracks",
              "deadend.condition", "deliverable.review", "draft.version", "facet.stall", "finding.promote", "finding.proof", "finding.review",
              "gate.decide", "guardrail.add", "guardrail.release", "handler.end", "helper.return", "hop", "listener.release", "run.idle", "run.start",
              "scope.add", "scope.remove", "scope.rule", "stage.set", "steer", "target.memory"}


@pytest.mark.parametrize("actor", ["worker:w1", K.PLANNER, K.COORDINATOR, K.OPERATOR])
def test_an_actor_records_no_kind_the_table_gives_to_others(actor):
    """The table is asked before anything of the ledger or the record, the pass's grant held or not."""
    others = [k for k in K.TABLE if actor.partition(":")[0] not in k.writers]
    assert others and (actor != "worker:w1" or NO_WORKERS | {k.name for k in K.TABLE if k.cls == K.CONTROL} <= {k.name for k in others})
    for kind in others:
        for granted in (True, False):
            with pytest.raises(Refused, match=f"^{kind.name} is"):
                check_actor({}, {}, SimpleNamespace(kind=kind.name, actor=actor, stamp=None), lambda _id: None, granted=granted)
