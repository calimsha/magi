"""What a live row owes before its handler hands back (`state/obligations.py`): the foothold checks of an identity it
gained, answered by facts in any spelling; a blocked hand-back and a wrap-up turn's, which are taken with the debt,
and the brief that carries it."""
import pytest
from fixtures.worker import text_caller, worker_ctx

from magi.mcp.worker import build_worker_mcp
from magi.state import obligations as OB
from magi.state.views.spawn import spawn_brief

CHECKS = [c for c, _ in OB.CHECKS]
HANDBACK = {"summary": "stage done", "next_objective": "keep going", "next_stop_condition": "done"}


def _session(tmp_path):
    ctx = worker_ctx(tmp_path, "handler")
    return ctx, text_caller(build_worker_mcp(ctx))


def _brief(ctx) -> str:
    st, mp = ctx.store.snapshot()
    return spawn_brief(st, mp, "h1")


def test_an_identity_gained_owes_its_foothold_checks_answered_by_facts_in_any_spelling(tmp_path):
    _ctx, call = _session(tmp_path)
    call("record_attempt", facet="get execution", outcome="achieved", access="ACME\\svc_mail",
         not_a_finding="the execution is documented by the CVE facet's finding")
    refused = call("handback", **HANDBACK)
    assert all(f"foothold.{c}=ACME\\svc_mail" in refused for c in CHECKS)
    call("record_map", hosts=[{"host": "h1", "facts": [f"foothold.{c}=svc_mail@acme.lab|checked" for c in CHECKS[:-1]]}])
    still = call("handback", **HANDBACK)
    assert still.startswith("REFUSED") and "directory-rights" in still and "privileges" not in still
    call("record_map", hosts=[{"host": "h1", "facts": ["foothold.directory-rights=svc_mail|n/a: a local service account"]}])
    assert call("handback", **HANDBACK).startswith("hand-back recorded")


@pytest.mark.parametrize("given", [{"blocked_on": "the operator must provide the VPN profile"},
                                   {"guardrail_blocked": True, "coverage_verdict": "n/a"}])
def test_a_blocked_hand_back_is_taken_whatever_the_row_owes(tmp_path, given):
    _ctx, call = _session(tmp_path)
    call("record_attempt", facet="get execution", outcome="achieved")
    assert call("handback", summary="stopped", **given).startswith("hand-back recorded")


def test_a_wrap_up_turn_hands_back_and_the_debt_reaches_the_next_brief(tmp_path):
    ctx, call = _session(tmp_path)
    call("record_attempt", facet="get execution", outcome="achieved")
    ctx.wrapping_up = True
    assert call("handback", **HANDBACK).startswith("hand-back recorded")
    assert "OWED RECORDS" in _brief(ctx) and "get execution" in _brief(ctx)
