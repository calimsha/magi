"""The run account (`state/account.py`) over a scripted ledger: how usage is billed to session parts, and the hand-back
refusals by role."""
from fixtures import ledger_seed
from fixtures.ledger_seed import mk, ret, seed, spawn

from magi.state import account as ACC
from magi.state import invariants as INV

clock = ledger_seed.clock  # the shared fixture of fixtures.ledger_seed, named here for pytest
SI = "10.0.0.5"


def test_a_usage_row_two_parts_of_one_worker_could_have_written_is_billed_to_neither(tmp_path, clock):
    """A resumed session reuses its worker; a row written in the second one part returned
    and the next began is shown apart."""
    s = seed(mk(tmp_path), SI)
    for at, usd in (("01:00", 1.0), ("01:05", 0.5)):
        clock(at)
        spawn(s, SI, "o", worker_id="worker:h1", binding="glm", session_id="s1", resume=at != "01:00")
        s.runs.record_usage(worker_id="h1", role="handler", binding="glm", input_tokens=100, output_tokens=1,
                            cost_usd=usd)
        if at == "01:00":
            clock("01:05")
        ret(s, SI, ending="handback", work_calls=1, session_id="s1")
    parts = ACC.account(INV.recorded(s))["overhead"]["parts_without_work"]
    assert parts == {"parts": 2, "of": 2, "unknown": 0, "rows": 1, "tokens_in": 100, "spent_usd": 1.0,
                     "shared": {"rows": 1, "tokens_in": 100, "spent_usd": 0.5}}


def test_spend_two_working_parts_share_is_no_idle_overhead_though_their_worker_idles_later(tmp_path, clock):
    s = seed(mk(tmp_path), SI)
    for at, end, calls in (("01:00", "01:05", 5), ("01:05", "01:10", 5), ("02:00", "02:00", 0)):
        clock(at)
        spawn(s, SI, "o", worker_id="worker:h1", binding="glm", session_id="s1", resume=at != "01:00")
        if at == "01:05":
            s.runs.record_usage(worker_id="h1", role="handler", binding="glm", input_tokens=100, output_tokens=1,
                                cost_usd=0.5)               # in the second the first part returned
        clock(end)
        ret(s, SI, ending="handback", work_calls=calls, session_id="s1")
    parts = ACC.account(INV.recorded(s))["overhead"]["parts_without_work"]
    assert (parts["parts"], parts["shared"]) == (1, {"rows": 0, "tokens_in": 0, "spent_usd": 0})


def test_the_account_gives_hand_back_refusals_by_role_over_that_roles_sessions(tmp_path):
    s = seed(mk(tmp_path), SI)
    for worker in ("h1", "h2"):
        s.runs.upsert_session(worker_id=worker, role="handler", binding="glm", session_id=f"{worker}-s",
                              status="done", scope_item=SI)
    s.runs.add_tool_results("h1", calls=5, errored=0, refused={"handback": 2})
    refused = ACC.account(INV.recorded(s))["yield"]["hand_backs_refused"]
    assert refused == {"handler": {"refused": 2, "sessions_refused": 1, "sessions": 2}}
