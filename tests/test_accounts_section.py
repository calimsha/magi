"""Credentials and accounts: what was observed of a credential is the fact `cred.set` (`cred_approvals`), its
approval and account rules the claim `account.set` (`accounts`). Each test drives the records sessions, the
coordinator and the operator write, and reads the state, the reactions due and the replies they get."""
import asyncio
from collections.abc import Callable

import pytest
from fixtures.accounts import FAR, AccountRig, CredRig, provided_ref
from fixtures.coordinator import _allocate_and_settle
from fixtures.gate_rig import SI
from fixtures.ledger_seed import ALICE, as_worker, on_one_host, provided, ret, spawn
from fixtures.pod import DirPod
from fixtures.worker import caller, mcp_over, scope_ctx, tool_text

from magi.commands.core import CommandError
from magi.coordinator import stages as ST
from magi.state import leases as LS
from magi.state import reactions as RX
from magi.state.fold.map import CVES
from magi.state.refusal import Refused

HOST = "10.0.0.1"
CAROL = "evidence/provided/carol.password"


def _as(ctx, pod, row):
    """Make `row`'s handler the session `ctx` speaks for over the test's one pod `pod` (a host runs one handler at a
    time here)."""
    s = ctx.store
    for h in s.state["handlers"]:
        if h.get("status") == "active" and h["scope_item"] != row:
            ret(s, h["scope_item"])
    if not any(h["scope_item"] == row and h.get("status") == "active" for h in s.state["handlers"]):
        spawn(s, row, worker_id=f"worker:w-{row}")
    ctx.scope_item, ctx.worker_id = row, f"w-{row}"
    return caller(mcp_over(ctx, pod))


def _world(tmp_path):
    """A handler context over two rows of HOST, with the exclusive provided account alice leased to the first and the
    single-session provided account carol, and the pod every session of the test calls."""
    ctx = scope_ctx(tmp_path)
    first, other = on_one_host(ctx.store, HOST)
    provided(ctx.store, "alice", on=HOST, sharing="exclusive")
    provided(ctx.store, "carol", on=HOST, sharing="single-session")
    ctx.store.apply({"kind": "account.lease", "cred": ALICE, "scope_item": first})
    return ctx, DirPod(tmp_path), first, other


def _use(ref: str) -> str:
    return f"curl -s http://{HOST}/session -d @{ref}"


def test_a_non_holders_record_of_an_exclusive_accounts_session_is_admitted_and_its_use_refused_to_it(tmp_path):
    """C5: a session another row records of an exclusive account is admitted; its use is refused to that row,
    naming the holder, and passes for the holder."""
    ctx, pod, first, other = _world(tmp_path)
    call = _as(ctx, pod, other)
    reply = tool_text(call("record_cred", cred="loot/alice-session.txt", type="token", found_on=HOST,
                           derived_from=ALICE))
    assert not reply.startswith("REFUSED"), reply
    row = next(c for c in ctx.store.state["cred_approvals"] if c["cred"] == "loot/alice-session.txt")
    assert row["session_of"] == ALICE and row["session_by"] == other
    text = tool_text(call("exec", command=_use("loot/alice-session.txt")))
    assert text.startswith("REFUSED") and first in text, text
    assert not tool_text(_as(ctx, pod, first)("exec", command=_use("loot/alice-session.txt"))).startswith("REFUSED")


def test_a_worker_records_no_approval_and_only_its_creating_row_gives_a_test_account_to_the_others(tmp_path):
    """A worker's `account.set` carries `common` or `renewed` alone."""
    ctx, pod, first, other = _world(tmp_path)
    s = ctx.store
    _as(ctx, pod, first)
    as_worker(s, {"kind": "cred.set", "cred": "loot/qa1.pw", "type": "password", "username": "qa1", "found_on": HOST,
                  "test_account": True}, f"worker:w-{first}")
    s.apply({"kind": "account.set", "cred": "loot/qa1.pw", "status": "approved", "account": "approved"},
            actor="operator")
    for ev in ({"status": "approved"}, {"sharing": "shared"}, {"account": "approved"}):
        with pytest.raises(Refused, match="records only common"):
            as_worker(s, {"kind": "account.set", "cred": "loot/qa1.pw", **ev}, f"worker:w-{first}")
    with pytest.raises(Refused, match="no retired session"):
        as_worker(s, {"kind": "account.set", "cred": "loot/qa1.pw", "renewed": True}, f"worker:w-{first}")
    _as(ctx, pod, other)
    with pytest.raises(Refused, match="only its creating row"):
        as_worker(s, {"kind": "account.set", "cred": "loot/qa1.pw", "common": True}, f"worker:w-{other}")
    qa1 = next(c for c in s.state["cred_approvals"] if c["cred"] == "loot/qa1.pw")
    assert LS.owner(s.state, qa1) == first
    _as(ctx, pod, first)
    as_worker(s, {"kind": "account.set", "cred": "loot/qa1.pw", "common": True}, f"worker:w-{first}")
    assert LS.owner(s.state, qa1) is None and LS.state(s.state, qa1) == LS.SINGLE


def test_a_hand_back_may_wait_for_an_account_a_mark_to_exclusive_still_drains(tmp_path):
    """Waiting is refused while the one account is single-session, and taken once it is marked exclusive, even
    while nobody may lease it yet."""
    rig = AccountRig(tmp_path, {"carol": "single-session"})
    first, wait = rig.at(SI), {"summary": "the cart test needs carol alone", "waiting_for": "account"}
    assert "none will come free" in first("handback", **wait)
    assert first("gate_request", kind="account-exclusive", cred=CAROL, next_step="keep carol alone").startswith("parked: ")
    rig.operator("approve", SI)
    assert first("lease_account", cred=CAROL).startswith("REFUSED: ")
    assert first("handback", **wait).startswith("hand-back recorded")
    rig.close()


def test_a_test_account_keeps_the_fixture_of_its_first_record_whatever_a_later_one_names(tmp_path):
    """Two test accounts, one first recorded as a fixture nobody approved and one as none, are recorded again as a
    fixture whose creation was approved: neither takes that approval, and the pass asks about both."""
    rig = AccountRig(tmp_path, {})
    try:
        call = rig.at(SI)
        first, approved = rig.registers(call, "qa1"), rig.registers(call, "qa2")
        rig.asks_change(call, approved)
        rig.decides_change("approve", approved)
        for name, given in (("qa1", {"fixture": first}), ("qa2", {})):
            for fixture in (given, {"fixture": approved}):
                rig.record(call, f"loot/{name}.pw", "password", username=name, test_account=True, **fixture)
        assert [c.get("fixture") for c in rig.store.state["cred_approvals"]] == [first, None]
        rig.passes()
        assert [g["handler"] for g in rig.gates("account")] == ["loot/qa1.pw", "loot/qa2.pw"]
    finally:
        rig.close()


QA1 = "loot/qa1.pw"


def _leases_its_own(rig) -> tuple[Callable[..., str], int]:
    """Row SI creates qa1, which is approved and marked exclusive, and its next session leases it: returns that
    session's tools and the opening of the approval."""
    first = rig.at(SI)
    rig.record(first, QA1, "password", username="qa1", test_account=True, suspected_on=[SI, FAR])
    rig.passes()
    [asked] = rig.openings()
    rig.operator("approve", QA1)
    assert not first("record_cred", cred=QA1, common=True).startswith("REFUSED: ")
    assert first("gate_request", kind="account-exclusive", cred=QA1, next_step="keep it alone").startswith("parked: ")
    rig.operator("approve", SI)
    for row in (SI, FAR):
        rig.ends(row)
    rig.passes()
    first = rig.starts(SI)
    assert QA1 in first("lease_account", cred=QA1)
    return first, asked


def test_an_account_denied_since_its_lease_takes_no_place_of_its_rows_limit(tmp_path):
    """A row at its limit of accounts may lease another once the operator denied one of them."""
    rig = AccountRig(tmp_path, {"alice": "exclusive", "bob": "exclusive"})
    try:
        first, asked = _leases_its_own(rig)
        assert not first("lease_account", cred=provided_ref("alice")).startswith("REFUSED: ")
        assert "the limit for a row" in first("lease_account", cred=provided_ref("bob"))
        rig.operator("deny", QA1, opening=asked)
        assert not first("lease_account", cred=provided_ref("bob")).startswith("REFUSED: ")
    finally:
        rig.close()


def test_a_row_waits_no_more_for_an_account_the_operator_denied_since(tmp_path):
    """Another row holds the one exclusive account and this one waits for it; once the operator denies it, this row
    starts with no lease."""
    rig = AccountRig(tmp_path, {})
    try:
        (_, asked), other = _leases_its_own(rig), FAR
        rig.starts(FAR)
        ret(rig.store, other, ending="handback", summary="the cart needs a login", waiting_for="account",
            next_objective="log in and test the cart", next_stop_condition="cart tested")

        def starts() -> int:
            asyncio.run(_allocate_and_settle(rig.c))
            return sum(e["scope_item"] == other for e in rig.store.log.events(kinds=("handler.spawn",)))
        before = starts()
        assert starts() == before and len(ST.unmet_waits(rig.c)) == 1
        rig.operator("deny", QA1, opening=asked)
        assert ST.unmet_waits(rig.c) == [] and starts() == before + 1
        assert [e["scope_item"] for e in rig.store.log.events(kinds=("account.lease",))] == [SI]
    finally:
        rig.close()


def test_the_command_that_turns_a_credential_withholds_a_reference_that_reads_as_a_secret(tmp_path):
    """C1: a `ref:` id shaped as a key is withheld from what `/approve` lists and from what it answers."""
    key = "AKIA" + "IOSFODNN7EXAMPLE"
    rig = CredRig(tmp_path)
    try:
        call = rig.tools()
        rig.record(call, f"ref:{key}", "token", username="svc-token")
        login = f"curl -s -u svc-token:x http://{SI}/"
        assert not rig.runs(call, login)
        rig.operator("deny")
        assert "DENIED" in rig.tools(reads=True)("skill_list")
        with pytest.raises(CommandError, match="names the standing") as listed:
            rig.operator("approve")
        for said in (str(listed.value), rig.operator("approve", opening=rig.openings()[-1])):
            assert "(reference withheld)" in said and key not in said, said
        assert rig.runs(call, login)
    finally:
        rig.close()


def test_a_single_session_accounts_turn_goes_back_once_its_holder_recorded_a_session_after_taking_it(tmp_path):
    """A session the holder recorded before taking the turn, or another row's record, leaves the turn where it is."""
    ctx, pod, first, other = _world(tmp_path)
    s = ctx.store
    _as(ctx, pod, first)
    as_worker(s, {"kind": "cred.set", "cred": "loot/carol-old.txt", "type": "token", "found_on": HOST,
                  "derived_from": CAROL}, f"worker:w-{first}")
    s.apply({"kind": "account.lease", "cred": CAROL, "scope_item": first})
    assert RX.due(s.state, s.map, s.projected(CVES)) == []
    _as(ctx, pod, other)
    as_worker(s, {"kind": "cred.set", "cred": "loot/carol-b.txt", "type": "token", "found_on": HOST,
                  "derived_from": CAROL}, f"worker:w-{other}")
    assert RX.due(s.state, s.map, s.projected(CVES)) == []
    _as(ctx, pod, first)
    as_worker(s, {"kind": "cred.set", "cred": "loot/carol-old.txt", "type": "token", "found_on": HOST,
                  "derived_from": CAROL}, f"worker:w-{first}")
    assert RX.due(s.state, s.map, s.projected(CVES)) == [{"kind": "account.release", "cred": CAROL, "scope_item": first}]
    s.apply(RX.due(s.state, s.map, s.projected(CVES))[0])
    carol = next(c for c in s.state["cred_approvals"] if c["cred"] == CAROL)
    assert LS.holder(s.state, carol) is None and RX.due(s.state, s.map, s.projected(CVES)) == []
