"""What is owed before a hand-back: by a live row (`state/obligations.py`), the foothold checks of an account that runs
commands, answered by facts in any spelling; by a session, what came of each login it made (`access.unanswered`). A blocked
hand-back and a wrap-up turn's are taken with the debt, and the next brief carries it."""
import pytest
from fixtures.autoingest import ROW, Worker
from fixtures.ledger_seed import as_worker, on_a_line
from fixtures.worker import text_caller, worker_ctx

from magi.mcp.worker import build_worker_mcp
from magi.state import access as AC
from magi.state import obligations as OB
from magi.state.views import viewed
from magi.state.views.spawn import spawn_brief

CHECKS = [c for c, _ in OB.CHECKS]
HANDBACK = {"summary": "stage done", "next_objective": "keep going", "next_stop_condition": "done"}
TOKEN = "loot/api.token"


def _session(tmp_path):
    ctx = worker_ctx(tmp_path, "handler")
    ctx.store.apply({"kind": "scope.add", "section": "in", "entry_kind": "host", "value": "h1", "source": "engagement.yaml"})
    return ctx, text_caller(build_worker_mcp(ctx))


def _uses(ctx, cred: str, *targets: str) -> None:
    """The session of `ctx` used `cred` on `targets`, as its guard records it."""
    ctx.store.apply({"kind": "cred.set", "cred": cred, "type": "token", "found_on": "h1"})
    for t in targets:
        as_worker(ctx.store, {"kind": "cred.use", "cred": cred, "scope_item": "h1", "worker": ctx.worker_id, "target": t}, ctx.actor)


def _brief(ctx) -> str:
    st, mp = ctx.store.snapshot()
    return spawn_brief(st, mp, "h1")


def test_an_account_that_runs_commands_owes_its_foothold_checks_answered_by_facts_in_any_spelling_of_it(tmp_path):
    _ctx, call = _session(tmp_path)
    call("record_attempt", facet="get execution", outcome="achieved", not_a_finding="the execution is documented by the CVE facet's finding")
    call("record_outcome", outcomes=[{"accounts": ["acme.lab\\svc_mail"], "place": "host", "answers": {"runs": ["h1"]}}])
    refused = call("handback", **HANDBACK)
    assert all(f"foothold.{c}=acme.lab\\svc_mail" in refused for c in CHECKS)
    call("record_map", hosts=[{"host": "h1", "facts": [f"foothold.{c}=svc_mail@acme.lab|checked" for c in CHECKS[:-1]]}])
    still = call("handback", **HANDBACK)
    assert still.startswith("REFUSED") and "directory-rights" in still and "privileges" not in still
    call("record_map", hosts=[{"host": "h1", "facts": ["foothold.directory-rights=ACME.LAB\\svc_mail|n/a: a service account"]}])
    assert call("handback", **HANDBACK).startswith("hand-back recorded")


@pytest.mark.parametrize("given", [{"blocked_on": "the operator must provide the VPN profile"},
                                   {"guardrail_blocked": True, "coverage_verdict": "n/a"}])
def test_a_blocked_hand_back_is_taken_whatever_the_row_and_the_session_owe(tmp_path, given):
    ctx, call = _session(tmp_path)
    call("record_attempt", facet="get execution", outcome="achieved")
    _uses(ctx, TOKEN, "h1")
    refused = call("handback", **HANDBACK)
    assert refused.startswith("REFUSED") and "get execution" in refused and on_a_line(refused, f"- cred {TOKEN}: h1")
    assert call("handback", summary="stopped", **given).startswith("hand-back recorded")


def test_a_wrap_up_turn_hands_back_and_the_debt_reaches_the_next_brief(tmp_path):
    ctx, call = _session(tmp_path)
    call("record_attempt", facet="get execution", outcome="achieved")
    _uses(ctx, TOKEN, "h1", "h2")
    ctx.wrapping_up = True
    assert call("handback", **HANDBACK).startswith("hand-back recorded")
    assert "OWED RECORDS" in _brief(ctx) and "get execution" in _brief(ctx)
    assert on_a_line(_brief(ctx).split("used here with no outcome on record")[1], f"- cred {TOKEN}: h1")
    assert on_a_line(viewed(ctx.store, "planner-chain").split("-- used with no outcome on record")[1], f"- cred {TOKEN}: h1, h2")


@pytest.mark.parametrize("role", ["handler", "scout", "generator", "screen", "cve"])
def test_every_role_that_uses_a_credential_owes_its_outcome_and_can_pay_with_unseen(tmp_path, role):
    """A range and a host out of the row's reach among the uses: each can be answered for by the session that made it."""
    ctx = worker_ctx(tmp_path, role)
    call, at = text_caller(build_worker_mcp(ctx)), ["h1", "198.51.100.7", "10.9.0.0/24"]
    _uses(ctx, TOKEN, *at)
    assert on_a_line(call("handback", summary="done"), f"- cred {TOKEN}: {', '.join(at)}")
    call("record_outcome", outcomes=[{"cred": TOKEN, "place": "host", "answers": {"unseen": at[:2]}}])
    assert on_a_line(call("handback", summary="done"), f"- cred {TOKEN}: {at[2]}")
    call("record_outcome", outcomes=[{"cred": TOKEN, "place": "host", "answers": {"unseen": at[2:]}}])
    assert call("handback", summary="done").startswith("hand-back recorded")


def _prints(w: Worker, *lines: str) -> None:
    w.tool("nxc", f"cat {w.fixture('out.txt', chr(10).join(lines) + chr(10))}\n")


def test_a_refusal_of_a_login_that_worked_is_the_sessions_to_confirm_by_the_entry_its_hand_back_names(tmp_path, monkeypatch):
    """What a tool showed settles the use alone; a refusal after another session's login puts the right in doubt, which the
    entry as listed ends."""
    first, key = Worker(tmp_path, monkeypatch), "loot/id_rsa"
    first.call("record_cred", cred=key, type="ssh-key", found_on=ROW, username="deploy")
    first.st.apply({"kind": "account.set", "cred": key, "status": "approved"})
    _prints(first, f"SSH {ROW} 22 {ROW} [+] deploy:x (keyfile: k)  Linux - Shell access!")
    assert "nxc-logins" in first.call("exec", command=f"nxc ssh {ROW} -u deploy --key-file {key}")
    facts = [f"foothold.{c}=deploy|checked" for c in CHECKS]
    first.call("record_map", hosts=[{"host": ROW, "facts": facts}])
    assert first.call("handback", **HANDBACK).startswith("hand-back recorded")
    later = first.successor("w2")
    _prints(later, f"SSH {ROW} 22 {ROW} [-] deploy:x")
    later.call("exec", command=f"nxc ssh {ROW} -u deploy --key-file {key}")
    refused = later.call("handback", **HANDBACK)
    assert on_a_line(refused, f"- cred {key}, accounts deploy, service ssh, place host: {ROW}", f"in doubt: refused at {ROW} ssh")
    assert on_a_line(viewed(later.st, "spawn-brief", ROW).split("used here with no outcome on record")[1], key, "in doubt")
    later.call("record_outcome", outcomes=[{"cred": key, "accounts": ["deploy"], "service": "ssh", "place": "host", "answers": {"refused": [ROW]}}])
    assert later.call("handback", **HANDBACK).startswith("hand-back recorded")
    with later.st.borrowed() as (st, mp):
        assert AC.held(st, mp, ROW) == []


def test_accounts_a_tool_showed_logging_in_with_no_recorded_credential_are_owed_by_the_role_that_can_record_it(tmp_path, monkeypatch):
    """One credential and one entry answer for all of them. A scout's are listed and hold nothing, and so is an account that no
    entry can name, nor a fact where it administers the host: a client's secret gate would refuse either."""
    names = [f"user{n}" for n in range(30)]
    sprayed = [f"SMB {ROW} 445 FS01 [+] CORP\\{n}:Spring2026 " for n in names]
    unnamed = [f"SSH {ROW} 22 {ROW} [+] {who}:x {mark} Linux" for who, mark in (
        ("c7a03c565c68c6fac5f8913fab576ebd", ""), ("9f86d081884c7d659a2feaa0c55ad015", "(Pwn3d!)"), ("ops@shop", "(Pwn3d!)"))]
    for role in ("scout", "handler"):
        w = Worker(tmp_path / role, monkeypatch, role, type_="client", mode="supervised")
        _prints(w, *sprayed, *unnamed)
        w.call("exec", command=f"nxc smb {ROW} -u users.txt -p Spring2026")
        listed = viewed(w.st, "spawn-brief", ROW).split("used here with no outcome on record")[1]
        assert on_a_line(listed, "- no cred, accounts", "account withheld", "corp\\user0", "more")
        assert on_a_line(viewed(w.st, "spawn-brief", ROW), "owe no foothold check", "account withheld", "ops@shop")
        said = w.call("handback", summary="done")
        if role == "scout":
            assert said.startswith("hand-back recorded")
            continue
        [line] = [x for x in said.splitlines() if x.startswith("- ")]
        assert line == f"- no cred, accounts {', '.join(sorted(f'corp{chr(92)}{n}' for n in names))}: {ROW}"
        w.call("record_cred", cred="loot/spring.txt", type="password", found_on=ROW)
        w.call("record_outcome", outcomes=[{"cred": "loot/spring.txt", "accounts": [f"corp\\{n}" for n in names], "service": "smb",
                                            "place": "host", "answers": {"opened": [ROW]}}])
        assert w.call("handback", summary="done").startswith("hand-back recorded")


def test_a_hand_back_names_as_many_entries_as_one_call_takes_and_counts_the_rest(tmp_path):
    ctx, call = _session(tmp_path)
    for n in range(43):
        _uses(ctx, f"loot/{n:02}.token", "h1")
    said = call("handback", **HANDBACK)
    assert said.count("- cred ") == 40 and said.endswith("and 3 more")
    call("record_outcome", outcomes=[{"cred": f"loot/{n:02}.token", "place": "host", "answers": {"unseen": ["h1"]}} for n in range(40)])
    assert call("handback", **HANDBACK).count("- cred ") == 3
