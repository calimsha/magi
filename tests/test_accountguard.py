"""The account guard: a command that names an exclusive test account and reaches a destination runs for the row that holds the
account alone, and one that names a single-session account's password for the row that holds its login turn."""

import pytest
from fixtures.ledger_seed import ALICE, BOB, on_one_host, provided, ret, spawn
from fixtures.linecheck_scope import passed
from fixtures.pod import DirPod
from fixtures.worker import caller, mcp_over, scope_ctx, tool_text

from magi.mcp.linecheck import PROGRAM
from magi.mcp.refusal import ToolRefused
from magi.state import leases as LS

HOST = "10.0.0.1"
ERIN = "evidence/provided/erin.password"
USE_FILE = "curl -s -X POST http://10.0.0.1/session -d \"password=$(cat evidence/provided/alice.password)\""
USE_NAME = "curl -s http://10.0.0.1/session -d 'email=alice'"


def use(ref: str) -> str:
    """A command that presents the credential file `ref` to the host."""
    return f"curl -s http://10.0.0.1/session -d @{ref}"


def _switch(ctx, row):
    """Make `row`'s handler the session that `ctx` speaks for. The other rows' handlers return first: a host runs one at a
    time."""
    s = ctx.store
    for h in s.state["handlers"]:
        if h.get("status") == "active" and h["scope_item"] != row:
            ret(s, h["scope_item"])
    if not any(h["scope_item"] == row and h.get("status") == "active" for h in s.state["handlers"]):
        spawn(s, row, worker_id=f"worker:w-{row}")
    ctx.scope_item, ctx.worker_id = row, f"w-{row}"


def _world(tmp_path, **kw):
    """Three rows of one host with exclusive accounts: alice, leased to the second row, and bob and erin, free.
    `as_(row)` gives `run(command)`, an exec call of that row's handler."""
    ctx = scope_ctx(tmp_path, **kw)
    ret(ctx.store, "h1")
    rows = on_one_host(ctx.store, HOST, 3)
    provided(ctx.store, "alice", "bob", "erin", on=HOST, sharing="exclusive")
    ctx.store.apply({"kind": "account.lease", "cred": ALICE, "scope_item": rows[1]})
    call = caller(mcp_over(ctx, DirPod(tmp_path)))

    def as_(row):
        if row is not None and ctx.worker_id != "operator":
            _switch(ctx, row)
        else:
            ctx.scope_item = row
        return lambda command: tool_text(call("exec", command=command))
    return ctx, as_, rows


def _lease(ctx, row, **args):
    _switch(ctx, row)
    return tool_text(caller(mcp_over(ctx))("lease_account", **args))


def _refused(run, command):
    text = run(command)
    assert text.startswith("REFUSED: "), text
    return text


@pytest.mark.parametrize("command", [USE_FILE, USE_NAME, use("evidence/provided/alice.password"),
                                     "cd evidence/provided && " + use("alice.password")])
def test_the_holder_passes_and_any_other_row_is_refused_naming_the_holder(tmp_path, command):
    _ctx, as_, (third, first, other) = _world(tmp_path)
    assert not as_(first)(command).startswith("REFUSED")
    for row in (other, third):
        text = _refused(as_(row), command)
        assert first in text and "lease_account" in text and "alice" in text


def test_an_unheld_account_is_to_be_leased_first_by_any_row_of_its_host_and_then_it_passes(tmp_path):
    _ctx, as_, (third, first, other) = _world(tmp_path)
    assert "lease_account(cred='evidence/provided/bob.password')" in _refused(as_(other), use("evidence/provided/bob.password"))
    assert not as_(other)("echo hello").startswith("REFUSED")
    assert "lease_account(" in _refused(as_(first), use("evidence/provided/bob.password"))      # a second account
    text = _refused(as_(third), use("evidence/provided/bob.password"))
    assert "lease_account(cred='evidence/provided/bob.password')" in text
    assert _lease(_ctx, third, cred=BOB).startswith("test account")
    assert not as_(third)(use("evidence/provided/bob.password")).startswith("REFUSED")


@pytest.mark.parametrize("command", [
    "curl -s http://10.0.0.1/admin/alice-notes",                              # a longer name
    "curl -s http://10.0.0.1/api/users/malice",
    "cat evidence/provided/alice.password.bak",                               # another file
    "echo bob-and-alice",
    "curl -s http://10.0.0.1/alice/profile",                                  # a path segment, a host
    "echo alice.example.test",
    "echo alice_notes",
    "curl -s http://10.0.0.1/session -d 'email=someone@else.test'",
])
def test_text_that_names_no_account_passes(tmp_path, command):
    _ctx, as_, (third, _first, other) = _world(tmp_path)
    for row in (third, other):
        assert not as_(row)(command).startswith("REFUSED")


def test_a_script_naming_the_account_is_refused_wherever_check_scope_reads_it(tmp_path):
    ctx, as_, (_third, _first, other) = _world(tmp_path)
    script = "import requests\nrequests.post('http://10.0.0.1/session', data={'email': 'alice'})\n"
    assert "leased test account" in _refused(as_(other), f"python3 - <<'EOF'\n{script}EOF")
    with pytest.raises(ToolRefused, match="leased test account"):
        passed(ctx, script, PROGRAM)


def test_a_row_takes_a_second_account_up_to_the_cap_and_uses_exactly_the_accounts_it_holds(tmp_path):
    ctx, as_, (_third, first, other) = _world(tmp_path)
    provided(ctx.store, "dave", on=HOST, sharing="exclusive")
    assert "lease_account(" in _refused(as_(other), use("evidence/provided/bob.password"))       # not held yet
    assert "leased to" in _lease(ctx, other, cred=BOB)
    assert "leased to" in _lease(ctx, other)                                                    # the first free: erin
    assert LS.holders(ctx.store.state)[other] == [BOB, ERIN]
    run = as_(other)
    assert not run(use("evidence/provided/bob.password")).startswith("REFUSED")                  # both held pass
    assert not run("echo erin").startswith("REFUSED")
    assert first in _refused(run, use("evidence/provided/alice.password"))                        # another row's: refused
    past = _lease(ctx, other, cred="evidence/provided/dave.password")
    assert past.startswith("REFUSED") and "you hold 2 test account(s)" in past                            # past the cap
    assert "already hold 2" in _refused(run, use("evidence/provided/dave.password"))
    assert LS.holders(ctx.store.state)[other] == [BOB, ERIN]


def _hand_back(ctx, row, **fields):
    _switch(ctx, row)
    return tool_text(caller(mcp_over(ctx))("handback", summary="needs a login", **fields))


def test_with_every_account_leased_lease_account_says_to_hand_back_waiting_and_that_hand_back_is_taken(tmp_path):
    """A row may wait for an account only when none of its host is free and it holds fewer than its limit. While one is
    free, `lease_account` offers it."""
    ctx, _as, (third, first, other) = _world(tmp_path)
    assert f"({BOB}, {ERIN})" in _lease(ctx, third, cred=ALICE)
    assert "free now" in _hand_back(ctx, third, waiting_for="account")
    for cred in (BOB, ERIN):
        ctx.store.apply({"kind": "account.lease", "cred": cred, "scope_item": other})
    for args in ({}, {"cred": ALICE}):
        text = _lease(ctx, third, **args)
        assert text.startswith("REFUSED") and 'waiting_for="account"' in text and first in text and other in text
    for beside in ({"coverage_verdict": "clean"}, {"blocked_on": "a second account"}):
        assert "exclude each other" in _hand_back(ctx, third, waiting_for="account", **beside)
    assert "the limit for a row" in _hand_back(ctx, other, waiting_for="account")       # it holds two already
    assert ctx.handbacks == []
    assert not _hand_back(ctx, third, waiting_for="account", next_objective="log in and test the cart").startswith("REFUSED")
    assert [(h["waiting_for"], h["blocked_on"], h["coverage_verdict"]) for h in ctx.handbacks] == [("account", None, None)]


def test_a_host_with_no_account_another_row_gives_back_keeps_the_prerequisite(tmp_path):
    """No account comes free on a host that has none, nor on one whose only account the asking row holds itself: the row is
    told to name what it needs in `blocked_on`."""
    ctx = scope_ctx(tmp_path)
    ret(ctx.store, "h1")
    third, first = on_one_host(ctx.store, HOST)

    def kept(row):
        text = _lease(ctx, row)
        assert text.startswith("REFUSED") and "blocked_on" in text and "waiting_for" not in text, row
        text = _hand_back(ctx, row, waiting_for="account")
        assert text.startswith("REFUSED") and "`blocked_on`" in text, row

    kept(third)
    provided(ctx.store, "alice", on=HOST, sharing="exclusive")
    assert _lease(ctx, first).startswith("test account")
    kept(first)
    assert ctx.handbacks == [] and LS.holders(ctx.store.state) == {first: [ALICE]}


CAROL = "evidence/provided/carol.password"
QA1 = "loot/acct-qa1.txt"


GINA = "evidence/provided/gina.password"


def _tool(ctx, row, tool, **args):
    _switch(ctx, row)
    return tool_text(caller(mcp_over(ctx))(tool, **args))


def test_the_guard_says_what_the_hand_back_and_lease_account_say_while_another_login_turn_is_open(tmp_path):
    """A row has no session to wait for while the login turn of any single-session account of its host is free or its own:
    it can log in with that one."""
    ctx, as_, (third, first, _other) = _world(tmp_path)
    provided(ctx.store, "carol", "gina", on=HOST, sharing="single-session")
    ctx.store.apply({"kind": "account.lease", "cred": CAROL, "scope_item": first})
    free = f"the login turn of {GINA} is free: take it with lease_account(cred={GINA!r})"
    guard = _refused(as_(third), use(CAROL))
    assert f"if it is dead, {free}" in guard and "waiting_for" not in guard, guard
    assert f"if it is dead, {free}" in _lease(ctx, third, cred=CAROL)
    assert _hand_back(ctx, third, waiting_for="session").startswith(f"REFUSED: {free}")
    assert _lease(ctx, third, cred=GINA).startswith(f"login turn of {GINA} taken")
    mine = f"you hold the login turn of {GINA}: log in and record the session"
    guard = _refused(as_(third), use(CAROL))
    assert f"if it is dead, {mine}" in guard and "waiting_for" not in guard, guard
    assert f"if it is dead, {mine}" in _lease(ctx, third, cred=CAROL)
    assert _hand_back(ctx, third, waiting_for="session").startswith(f"REFUSED: {mine}")


@pytest.mark.parametrize("change", [{"found_on": "10.0.0.9"}, {"type": "token"}, {"username": "mallory"}])
@pytest.mark.parametrize("cred", [ALICE, QA1], ids=["provided", "created"])
def test_a_worker_cannot_re_record_an_account_row_as_another_account_or_a_found_credential(tmp_path, cred, change):
    """The rules of an account rest on its credential row staying an account row, so not even the row that holds or created
    the account may record it under another type, host or username."""
    ctx, as_, (third, first, other) = _world(tmp_path)
    made = _tool(ctx, first, "record_cred", cred=QA1, type="password", username="qa1", found_on=HOST, suspected_on=[HOST],
                 test_account=True)
    assert not made.startswith("REFUSED"), made
    ctx.store.apply({"kind": "account.set", "cred": QA1, "status": "approved", "account": "approved"}, actor="operator")
    before = ctx.store.state["last_seq"]
    for row in (third, first):
        text = _tool(ctx, row, "record_cred", cred=cred, **change)
        assert text.startswith("REFUSED") and "is an account row" in text, text
    assert ctx.store.log.events(before, kinds=("cred.set",)) == []
    row = next(c for c in ctx.store.state["cred_approvals"] if c["cred"] == cred)
    assert LS.account(ctx.store.state, row)
    assert f"{first}" in _refused(as_(other), use(cred))
