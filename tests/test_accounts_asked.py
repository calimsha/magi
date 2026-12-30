"""The accounts a test of access control needs (`coordinator/accounts.py`), through the passes of a run whose
listings show logins: one question for all of them."""
import asyncio
import json
import re

import pytest
from fixtures.commands import operator_ctx as command_ctx
from fixtures.coordinator import CLEAN, SI, FakeRuntime, decide, handler_script, open_gates, requested
from fixtures.declared import recorded
from fixtures.engyaml import amend_engagement
from fixtures.ledger_seed import gate_decide, journal_of
from fixtures.step_runs import StepRig, row_step

from magi.commands import execute
from magi.coordinator import preflight as PF
from magi.coordinator import startup as SU
from magi.coordinator.closeout import End
from magi.engagement.models import ProvidedCredential
from magi.engagement.profile import Audience
from magi.engagement.render import Selection, render
from magi.runtime.prompt import roe_block
from magi.state import EventStore
from magi.state import gate_ask as GA
from magi.state import gates as GT
from magi.state import holds as HD
from magi.state import leases as LS
from magi.state import lifecycle as LC
from magi.state import not_tested as NT
from magi.state import receipts as RC

INPUTS = row_step("inputs-listed", "app-inputs")
RUN = "coordinator"
UNTESTED = NT.NOT_SHARED.partition(": ")[0][1:]           # its first letter is a capital where it opens a line
OTHER, THIRD = "10.0.0.6", "10.0.0.7"


def entry(user: str, role: str = "", **more) -> dict:
    return {"username": user, "secret_file": f"creds/{user}", **({"role": role} if role else {}), **more}


@pytest.fixture
def make(tmp_path, monkeypatch):
    rigs: list[StepRig] = []

    def build(*accounts: dict, login: bool = True, **kw) -> StepRig:
        script, _ = handler_script(CLEAN)
        rig = StepRig(tmp_path, monkeypatch, [INPUTS], {"app-inputs": {}}, rt=FakeRuntime(script),
                      **{"type_": "flag-hunt/own", "mode": "auto", **kw})
        rigs.append(rig)
        (rig.d / "creds").mkdir(exist_ok=True)
        for e in accounts:
            (rig.d / e["secret_file"]).write_text("S3cret-pw\n")
        amend_engagement(rig.d, roe=lambda roe: {**roe, "provided_credentials": list(accounts)})
        rig.c.reload_engagement()
        SU.install_provided_creds(rig.c)
        rig.map(SI, "80:http")
        if login:
            rig.lay("login", "app-inputs")
        return rig
    yield build
    for rig in rigs:
        rig.close()


def ends(rig: StepRig, most: int = 1500) -> End:
    """The passes of `rig` until one ends the run: how it ends."""
    async def go() -> End:
        for _ in range(most):
            if isinstance(status := await rig.c.tick(), End):
                return status
        raise AssertionError("\n".join(rig.log[-25:]))
    rig.c.effects._waker = None                       # each `asyncio.run` is a loop of its own
    return asyncio.run(go())


def asks(rig: StepRig) -> list[list[str]]:
    """What each opening of the question for accounts said, a line a host, oldest first."""
    return [[f"{si}: {GA.accounts_words(held)}" for si, held in e["facts"]["accounts"].items()]
            for e in rig.c.store.log.events(kinds=("gate.open",)) if "accounts" in (e.get("facts") or {})]


def question(rig: StepRig) -> dict:
    """The one open question of the run for accounts."""
    [g] = open_gates(rig.d, "access")
    assert (g["handler"], g["status"]) == (RUN, "pending")
    return g


def named(rig: StepRig) -> set[str]:
    return set(GT.accounts_of(question(rig)))


def answer(rig: StepRig, status: str) -> None:
    decide(rig.c.store, RUN, status, question(rig)["next_step"])


def hosts(*names: str) -> dict:
    """The scope of a rig that holds `names`."""
    return {"scope": tuple(("host", x) for x in names)}


def state(rig: StepRig, si: str) -> str:
    return next(r["state"] for r in rig.st["coverage"] if r["scope_item"] == si)


def give(rig: StepRig, *accounts: dict) -> None:
    """Entries added to engagement.yaml by hand while the run goes."""
    for e in accounts:
        (rig.d / e["secret_file"]).write_text("S3cret-pw\n")
    amend_engagement(rig.d, roe=lambda roe: {
        **roe, "provided_credentials": [*(roe.get("provided_credentials") or ()), *accounts]})


def left(rig: StepRig, audience: Audience = "internal") -> str:
    """The section "Not tested" of the audience's document."""
    return render(rig.c.store, Selection(audience=audience))[-1].text.split("### Not tested\n")[1].split("\n### ")[0]


def test_a_login_with_one_account_of_a_role_is_asked_about_and_the_host_waits_for_the_answer(make):
    """A session still works the host, and the unattended run ends paused with its row open; the answer closes the
    row, and the same shortage is not asked again."""
    rig = make(entry("ann", "buyer"))
    assert ends(rig) == "paused" and rig.sessions("handler")
    assert GA.shown(question(rig)) == [{"label": "Accounts", "value": f"{SI}: a login at `/login`; held: buyer 1"}]
    assert state(rig, SI) != "covered"
    answer(rig, "approved")
    assert ends(rig) == "done" and len(asks(rig)) == 1
    assert UNTESTED not in left(rig)


@pytest.mark.security
def test_thirty_hosts_make_one_question_a_later_host_joins_it_and_a_no_answers_for_all_and_the_next(make):
    """G3: every host is worked past the one open question, shown cut with a count; none closes before the answer,
    and after a no a later host is not asked about."""
    thirty = [f"10.0.1.{n}" for n in range(1, 31)]
    late, later = "10.0.2.1", "10.0.2.2"
    rig = make(**hosts(SI, *thirty[1:], late, later))
    first = {SI, *thirty[1:]}
    for si in thirty[1:]:
        rig.map(si, "80:http")
    asyncio.run(rig.passes(lambda: open_gates(rig.d, "access") and named(rig) == first))
    rig.map(late, "80:http")
    asyncio.run(rig.passes(lambda: named(rig) == first | {late}))
    assert ends(rig) == "paused" and all(rig.sessions("handler", si) and state(rig, si) != "covered" for si in named(rig))
    [shown] = GA.shown(question(rig))
    lines = shown["value"].split("\n")
    assert len(lines) == 21 and lines[-1] == "and 11 more"
    assert {x.partition(": ")[2] for x in lines[:20]} == {"a login at `/login`; held: none"}
    assert {x.partition(": ")[0] for x in lines[:20]} < named(rig)
    with rig.c.store.pinned():
        history = rig.c.store.projected(GT.HISTORY)
        assert [g["handler"] for g in RC.gate_rows(rig.st, history, row=late)] == [RUN]
        assert RC.gate_rows(rig.st, history, row=later) == []
    answer(rig, "denied")
    opened = len(asks(rig))
    rig.map(later, "80:http")
    assert ends(rig) == "done" and open_gates(rig.d, None) == []
    assert asks(rig)[opened:] == [[f"{later}: a login at `/login`; held: none"]]
    assert left(rig).count(UNTESTED) == 32


def test_a_yes_goes_to_the_hosts_its_accounts_reach_and_the_rest_are_asked_about_once_more_together(make):
    """A yes that brings accounts for one host leaves the others in one new question; one that brings nothing more
    ends the asking."""
    rig = make(**hosts(SI, OTHER, THIRD))
    rig.map(OTHER, "80:http")
    rig.map(THIRD, "80:http")
    assert ends(rig) == "paused" and named(rig) == {SI, OTHER, THIRD}
    before = {si: len(rig.sessions("handler", si)) for si in (SI, OTHER, THIRD)}
    give(rig, entry("ann", "buyer", targets=[SI]), entry("bob", "buyer", targets=[SI]))
    answer(rig, "approved")
    assert ends(rig) == "paused" and named(rig) == {OTHER, THIRD} and state(rig, SI) == "covered"
    assert "covered" not in (state(rig, OTHER), state(rig, THIRD))
    assert {si: len(rig.sessions("handler", si)) - n for si, n in before.items()} == {SI: 1, OTHER: 0, THIRD: 0}
    assert "ann (buyer), bob (buyer)" in str(rig.sessions("handler", SI)[-1])
    opened = len(asks(rig))
    answer(rig, "approved")
    assert ends(rig) == "done" and len(asks(rig)) == opened


def test_a_host_that_joins_has_every_host_named_with_what_it_holds_by_then_and_a_yes_tells_the_one_given_an_account(make):
    """An account that came to one host while the question stood shows when another joins, and the yes still tells
    that host of it."""
    rig = make(**hosts(SI, OTHER))
    assert ends(rig) == "paused" and asks(rig) == [[f"{SI}: a login at `/login`; held: none"]]
    give(rig, entry("ann", targets=[SI]))
    rig.map(OTHER, "80:http")
    asyncio.run(rig.passes(lambda: named(rig) == {SI, OTHER}))
    assert asks(rig)[-1] == [f"{SI}: a login at `/login`; held: no role 1", f"{OTHER}: a login at `/login`; held: none"]
    assert rig.c.store.log.events(kinds=("steer",)) == []
    answer(rig, "approved")
    once(rig)
    [told] = rig.c.store.log.events(kinds=("steer",))
    assert told["scope_item"] == SI and re.search(r"\bann\b", told["text"])


def test_the_question_closes_unanswered_once_no_host_it_names_is_open(make):
    rig = make(**hosts(SI, OTHER))
    rig.map(OTHER, "80:http")
    assert ends(rig) == "paused" and named(rig) == {SI, OTHER}
    rig.c.store.apply(requested([LC.defer_event(si, "not now") for si in (SI, OTHER)]), actor="operator")
    asyncio.run(rig.passes(lambda: not open_gates(rig.d, "access")))
    assert UNTESTED in left(rig)


def test_a_run_whose_goals_are_met_does_not_wait_for_the_accounts(make):
    rig = make()
    assert ends(rig) == "paused" and named(rig) == {SI}
    was = [g["id"] for g in rig.st["goals"]]
    rig.c.store.apply({"kind": "goal.set", "goal_kind": "result", "text": "read the notes"}, actor="operator")
    for gid in was:
        rig.c.store.apply({"kind": "goal.set", "id": gid, "status": "withdrawn", "reason": "not now"}, actor="operator")
    rig.c.store.apply({"kind": "goal.met", "id": rig.st["goals"][-1]["id"], "note": "read"}, actor="operator")
    assert ends(rig) == "done"


def test_a_run_bound_to_a_host_the_question_names_ends_at_the_question(make):
    rig = make(row=SI)
    end = ends(rig)
    assert (end, end.why) == ("paused", "ask") and named(rig) == {SI}


def test_a_run_that_waits_for_the_operator_works_its_hosts_past_the_question(make):
    rig = make(**hosts(SI, OTHER), mode="supervised", wait_for_operator=True)
    asyncio.run(rig.passes(lambda: open_gates(rig.d, "access")))
    rig.map(OTHER, "80:http")
    asyncio.run(rig.passes(lambda: named(rig) == {SI, OTHER} and rig.sessions("handler", OTHER)))


@pytest.mark.parametrize("audience", ["internal", "client"])
@pytest.mark.parametrize(("came", "held"), [((), "held: none"), (("ann",), "held: no role 1"), (("ann", "bob"), None)])
def test_a_denial_stands_and_not_tested_says_what_the_host_held_at_last_and_nothing_where_that_was_enough(
        make, audience, came, held):
    """Accounts that come after the no ask nobody again."""
    rig = make()
    assert ends(rig) == "paused"
    answer(rig, "denied")
    give(rig, *map(entry, came))
    assert ends(rig) == "done" and open_gates(rig.d, None) == []
    said = left(rig, audience)
    if held is None:
        assert UNTESTED not in said and "held: " not in said
    else:
        assert UNTESTED in said and said.count("held: ") == 1 and held in said


def test_a_lab_denies_the_ask_at_once_and_its_run_waits_for_nobody(make):
    rig = make(type_="lab", mode="ctf")
    assert ends(rig) == "done" and len(asks(rig)) == 1
    assert UNTESTED in left(rig)


@pytest.mark.parametrize(("accounts", "roles", "held"), [
    ((entry("ann", "buyer"), entry("bob", "buyer")), [], None),
    ((entry("ann"), entry("bob")), [], None),
    ((entry("ann", "buyer"), entry("bob")), [], "buyer 1, no role 1"),
    ((entry("ann", "buyer"), entry("bob", "buyer")), ["buyer", "seller"], "buyer 2, seller 0"),
    ((entry("ann", "buyer"), entry("bob", "buyer", targets=["10.0.0.6"])), [], "buyer 1"),
    ((entry("ann", "buyer"), entry("bob", "buyer", type="token", name="bob")), [], "buyer 1"),
    ((), [], "none")], ids=["two", "two-of-no-role", "one-each", "a-role-named", "elsewhere", "no-login", "none"])
def test_what_a_host_holds_is_counted_by_role(make, accounts, roles, held):
    rig = make(*accounts, scope=(("host", SI), ("host", "10.0.0.6")), roe={"roles": roles})
    asyncio.run(rig.passes(lambda: rig.sessions("handler", SI)))
    asyncio.run(rig.passes(lambda: True))                                  # the listing may end while a pass goes
    assert [x.partition("held: ")[2].partition(";")[0] for [x] in asks(rig)] == ([held] if held else [])


def test_a_host_with_no_login_is_asked_nothing_about(make):
    rig = make(login=False)
    assert ends(rig) == "done" and asks(rig) == []


def test_the_brief_names_the_role_of_an_account(make):
    rig = make(entry("ann", "buyer"), entry("bob"))
    said = roe_block(rig.c.eng, "handler")
    assert "ann (password, role buyer)" in said and "bob (password)" in said


@pytest.mark.parametrize("role", ["", "Two Words", "x" * 33])
def test_a_role_is_a_slug(role):
    with pytest.raises(ValueError, match="role"):
        ProvidedCredential.model_validate(entry("ann") | {"role": role})


# ---------------------------------------------------------------- accounts given while the run goes

LOGIN = {"url": f"http://{SI}/login", "username_field": "user", "password_field": "pass", "success": "302"}


@pytest.fixture
def live(make, monkeypatch):
    """`live(*accounts)`: a rig with `roe.login_check` on; its form takes `takes`, and `logins` lists the accounts
    tried."""
    def build(*accounts: dict, takes: tuple[str, ...] = (), **kw) -> StepRig:
        rig = make(*accounts, **kw)
        amend_engagement(rig.d, roe=lambda roe: {**roe, "login_check": LOGIN})
        rig.takes, rig.logins = set(takes), []

        def login(_ex, _lc, pc):
            """What the pod posts: the account, how the ledger holds it then, and the secret of the pod's file."""
            rig.logins.append((pc.username, LS.status(rig.st, cred(rig, pc.username)), (rig.ws / pc.ref).read_text()))
            return PF.Login(pc.username in rig.takes, "HTTP 200")
        monkeypatch.setattr(PF, "_login", login)
        return rig
    return build


def cred(rig: StepRig, user: str) -> dict:
    return next(x for x in rig.st["cred_approvals"] if x.get("username") == user)


def add(rig: StepRig, *creds: str) -> str:
    """`cred add` as the operator types it, from a process of its own."""
    return execute(command_ctx(rig.d, EventStore(rig.d)), "cred add", {"creds": "\n".join(creds)})


def in_use(rig: StepRig, user: str) -> bool:
    return LS.account(rig.st, cred(rig, user))


def once(rig: StepRig) -> None:
    asyncio.run(rig.passes(lambda: True))


@pytest.mark.security
def test_c5_an_account_given_while_a_run_goes_is_used_once_its_login_passed_and_is_logged_in_once(live):
    """`cred add` writes the file alone; the next pass installs the secret, records the account out of use, logs it in
    from the pod and approves it. No later pass logs it in again, nor one the ledger held before."""
    rig = live(entry("ann"), takes=("ann", "bob"))
    said = add(rig, "bob:pw-of-bob-1")
    assert "next pass of a live run" in said and "pw-of-bob-1" not in said and rig.logins == []
    for _ in range(3):
        once(rig)
    assert rig.logins == [("bob", "pending", "pw-of-bob-1")] and in_use(rig, "bob") and in_use(rig, "ann")
    assert (rig.ws / "evidence/provided/bob.password").read_text() == "pw-of-bob-1"
    assert "pw-of-bob-1" not in json.dumps(rig.c.store.log.events(0)) + "\n".join(rig.log)


@pytest.mark.security
def test_c5_one_that_does_not_log_in_stays_out_of_use_and_is_asked_about_until_an_approved_check_logs_it_in(live):
    """The journal says what the check saw and the question names the account; each approval reads its secret
    again and checks it once."""
    rig = live(entry("ann"), takes=("ann",))
    assert ends(rig) == "paused" and [x.split("; ")[1] for [x] in asks(rig)] == ["held: no role 1"]
    add(rig, "bob:pw-of-bob-1")
    answer(rig, "approved")
    for n, secret in enumerate(("pw-of-bob-2", "pw-of-bob-3"), 1):
        assert ends(rig) == "paused" and len(rig.logins) == n and not in_use(rig, "bob")
        assert [x.split("; ", 1)[1] for [x] in asks(rig)[1:]] == ["held: no role 1; not logged in: bob"] * n
        assert [g for g in open_gates(rig.d, None) if g["status"] == "pending"] == [question(rig)]
        add(rig, f"bob:{secret}")
        rig.takes |= {"bob"} if n == 2 else set()
        answer(rig, "approved")
    asyncio.run(rig.passes(lambda: in_use(rig, "bob")))
    once(rig)
    assert not [g for g in open_gates(rig.d, "access") if g["status"] == "pending"] and [x[2] for x in rig.logins] == [f"pw-of-bob-{n}" for n in (1, 2, 3)]
    assert len([e for e in journal_of(rig.d, "run") if "bob" in e["text"] and "did not log in" in e["text"]]) == 2


def test_what_a_question_records_of_a_host_is_counted_by_role_and_an_accounts_name_says_nothing_of_enough(live):
    """The name of an account out of use reads like the end of a line that says enough: the host is short all the
    same."""
    rig = live(entry("ann", "buyer"), takes=("ann",), roe={"roles": ["buyer", "seller"]})
    give(rig, {"username": "bob; nothing short", "secret_file": "creds/bob"})
    assert ends(rig) == "paused"
    assert question(rig)["facts"]["accounts"] == {SI: {
        "login": "a login at `/login`", "held": {"buyer": 1, "seller": 0}, "out": ["bob; nothing short"], "enough": False}}
    answer(rig, "denied")
    assert ends(rig) == "done" and "held: buyer 1, seller 0; not logged in: bob; nothing short" in left(rig)


def test_an_account_that_failed_its_login_while_the_question_stood_is_named_once_another_host_joins(live):
    rig = live(**hosts(SI, OTHER))
    assert ends(rig) == "paused"
    add(rig, "bob:pw-of-bob-1")
    rig.map(OTHER, "80:http")
    asyncio.run(rig.passes(lambda: named(rig) == {SI, OTHER}))
    assert asks(rig)[-1] == [f"{si}: a login at `/login`; held: none; not logged in: bob" for si in (SI, OTHER)]


@pytest.mark.security
def test_c5_one_recorded_and_not_checked_is_not_used_and_the_next_start_checks_it(live, monkeypatch):
    """The process ends as the login goes out: the ledger holds the account out of use, a pass leaves it so, and the
    start's own check logs it in."""
    rig = live(entry("ann"), takes=("ann", "bob"))
    works = PF._login
    monkeypatch.setattr(PF, "_login", lambda *_: (_ for _ in ()).throw(KeyboardInterrupt))
    add(rig, "bob:pw-of-bob-1")
    with pytest.raises(KeyboardInterrupt):
        once(rig)
    monkeypatch.setattr(PF, "_login", works)
    once(rig)
    assert rig.logins == [] and not in_use(rig, "bob")
    asyncio.run(PF.check_accounts(rig.c, rig.c.exec(), rig.c.eng.roe.provided_credentials))
    assert sorted(x[0] for x in rig.logins) == ["ann", "bob"] and in_use(rig, "bob")


@pytest.mark.parametrize("name", ["accounts given", "accounts asked"])
def test_the_steps_of_the_accounts_declare_what_they_read_where_a_question_stands_over_one_out_of_use(live, name):
    """A step that reads a part it does not declare sleeps through a change of it."""
    rig = live(entry("ann"))
    add(rig, "bob:pw-of-bob-1")
    assert ends(rig) == "paused" and asks(rig) == [[f"{SI}: a login at `/login`; held: no role 1; not logged in: bob"]]
    gate_decide(rig.c.store, RUN, "approved", question(rig)["next_step"])
    parts, undeclared, others = recorded(rig.c, name)
    assert (undeclared, others) == (set(), set()) and {GT.HISTORY, "cred_approvals", "account.set", "hosts"} <= parts


def test_a_window_that_closes_before_the_login_leaves_a_new_account_out_of_use_and_the_journal_says_why(live, monkeypatch):
    rig = live(entry("ann"), takes=("ann", "bob"))
    said = add(rig, "bob:pw-of-bob-1")
    assert "stays out of use until the next start" in said and "question for accounts you approve" in said

    async def outlasts(c) -> None:
        """The rate's wait, at whose end the window is closed."""
        monkeypatch.setattr(c, "roe_hold", lambda: HD.RoeHold("the window is closed for the day", None))
    monkeypatch.setattr(PF, "_paced", outlasts)
    once(rig)
    assert rig.logins == [] and not in_use(rig, "bob")
    [why] = [e["text"] for e in journal_of(rig.d, "run") if "login check" in e["text"]]
    assert "bob" in why and "the window is closed for the day" in why


def test_a_form_that_gives_no_verdict_leaves_a_new_account_out_of_use_and_is_asked_once(live, monkeypatch):
    rig = live(entry("ann"), entry("cat"), takes=("ann", "cat"))
    tries: list[str] = []
    monkeypatch.setattr(PF, "_login", lambda _ex, _lc, pc: tries.append(pc.username) or PF.Login(None, "no answer in time"))
    add(rig, "bob:pw-of-bob-1")
    assert ends(rig) == "done" and tries == ["bob"]
    assert not in_use(rig, "bob") and in_use(rig, "ann") and asks(rig) == []
    assert [e for e in journal_of(rig.d, "run") if "gave no verdict (no answer in time)" in e["text"]]


def test_an_entry_the_check_does_not_cover_comes_in_with_no_login_and_one_the_pod_did_not_take_at_the_next_pass(
        live, monkeypatch):
    rig = live(entry("ann"))
    (rig.d / "creds/sso").write_text("pw-of-sso")
    amend_engagement(rig.d, roe=lambda roe: {
        **roe, "provided_credentials": [*roe["provided_credentials"], entry("sso", login_check=False)]})
    with monkeypatch.context() as m:
        m.setattr(SU, "install_provided_creds", lambda *_: (_ for _ in ()).throw(ValueError("the pod is gone")))
        once(rig)
    assert len(rig.st["cred_approvals"]) == 1 and any("the pod is gone" in x for x in rig.log)
    once(rig)
    assert rig.logins == [] and in_use(rig, "sso")


def test_a_new_secret_keeps_what_the_accounts_entry_says_beside_it(make):
    rig = make(entry("ann", "buyer", sharing="exclusive", targets=[SI]))
    add(rig, "ann:pw-of-ann-2")
    rig.c.reload_engagement()
    [pc] = rig.c.eng.roe.provided_credentials
    assert (pc.role, pc.sharing, pc.targets, pc.value(rig.d)) == ("buyer", "exclusive", [SI], "pw-of-ann-2")
