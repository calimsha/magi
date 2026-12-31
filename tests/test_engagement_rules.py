"""R7: the report's section on the rules of engagement, rendered from the ledger. The refusals in it are those that the
sessions' tools gave, and no test reads a sentence but for its numbers and for what no sentence may say."""
import re

import pytest
from fixtures.frozen import frozen_cfg
from fixtures.gate_rig import SI, GateRig
from fixtures.gateway_record import contact, request, wrote
from fixtures.ledger_seed import as_worker, clock, helper_session, mk, ret, seed, spawn  # noqa: F401 (clock: a fixture)

from magi.engagement.render import Selection, render
from magi.engagement.settings import change_settings
from magi.exec import gateway_report as GR
from magi.state import engagement_rules as ER
from magi.state import internal_names as IN
from magi.state import models as M

pytestmark = pytest.mark.security

SHOP, SLUG = "shop.example.com", "acme-shop-2026"
KEPT = re.compile(r"\b(?:kept|keeps|complied|complian\w+|respected|honou?red|adhered|abided|obeyed|(?:was|were) (?:followed|observed|met)|"
                  r"no (?:rule|limit)\w* (?:was|were)|violat\w+|breach\w*|broke\w*)\b", re.IGNORECASE)
ENGINE = re.compile(r"roe\.|scope\.(?:in|out)|\bgates?\b|\brow\b|\bpod\b|\bhandler|ledger|state-change|MAGI|\bO-\d|worker|operator", re.IGNORECASE)


def section(s, network: ER.Network | None = None) -> str:
    """The section of the client's technical report, which no other of its documents holds."""
    summary, report = render(s, Selection(), network)
    assert report.refused == () and "## Rules of engagement" not in summary.text
    [internal] = render(s, Selection(audience="internal"), network)
    assert "## Rules of engagement" not in internal.text
    assert "MAGI" not in summary.text + report.text
    text = report.text.split("\n## Rules of engagement\n", 1)[1].split("\n## ", 1)[0]
    assert not KEPT.search(text) and not ENGINE.search(text) and not IN.find(text, SLUG), text
    return text


def rule(text: str, name: str) -> str:
    """What `text` says of the rule called `name`, "" where it says nothing."""
    return next((line for line in text.splitlines() if line.startswith(f"**{name}")), "")


def sets(s, **values) -> None:
    for key, value in values.items():
        s.apply({"kind": "setting.set", "key": key.replace("__", "."), "value": value})


def asks(s, kind: str, step: str, status: str | None, actor: str = "operator", **more) -> None:
    s.apply({"kind": "gate.open", "scope_item": SI, "gate_kind": kind, "next_step": step, **more})
    if status:
        s.apply({"kind": "gate.decide", "scope_item": SI, "next_step": step, "status": status}, actor=actor)


def sends(s, clock, minute: int, account: str, n: int, *, past: bool = False, realm: str = SHOP) -> None:  # noqa: F811
    """`n` logins as `account` counted at `minute` past ten, let `past` the limit or held to it."""
    clock(f"10:{minute:02d}")
    s.apply({"kind": "login.try", "realm": realm, "accounts": {account: n}, "at": f"2026-11-01T10:{minute:02d}:00Z",
             "limit": None if past else {"tries": 4, "minutes": 15}})


@pytest.fixture
def rules(tmp_path, clock):  # noqa: F811
    """A ledger of a client's web shop where work went on under every rule the section tells of."""
    s = mk(tmp_path, type_="client", mode="supervised", slug=SLUG)
    seed(s, SI)
    sets(s, roe__window={"start": "2026-11-01T08:00:00Z", "end": "2026-11-30T18:00:00Z"}, roe__logins={"tries": 4, "minutes": 15},
         roe__refused=[{"step": "noise", "sentence": "No load tests."}, {"step": "crack", "sentence": ""}],
         roe__reserved_accounts=["root@shop.example.com"], roe__forbidden_paths=[f"{SHOP}/checkout/*"], roe__rate_limit_rps=5.0,
         roe__scan__never=["ext-dork"], roe__prohibited=["No phishing.", "Do not order *anything*."], roe__depth="recon")
    s.apply({"kind": "order.add", "text": "ZZMODEL keep off the desk", "source": "brief", "sentence": "Call the service desk before noon."})
    s.apply({"kind": "order.add", "text": "ZZPLANNER go slower"}, actor="planner")
    s.apply({"kind": "order.add", "text": "the operator's own aside"}, actor="operator")
    spawn(s, SI, worker_id="worker:w1")
    return s


def test_r7_each_rule_stands_as_enforced_counted_or_only_told_with_the_numbers_of_the_ledger(rules, clock):  # noqa: F811
    """R7: refusals by the sessions they were given to, decisions by who took them, logins by the account with the most in a
    window, a pause of the window, the gateway's numbers or that nobody watched the network, and the sentences as written."""
    helper_session(rules, "scout", SI, "s1")
    for wid, role in (("w1", "handler"), ("s1", "scout")):
        stamp = M.Stamp(session=f"worker:{wid}", role=role, row=SI)
        given = [{"rule": "scope"}, *([{"rule": "roe.refused", "step": "noise"}, {"rule": "scope"}] if wid == "w1" else [])]
        rules.apply_many([{"kind": "rule.refused", **g} for g in given], actor=f"worker:{wid}", stamp=stamp)
    asks(rules, "state-change", "ZZSESSION add an item to a cart", "approved")
    asks(rules, "state-change", "ZZSESSION change a price", "approved")
    asks(rules, "state-change", "ZZSESSION drop an index", "denied")
    asks(rules, "state-change", "ZZSESSION rename a shop", None)
    asks(rules, "state-change", "ZZSESSION empty a cart", None)
    rules.apply({"kind": "gate.close", "scope_item": SI, "next_step": "ZZSESSION empty a cart"})
    asks(rules, "destructive", "ZZSESSION remove an order", "denied", actor="coordinator")
    rules.apply({"kind": "notice", "about": "roe"})
    for minute, account, n in ((0, "anna", 3), (10, "anna", 1), (12, "ben", 2), (20, "anna", 2)):
        sends(rules, clock, minute, account, n)
    sends(rules, clock, 50, "ben", 4, past=True)
    text = section(rules)
    enforced, _, rest = text.partition("### Counted by the testing system")
    counted, _, told = rest.partition("### Given in words alone")
    assert "refused such a command in 2 working sessions" in rule(enforced, "Scope")
    assert "refused such a command in 1 working session." in (noise := rule(enforced, "Refused: load")) and "No load tests" in noise
    assert "no record of a command refused" in rule(enforced, "Refused: cracking")
    decided = rule(enforced, "Steps that need a decision")
    assert "Changes: The tester in charge approved 2 and denied 1. 2 requests got no answer." in decided
    assert "Deleting and destroying: The settings of this work approved 0 and denied 1 without asking anyone." in decided
    assert "2026-11-01 08:00 UTC to 2026-11-30 18:00 UTC" in (hours := rule(enforced, "Testing hours")) and "1 time" in hours
    assert "root@shop.example.com" in rule(enforced, "Reserved accounts") and "5 requests a second" in rule(enforced, "Request rate")
    assert "change" in rule(enforced, "Reserved accounts")
    assert "1 kind of" in rule(enforced, "Automated scans") and "ext-dork" not in text and rule(enforced, "Looking without testing")
    assert "did not observe the network" in rule(enforced, "Contacts")
    logins = rule(counted, "Login attempts")
    assert "at most 4 logins for one account in any 15 minutes" in logins and "no account took more than 4 tries" in logins
    assert "In 1 case such a decision let logins past the limit" in logins and "not in this count" in logins
    assert [line for line in told.splitlines() if line.startswith("- ")] == [
        "- No phishing.", r"- Do not order \*anything\*."]
    assert "service desk" not in text and "ZZ" not in text and "aside" not in text and "changed while" not in text and "earlier version" not in text


@pytest.mark.parametrize(("sent", "most"), [
    ([(0, "anna", 2), (14, "anna", 2), (29, "anna", 1), (30, "anna", 1)], 4),        # over any window, not over the hour
    ([(0, "anna", 1), (1, "any account", 2), (2, "ben", 1)], 3),                     # one that tells no account counts for each
    ([(0, "anna", 1), (0, "ben", 1), (0, "carl", 1)], 1)])
def test_r7_the_count_of_logins_is_the_most_that_one_account_took_in_any_window(rules, clock, sent, most):  # noqa: F811
    for minute, account, n in sent:
        sends(rules, clock, minute, account, n)
    assert f"no account took more than {most} tr" in rule(section(rules), "Login attempts")


@pytest.mark.parametrize(("kind", "part"), [("state-change", "Steps that need a decision"), ("scope", "Scope")])
def test_r7_a_request_that_closed_with_no_answer_is_told_as_unanswered(tmp_path, kind, part):
    """R7: one that the end of its stage closed, and one that was withdrawn. A run that asked for nothing says nothing of requests."""
    seed(s := mk(tmp_path, type_="client", mode="supervised", slug=SLUG), SI)
    spawn(s, SI, worker_id="worker:w1")
    assert "request" not in section(s).lower()
    as_worker(s, {"kind": "gate.open", "scope_item": SI, "gate_kind": kind, "next_step": "ZZSESSION the step",
                  **({"host": SHOP} if kind == "scope" else {})}, "worker:w1")
    ret(s, SI, ending="handback")
    if kind == "scope":
        s.apply({"kind": "gate.close", "scope_item": SI, "next_step": "ZZSESSION the step"})
    assert s.state["gates"]["open"] == [] and "1 request got no answer" in rule(section(s), part)


def test_r7_with_no_limit_of_the_engagements_the_logins_counted_against_a_lockout_policy_are_told(tmp_path, clock):  # noqa: F811
    seed(s := mk(tmp_path, type_="client", mode="supervised", slug=SLUG), SI)
    assert "### Counted" not in section(s)
    for minute, account, n, past in ((0, "anna", 2, False), (5, "ben", 1, False), (59, "anna", 1, True)):
        for realm in (SHOP, "accounts.example.net"):         # one login that may be of either
            sends(s, clock, minute, account, n, past=past, realm=realm)
    assert "no account took more than 3 tries" in (said := rule(section(s), "Login attempts")) and "not in this count" in said
    assert "In 1 case " in said and not re.search(r"\b[4-9]\b", said)


def test_r7_a_rule_changed_or_lifted_while_the_work_ran_says_so(rules, clock):  # noqa: F811
    assert "while the work ran" not in section(rules)
    sets(rules, roe__logins={"tries": 9, "minutes": 15}, roe__rate_limit_rps=None, roe__prohibited=["No phishing."], roe__depth="testing")
    text = section(rules)
    assert "at most 9 logins" in rule(text, "Login attempts") and "changed while the work ran" in rule(text, "Login attempts")
    assert "5 requests" in rule(text, "Request rate") and "lifted on 2026-11-01" in rule(text, "Request rate")
    assert "Testing was allowed from 2026-11-01." in rule(text, "Looking without testing")
    assert "- No phishing.\n" in text and r"\*anything\*. (lifted on 2026-11-01)" in text


def test_r7_a_ledger_of_an_earlier_version_says_that_its_numbers_can_be_too_low(tmp_path, monkeypatch, clock):  # noqa: F811
    monkeypatch.setattr(M, "EVENT_VERSION", M.REFUSALS_FROM - 1)
    s = mk(tmp_path, type_="client", mode="supervised", slug=SLUG)
    seed(s, SI)
    spawn(s, SI, worker_id="worker:w1")
    monkeypatch.undo()
    clock("02:00")
    text = section(s)
    assert "Until 2026-11-01 the work ran under an earlier version" in text and "too low" in text
    assert "no record of a command refused" in rule(text, "Scope") and "### Counted" not in text and "### Given in words" not in text


def test_r7_the_operators_text_that_holds_an_internal_name_is_left_out_and_said_to_be(rules):
    sets(rules, roe__prohibited=["Nothing on acme-shop-2026 by day.", "No phishing."])
    report = render(rules, Selection())[1]
    assert "- No phishing." in section(rules) and [h.where for h in report.withheld] == ["rules of engagement"]


@pytest.mark.parametrize("work", ["osint", "code-audit", "pentest", "external-surface", "red-team", "bug-bounty", "flag-hunt"])
@pytest.mark.parametrize("owner", ["client", "program", "lab", "own"])
def test_r7_the_section_stands_under_each_kind_of_work_and_owner_and_a_work_without_targets_claims_no_check(tmp_path, work, owner):
    from magi.state import EventStore
    s = EventStore(tmp_path / "e", create=True)
    s.apply({"kind": "engagement.init", "slug": SLUG, "work": work, "owner": owner, "mode": "supervised", "container": "c"})
    said = rule(section(s), "Scope")
    assert ("did not check" in said) is (work == "osint") and ("refused" in said) is (work != "osint")


# ---------------------------------------------------------------- what the gateway recorded

def test_r7_behind_a_gateway_the_section_gives_what_it_recorded_and_refused(rules):
    sets(rules, pod__gateway="enforce")
    assert "not at hand" in rule(section(rules, GR.network(rules.dir)), "Contacts")
    wrote(rules.dir, contact(1), contact(2, verdict="refused"), contact(3, verdict="refused", way="in"),
          web=[request(4, SHOP, "/checkout/pay", verdict="refused", reason="forbidden path"), request(5, SHOP, "/")])
    text = section(rules, GR.network(rules.dir))
    assert "recorded 3 contacts" in (said := rule(text, "Contacts")) and "refused 2 of them" in said and "not whole" not in said
    assert f"{SHOP}/checkout/" in (pages := rule(text, "Forbidden pages")) and "refused 1 such request" in pages
    wrote(rules.dir, contact(1), state={"record": {"complete": False, "since": 0.0, "missed": 7}})
    assert "not whole" in rule(section(rules, GR.network(rules.dir)), "Contacts")


@pytest.mark.parametrize(("before", "since", "told", "unseen"), [
    ("off", None, [], True), (None, "off", [], True), ("record", None, ["records"], False),
    ("off", "enforce", ["from 2026-11-01 through a gateway that refuses"], True),
    ("record", "off", ["from 2026-11-01 to 2026-11-01 through a gateway that records"], True),
    ("record", "enforce", ["from 2026-11-01 to 2026-11-01 through a gateway that records", "from 2026-11-01 through a gateway that refuses"], False)])
def test_r7_a_gateway_is_told_for_the_time_it_stood_and_one_that_is_off_is_none(tmp_path, clock, before, since, told, unseen):  # noqa: F811
    seed(s := mk(tmp_path, type_="client", mode="supervised", slug=SLUG), SI)
    if before:
        sets(s, pod__gateway=before)
    spawn(s, SI, worker_id="worker:w1")
    if since:
        sets(s, pod__gateway=since)
    said = rule(section(s), "Contacts")
    assert all(x in said for x in told) and said.count("through a gateway") == len(told) and ("not at hand" in said) is bool(told)
    assert ("did not observe the network" in said) is unseen and ("rest of the time" in said) is (unseen and bool(told))


# ---------------------------------------------------------------- the refusals a session's calls leave

CALLS = {"scope": f"curl -s http://{SHOP}/", "roe.window": "id", "roe.depth": f"curl -s -X DELETE http://{SI}/orders/7",
         "roe.refused": f"for i in $(seq 1 130); do curl -s http://{SI}/login; done",
         "roe.reserved_accounts": f"sshpass -p w ssh root@{SI} id"}
SETTINGS = {"roe.window": {"end": "2026-01-01T00:00:00Z"}, "roe.refused": [{"step": "noise", "sentence": "No load tests."}],
            "roe.reserved_accounts": ["root"], "roe.depth": "recon", "scope": None}


@pytest.fixture
def rig(tmp_path):
    made = GateRig(tmp_path, type_="client")
    yield made
    made.close()


@pytest.mark.parametrize("key", CALLS)
def test_r7_a_refusal_under_a_rule_is_recorded_once_for_a_session_and_says_nothing_of_the_call(rig, key):
    """R7: whichever tool gave it and however often, with the rule alone. A session that records nothing leaves none, and a call
    that passes, or is refused for another reason, none either."""
    given = {"admission": "inventory"} if key == "roe.depth" else {}
    values = {**given, **({key: SETTINGS[key]} if SETTINGS[key] else {})}
    first, second = rig.tools(), rig.tools("scout", "s1")
    assert rig.runs(first, "true") and not first("exec", command="cat <<EOF").startswith("exit")
    recorded = lambda: [e for e in rig.store.log.events(kinds=("rule.refused",))]
    assert recorded() == []
    if values:
        change_settings(rig.d, rig.store, values, cfg=frozen_cfg())
    for call in (first, first, second):
        assert not rig.runs(call, CALLS[key])
    assert first("exec_batch", commands=[CALLS[key]]).startswith("REFUSED: ")
    assert [(e["actor"], e["rule"], e.get("step")) for e in recorded()] == [
        (f"worker:{w}", key, "noise" if key == "roe.refused" else None) for w in ("w1", "s1")]
    assert all(set(e) == {"seq", "ts", "kind", "actor", "stamp", "rule"} | ({"step"} if key == "roe.refused" else set()) for e in recorded())
    reviewer = rig.tools("reviewer", "r1")
    assert reviewer("exec", command=CALLS[key]).startswith("REFUSED: ") and len(recorded()) == 2 and rig.store.verify()


def test_r7_a_batch_leaves_the_refusals_of_its_parts_while_the_others_run(rig):
    said = rig.tools()("exec_batch", commands=["true", CALLS["scope"]])
    assert not said.startswith("REFUSED: ") and [e["rule"] for e in rig.store.log.events(kinds=("rule.refused",))] == ["scope"]
