"""A dead end that says what would undo it (`deadend.add` with `unless`): what each condition waits for (`models.Wait`,
`state/waits.py`) and how the pass meets it, a host's is listed to its tracks and closes no facet of theirs, its condition
passes the secret gate, which credential meets one, and the stages that follow a dormant facet."""
import asyncio
import random
import re
from collections import Counter
from typing import Any, cast

import pytest
from fixtures.checklists import Coord
from fixtures.commands import operator_ctx
from fixtures.content import CONTENT
from fixtures.coordinator import (
    CLEAN,
    SI,
    FakeRuntime,
    _clean_handler,
    _cve_fact,
    coordinator,
    handback,
    handler_script,
    lab,
    run_to_end,
    ticked,
)
from fixtures.engyaml import scoped
from fixtures.ledger_random import ROWS, SITED, random_run
from fixtures.ledger_seed import (
    CLIENTS,
    as_worker,
    attempt,
    attempt_event,
    came_of,
    cut,
    deadend,
    finding_event,
    gated_store,
    mk,
    on_a_line,
    refused,
    ret,
    row,
    seed,
    session_says,
    spawn,
)
from fixtures.ledger_seed import REPO as AUDITED
from fixtures.pod import MemoryPod
from fixtures.raw_ledger import recorded
from fixtures.waits_model import World
from fixtures.worker import context_of, mcp_over, text_caller

from magi.commands import CommandError, execute
from magi.coordinator.loop import Coordinator
from magi.engagement.models import Scope
from magi.engagement.render import Selection, render
from magi.state import EventStore, Refused
from magi.state import dead_ends as DE
from magi.state import leases as LS
from magi.state import lifecycle as LC
from magi.state import rows as RW
from magi.state import waits as WT
from magi.state.changes import Changes
from magi.state.models import Wait
from magi.state.views import viewed

REPO = "/workspace/app"
AUTH, PATHS = f"{REPO}#auth-session", f"{REPO}#path-handling"
FACET, COND = "forge the session cookie", "the signing key disclosed"
WAITS = {"objective": FACET, "failure_signature": "the signing key is not known", "unless": [COND], "facet": FACET,
         "severity": "high"}
CVE_A, CVE_B = "CVE-2021-41773", "CVE-2021-42013"
_MILESTONE = "a lab milestone, not a flaw"
AWS_KEY = "AKIA" + "IOSFODNN7" + "EXAMPLE"         # the shape of an AWS access key id, spelled in parts


# ---------------------------------------------------------------- what a condition waits for

SHOP, API, CLOUD, CONSOLE = "shop.example", "api.shop.example", "acme.cloud.example", "console.box.test"
OTHER, RANGE = "10.0.0.6", "10.0.3.0/24"
NAMED = {SHOP: "10.0.0.7", API: "10.0.0.8", CONSOLE: "10.0.0.9"}         # the address the map holds each under
CREDS = {"ref:shop": {"username": "ana"}, "ref:api": {}, "ref:tenant": {"type": "api-key"}, "ref:backup": {"username": "CORP\\backup"}}


def _outcome(answer: str, host: str, **given) -> tuple[str, dict]:
    return "record_outcome", {"outcomes": [{"answers": {answer: [host]}, "place": "host", **given}]}


WEB = {"place": "service", "service": "443/tcp"}
# By what is closed: what its session waits for, the words for it, what then brings it under another name of the host or the realm (a
# call of a session, a command of the operator's or an event), what the refusal of the same wait names, a wait like it that still
# stands, and the host as the record names it.
CLOSED = {
    "web application": (
        {"kind": "right", "host": SHOP, "at": "service"}, f"right: any account logs in at a service of {SHOP}",
        [_outcome("opened", NAMED[SHOP], cred="ref:shop", **WEB)], ("ana", f"{NAMED[SHOP]} 443/tcp alone: opened"),
        {"kind": "right", "host": SHOP, "at": "host"}, NAMED[SHOP]),
    "API token": (
        {"kind": "right", "host": NAMED[API], "service": "443/TCP"}, f"right: any account logs in at 443/tcp of {NAMED[API]}",
        [_outcome("opened", API, cred="ref:api", **WEB)], ("ref:api", "443/tcp alone: opened"),
        {"kind": "right", "host": NAMED[API], "service": "8443/tcp"}, API),
    "cloud key": (
        {"kind": "right", "host": CLOUD.upper(), "right": "administers"}, f"right: any account administers {CLOUD}",
        [_outcome("opened", CLOUD, cred="ref:tenant", **WEB), _outcome("admin", CLOUD, cred="ref:tenant", **WEB)], ("ref:tenant", "admin"),
        {"kind": "right", "host": CLOUD, "right": "administers", "account": "root"}, CLOUD),
    "host's shell": (
        {"kind": "right", "host": CONSOLE, "right": "runs", "at": "host"}, f"right: any account runs commands on {CONSOLE} itself",
        [_outcome("runs", NAMED[CONSOLE], accounts=["www-data"])], ("www-data", f"{NAMED[CONSOLE]}: runs"),
        {"kind": "right", "host": CONSOLE, "right": "administers"}, NAMED[CONSOLE]),
    "machine's second address": (
        {"kind": "right", "host": CONSOLE, "right": "runs", "at": "host"}, f"right: any account runs commands on {CONSOLE} itself",
        [_outcome("runs", "10.0.0.19", accounts=["www-data"]), ("record_map", {"hosts": [{"host": NAMED[CONSOLE], "addresses": ["10.0.0.19"]}]})],
        ("www-data", f"{NAMED[CONSOLE]}: runs"), {"kind": "right", "host": CONSOLE, "right": "administers"}, "10.0.0.19"),
    "host's port": (
        {"kind": "port", "host": CONSOLE, "port": 8443}, f"port: 8443/tcp open on {CONSOLE}",
        [("record_map", {"hosts": [{"host": NAMED[CONSOLE], "ports": ["8443/tcp:https"]}]})], (f"8443/tcp is open on {NAMED[CONSOLE]}",),
        {"kind": "port", "host": CONSOLE, "port": 8443, "proto": "udp"}, NAMED[CONSOLE]),
    "network range": (
        {"kind": "scope", "host": "10.0.3.7"}, "scope: 10.0.3.7",
        [("scope add", {"section": "in", "entry": RANGE})], ("10.0.3.7 is in scope",),
        {"kind": "scope", "host": "10.0.4.7"}, "10.0.3.7"),
    "directory account": (
        {"kind": "right", "account": "backup@corp.test"}, "right: backup of corp.test logs in at any host",
        [_outcome("opened", OTHER, cred="ref:backup"), {"kind": "directory.upsert", "domain": "corp.test", "netbios": "CORP", "hosts": [OTHER]}],
        ("corp.test\\backup", "opened"), {"kind": "right", "account": "backup@other.test"}, OTHER),
}


def _tools(s: EventStore, si: str, worker: str):
    """The tools of a new handler session on row `si`, as a run serves them."""
    spawn(s, si, worker_id=f"worker:{worker}")
    return text_caller(mcp_over(context_of(s.dir, "handler", worker, store=s, scope_item=si)))


def _tie(s: EventStore) -> None:
    """The map says by which name and address each host goes."""
    for name, address in NAMED.items():
        s.apply({"kind": "map.upsert_host", "host": address, "hostnames": [name]})


def _session(tmp_path):
    """(the ledger, the tools of a handler on SI) of a lab that scopes the hosts of `CLOSED`, one by the name of its domain."""
    scope = (("host", SI), ("host", OTHER), ("cidr", "10.0.0.0/24"), ("host", CLOUD), ("domain", SHOP))
    s = seed(EventStore(scoped(tmp_path, scope, mode="ctf")), SI)
    for kind, value in scope:
        s.apply({"kind": "scope.add", "section": "in", "entry_kind": kind, "value": value, "source": "engagement.yaml"})
    for ref, given in CREDS.items():
        s.apply({"kind": "cred.set", "cred": ref, "type": "token", "found_on": SI, **given})
    return s, _tools(s, SI, "w1")


def _brings(s: EventStore, call, what: str) -> None:
    """The records that bring what `CLOSED[what]` waits for, `call` the tools of the session that makes them."""
    for step in CLOSED[what][2]:
        if isinstance(step, dict):
            s.apply(step)
        elif step[0] == "scope add":
            execute(operator_ctx(s.dir, s), *step)
        else:
            said = call(step[0], **step[1])
            assert not said.startswith(("REFUSED", "ERROR")), said


def _closure(n: int, *awaits: dict) -> dict:
    """The arguments that close route `n`, with a condition for each of `awaits`."""
    conditional = {"unless": [f"{COND}, part {k}" for k, _ in enumerate(awaits)], "awaits": [*awaits], "facet": f"route {n}", "severity": "high"}
    return {"objective": f"route {n}", "failure_signature": "a login page", "deadend_kind": "transient", **(conditional if awaits else {})}


@pytest.mark.parametrize("what", CLOSED)
def test_a_condition_says_what_it_waits_for_and_is_refused_once_the_run_holds_it_by_any_name(tmp_path, what):
    waits, words, _, held, stands, _ = CLOSED[what]
    s, call = _session(tmp_path)
    _tie(s)
    assert "DE-1" in call("record_deadend", **_closure(1, waits))
    assert on_a_line(viewed(s, "spawn-brief", SI), "DE-1", f"(1) {COND}, part 0 [{words}]")
    _brings(s, call, what)
    said = call("record_deadend", **_closure(2, {"kind": "judgement"}, waits))
    assert said.startswith("REFUSED") and all(x in said for x in (words, *held)), said
    assert "DE-2" in call("record_deadend", **_closure(2, {"kind": "judgement"}, stands))         # the refused one took no id
    was = s.state["dead_ends"]
    assert [len(d["awaits"]) for d in was] == [1, 2] and s.verify()
    s.rebuild()
    assert s.state["dead_ends"] == was


def test_a_closure_says_a_kind_for_each_condition_and_one_without_conditions_none(tmp_path):
    s, call = _session(tmp_path)
    judged = {"kind": "judgement"}
    whole = _closure(1, judged, judged)
    for given in ({**whole, "awaits": [judged]}, {**whole, "awaits": [judged] * 3}, {k: v for k, v in whole.items() if k != "awaits"},
                  {**_closure(1), "awaits": [judged]}, {**whole, "waits": "client"}):
        said = call("record_deadend", **given)
        assert said.startswith("REFUSED") and ("awaits" in said), said
    assert s.state["dead_ends"] == []
    assert "DE-1" in call("record_deadend", **_closure(1)) and "awaits" not in s.state["dead_ends"][0]
    refused(s, {"kind": "deadend.condition", "actor": "planner", "deadend": "DE-1", "unless": COND, "facet": FACET, "severity": "high"}, match="awaits")


def test_an_entry_is_held_to_the_fields_of_its_kind_and_its_refusal_names_the_wrong_one(tmp_path):
    s, call = _session(tmp_path)
    for entry, named in (
            ({"kind": "scope", "host": "10.0.3.0/24"}, "10.0.3.0/24"), ({"kind": "scope", "host": f"https://{SHOP}/cart"}, SHOP),
            ({"kind": "scope"}, "host"), ({"kind": "port", "host": SHOP}, "port"), ({"kind": "port", "port": 443}, "host"),
            ({"kind": "port", "host": SHOP, "port": 443, "service": "https"}, "service"), ({"kind": "judgement", "host": SHOP}, "host"),
            ({"kind": "right"}, "realm"), ({"kind": "right", "account": "backup"}, "realm"),
            ({"kind": "right", "account": "CORP\\backup", "realm": "corp.test"}, "account"), ({"kind": "right", "host": SHOP, "of": "client"}, "of"),
            ({"kind": "right", "realm": "corp.test", "at": "service"}, "host"), ({"kind": "right", "host": SHOP, "at": "host", "service": "ssh"}, "service"),
            ({"kind": "right", "host": SHOP, "at": "service", "right": "runs"}, "runs"), ({"kind": "wait"}, "judgement")):
        said = call("record_deadend", **_closure(1, entry))
        assert said.startswith("REFUSED") and named in said, (entry, said)
    assert s.state["dead_ends"] == []
    blank = {"kind": "port", "host": SHOP, "port": 8443, "realm": "", "account": "", "service": " ", "of": None}
    assert f"[port: 8443/tcp open on {SHOP}]" in call("record_deadend", **_closure(1, blank))


def test_a_wait_is_met_by_what_stands_and_is_as_narrow_as_what_it_says(tmp_path):
    """A right that a session alone says and one in doubt count. What the operator denies or a session ends does not, and comes back
    with the approval alone."""
    s, host = seed(mk(tmp_path), SI), NAMED[SHOP]
    spawn(s, SI, worker_id="worker:w1")
    s.apply({"kind": "scope.add", "section": "in", "entry_kind": "cidr", "value": "10.0.0.0/24", "source": "engagement.yaml"})
    s.apply({"kind": "map.upsert_host", "host": host, "hostnames": [SHOP, "WEB01"],
             "ports": ["443/tcp:https", "53/udp:dns", {"port": 22, "state": "closed"}, {"port": 25, "state": "filtered"}]})
    for ref, who in (("ref:shop", "Ana"), ("ref:deploy", "deploy")):
        s.apply({"kind": "cred.set", "cred": ref, "type": "token", "username": who, "found_on": SI})
    s.apply(came_of("ref:shop", SHOP, accounts=["Ana"], **WEB))
    as_worker(s, session_says("runs", host, cred="ref:deploy", service="ssh"), "worker:w1")

    def met(kind: str, on: str | None = SHOP, **entry) -> bool:
        waits = Wait.model_validate({"kind": kind, "host": on, **entry}).model_dump()
        return bool(s.read(lambda st, mp: WT.met(st, mp, [waits]))[0])
    assert met("right") and met("right", host, at="service") and met("right", at="service", service="443/TCP") and met("right", account="ANA")
    assert met("right", at="host") and met("right", right="runs", account="deploy") and met("right", account="web01\\deploy") and met("right", account=".\\deploy")
    assert not any((met("right", at="service", service="8443/tcp"), met("right", at="host", account="ana"), met("right", right="administers"),
                    met("right", account="corp\\deploy"), met("right", account="nobody"), met("right", SI)))
    assert met("right", None, realm="web01") and met("right", None, account="WEB01\\deploy", right="runs") and not met("right", None, realm="db01")
    assert met("port", port=443) and met("port", host, port=53, proto="udp")
    assert not any((met("port", port=443, proto="udp"), met("port", port=53), met("port", port=22), met("port", port=25), met("port", SI, port=443)))
    assert met("scope") and met("scope", "10.0.0.200") and not met("scope", "10.0.1.7") and not met("scope", API)
    s.apply({"kind": "scope.rule", "host": SHOP, "action": "deny", "note": "leave it alone"}, actor="operator")
    assert not met("scope", host)
    s.apply({"kind": "scope.rule_remove", "host": SHOP}, actor="operator")
    assert met("scope", host)

    def web() -> bool:
        return met("right", at="service", account="ana")
    s.apply(came_of("ref:shop", SHOP, answer="refused", accounts=["Ana"], **WEB))
    assert web()
    for status in ("denied", "approved"):
        s.apply({"kind": "account.set", "cred": "ref:shop", "status": status}, actor="operator")
        assert web() is (status == "approved")
    as_worker(s, session_says("refused", host, cred="ref:shop", **WEB), "worker:w1")
    assert not web()


def test_a_condition_with_no_entry_is_nobodys_to_judge_and_no_report_asks_the_client(tmp_path):
    """A ledger from before the entries, whose session had named the client: it replays, verifies and opens read-only. What it waits for
    is added beside it."""
    s, later = gated_store(tmp_path, SI), "the client hands over a build"
    spawn(s, SI, worker_id="worker:w1")
    before = {k: v for k, v in deadend(SI, **WAITS, id="DE-1", waits="client").items() if k not in ("kind", "awaits")}
    recorded(s, "deadend.add", before, actor="worker:w1")
    s.rebuild()

    def report() -> tuple[str, str]:
        """What the client's report asks him, and the rest of it."""
        head, _, asked = render(s, Selection(audience="client"))[-1].text.partition("Questions only the client can answer")
        asked, _, rest = asked.partition("\n#")
        return asked, head + rest
    assert on_a_line(viewed(s, "spawn-brief", SI), "DE-1", f"(1) {COND} [judgement]") and s.verify()
    asked, rest = report()
    assert asked == "" and on_a_line(rest, f"reopens when (1) {COND}")
    s.apply({"kind": "deadend.condition", "deadend": "DE-1", "unless": later, "awaits": CLIENTS[0]}, actor="planner")
    assert on_a_line(viewed(s, "spawn-brief", SI), "DE-1", f"(1) {COND} [judgement]; (2) {later} [judgement: the client's]")
    asked, rest = report()
    assert later in asked and COND not in asked and on_a_line(rest, f"reopens when (1) {COND}; (2) {later}") and "judgement" not in asked + rest
    was = s.state["dead_ends"]
    assert s.verify()
    s.rebuild()
    assert s.state["dead_ends"] == was
    Pass(s).tick()
    assert s.state["dead_ends"] == was
    s.close()
    with EventStore(tmp_path, readonly=True) as s:
        assert s.state["dead_ends"] == was and s.verify()


def test_a_repositorys_conditional_dead_end_is_listed_to_its_surfaces_and_closes_no_facet_of_theirs(tmp_path):
    """The facet a repository row's dead end keeps dormant is that row's alone; a surface's own is its own."""
    s = mk(tmp_path)
    (auth,) = cut(s, "auth-session")
    s.apply(deadend(AUDITED, **{**WAITS, "facet": "session-forgery"}))
    s.apply(deadend(auth, **{**WAITS, "facet": "token-forgery", "unless": ["a manager session obtained"]}))
    brief = viewed(s, "spawn-brief", auth)
    assert on_a_line(brief, "DE-1", f"closed unless (1) {COND}") and not on_a_line(brief, "DE-1", "session-forgery")
    assert on_a_line(brief, "DE-2", "closed unless (1) a manager session obtained", "token-forgery")
    assert "1/" in attempt(s, auth, "session-forgery", "failed", actor=None)
    refused(s, attempt_event(AUDITED, "session-forgery", "failed"), match=COND)
    refused(s, attempt_event(auth, "token-forgery", "failed"), match="a manager session obtained")


@pytest.mark.security
def test_c2_a_condition_and_its_entry_pass_the_secret_detector_and_no_list_shows_an_account_that_reads_as_a_secret(tmp_path):
    """C2: refused on a type that gates secrets. A type that gates none records the account, and every list withholds it."""
    s = gated_store(tmp_path / "client", "h1")
    named = deadend(**WAITS, awaits=[{"kind": "right", "host": "h1", "account": AWS_KEY}])
    refused(s, deadend(**{**WAITS, "unless": [f"the key {AWS_KEY} disclosed"]}), match="literal secret")
    refused(s, named, match="literal secret")
    s.apply(deadend(**WAITS))
    assert [DE.listed(d) for d in s.state["dead_ends"]] == ["conditional"]
    s = seed(mk(tmp_path / "lab"), "h1")
    s.apply(named)
    for text in (viewed(s, "spawn-brief", "h1"), viewed(s, "debrief"), render(s, Selection(audience="internal"))[-1].text):
        assert on_a_line(text, "DE-1", "account withheld logs in at h1") and AWS_KEY not in text


def test_a_credential_meets_a_condition_as_its_one_record_unless_no_row_may_use_it(tmp_path):
    """Refused to a worker and to the operator: one the ledger does not hold, one the operator denied and what derives
    from it, a test account denied on its gate, a provided account the login check did not log in, and a credential
    beside another record. The condition waits for a right, and a record named by hand meets it as it meets a judgement."""
    d = lab(tmp_path)
    with EventStore(d) as s:
        seed(s, SI)
        spawn(s, SI, worker_id="worker:w1")
        s.apply(deadend(SI, **WAITS, awaits=[{"kind": "right", "host": SI, "at": "service", "right": "administers"}]))
        for ref, given in {"evidence/build.key": {}, "evidence/old.key": {}, "ref:old-session": {"derived_from": "evidence/old.key"},
                           "loot/tester.txt": {"type": "password", "username": "tester", "test_account": True},
                           "evidence/provided/demo.password": {"type": "password", "username": "demo",
                                                               "found_on": LS.PROVIDED_FOUND_ON}}.items():
            s.apply({"kind": "cred.set", "cred": ref, "type": "token", "found_on": SI, **given})
        s.apply({"kind": "account.set", "cred": "evidence/old.key", "status": "denied"}, actor="operator")
        s.apply({"kind": "account.set", "cred": "loot/tester.txt", "account": "denied"}, actor="coordinator")
        call, head = text_caller(mcp_over(context_of(d, "handler", "w1", store=s), MemoryPod())), s.state["last_seq"]
        for ref, why in {"evidence/gone.key": "no credential evidence/gone.key", "evidence/old.key": "is denied",
                         "ref:old-session": "derives from", "loot/tester.txt": "is denied",
                         "evidence/provided/demo.password": "did not log in"}.items():
            said = call("record_met", deadend="DE-1", condition=1, cred=ref)
            assert said.startswith("REFUSED") and why in said, said
            with pytest.raises(CommandError, match=why):
                execute(operator_ctx(d, s), "met", {"deadend": "DE-1", "condition": "1", "cred": ref})
        assert "the one record" in call("record_met", deadend="DE-1", condition=1, cred="evidence/build.key", finding="F-001")
        assert s.log.events(head) == []
        assert not call("record_met", deadend="DE-1", condition=1, cred="evidence/build.key").startswith("REFUSED")
        assert DE.status_of(s.state["dead_ends"][0]) == f"open again: (1) {COND} — met by credential evidence/build.key"


def test_a_row_whose_only_facet_is_dormant_closes_as_one_with_an_exhausted_facet_beside_it_does(tmp_path):
    closes = [attempt_event(SI, FACET, "structural"), deadend(SI, **WAITS)]
    for name, emit in (("dormant", closes), ("exhausted", [*closes, attempt_event(SI, "web-foothold", "structural")])):
        d = lab(tmp_path / name)
        script, calls = handler_script(handback("the cookie cannot be forged", emit=emit), CLEAN)
        assert run_to_end(d, script, wait_for_operator=False) == "done" and len(calls) == 1, name
        assert EventStore(d).state["coverage"][0]["verdict"] == "exhausted_transient"


def test_no_cve_stage_names_a_cve_whose_facet_is_dormant_however_many_stages_follow(tmp_path):
    """Matched by its canonical id, however the dead end spelled it."""
    d = lab(tmp_path)
    waits = deadend(SI, objective=f"exploit {CVE_A}", failure_signature="the exploit needs a session",
                    unless=["a valid session obtained"], facet=CVE_A.lower(), severity="high")
    script, calls = handler_script(
        handback(emit=[_cve_fact(CVE_A), _cve_fact(CVE_B), waits]),
        handback(emit=[attempt_event(SI, CVE_B, "failed")]),
        handback("done", emit=[attempt_event(SI, CVE_B, "achieved", not_a_finding=_MILESTONE)], coverage_verdict="clean"))
    assert run_to_end(d, script) == "done"
    assert [re.findall(r"^- (CVE-\S+)", x["objective"], re.MULTILINE) for x in calls[1:]] == [[CVE_B], [CVE_B]]


# ---------------------------------------------------------------- the pass meets what a record shows

class Pass(Coord):
    """The coordinator as far as its pass meets conditions and reopens rows."""

    def __init__(self, store: EventStore) -> None:
        super().__init__(store, CONTENT)
        self.eng.scope = Scope(unknown_hosts="gate")

    def decide(self, evs, at=None) -> Any:
        done = super().decide(evs, self.at if at is None else at)
        self.at = done.at or self.at
        return done

    def tick(self) -> None:
        self.at = self.store.head()
        self.steps.begin()
        Coordinator.react(cast(Any, self))


def _shut(s: EventStore) -> None:
    """SI's row closes on its session's hand-back."""
    ret(s, SI, status="idle", summary="closed", ending="handback")
    s.apply({"kind": "coverage.close", "scope_item": SI, "state": "covered", "verdict": "exhausted_transient"}, actor="coordinator")


def _of_passes(s: EventStore) -> tuple[list[dict], list[tuple[str, str]]]:
    """(the meetings on the ledger, the row and the dead end of each reopening for one)."""
    return s.log.events(kinds=("deadend.meet",)), [
        (e["scope_item"], e["key"]) for e in s.log.events(kinds=("coverage.revisit",)) if e["reason"] == "condition"]


@pytest.mark.parametrize("order", ("names tied before", "names tied after", "a coordinator started anew"))
@pytest.mark.parametrize("what", CLOSED)
def test_a_pass_reopens_a_closed_route_once_by_what_another_rows_session_records(tmp_path, what, order):
    """The route's session leaves a judgement and the same wait twice, and its row closes. The pass after the record reopens the row, and
    the brief of its next session says what met the first of the two. No later pass, nor a coordinator that starts anew, does it again."""
    waits, *_, at = CLOSED[what]
    s, call = _session(tmp_path)
    if order != "names tied after":
        _tie(s)
    assert "DE-1" in call("record_deadend", **_closure(1, {"kind": "judgement"}, waits, waits))
    _shut(s)
    briefs: list[str] = []

    def script(role: str, call: dict) -> dict:
        if (role, call["scope_item"]) == ("handler", OTHER):        # its row goes on, and the run with it
            return handback("mapped", next_objective=f"look further, after {call['worker_id']}", next_stop_condition="read")
        if (role, call["scope_item"]) == ("handler", SI):
            briefs.append(viewed(s, "spawn-brief", SI))
        return _clean_handler(role, call)

    async def drive() -> tuple[list[dict], list[tuple[str, str]]]:
        """What the pass after the record met and reopened, with later ones and one of a new coordinator run after it."""
        def started() -> Coordinator:
            return coordinator(s.dir, FakeRuntime(script))
        c = started()
        await ticked(c)
        assert briefs == [] and _of_passes(s) == ([], [])
        await asyncio.to_thread(_brings, s, _tools(seed(s, OTHER), OTHER, "w2"), what)
        ret(s, OTHER, status="idle", summary="mapped", ending="handback")
        if order == "names tied after":
            await ticked(c)
            _tie(s)
        if order == "a coordinator started anew":
            c.close()
            c = started()
        await ticked(c)
        did = _of_passes(s)
        for _ in range(2):
            await ticked(c)
        c.close()
        c = started()
        await ticked(c)
        c.close()
        return did
    [met], again = did = asyncio.run(drive())
    assert (met["actor"], met["deadend"], met["condition"], met["wait"], met["host"]) == ("coordinator", "DE-1", 2, waits["kind"], at)
    by = {"right": f"a right on {at} (record {met['login']})", "port": f"port 8443/tcp open on {at}", "scope": f"{at} in scope"}[waits["kind"]]
    assert again == [(SI, "DE-1")] and on_a_line(briefs[0], "DE-1", "open again", f"met by {by}")
    if waits["kind"] == "right":
        assert s.log.events(met["login"] - 1)[0]["kind"] == "login.seen"
    assert _of_passes(s) == did and s.verify()


W1 = {"actor": "worker:w1"}
LOGIN = came_of("ref:shop", SHOP, accounts=["ana"], **WEB)
RANGE_IN = {"kind": "scope.add", "section": "in", "entry_kind": "cidr", "value": RANGE, "source": "operator"}
EXCLUDED = {**RANGE_IN, "section": "out", "value": "10.0.3.4/30"}
NOT_EXCLUDED = {**EXCLUDED, "kind": "scope.remove"}


def _review(verdict: str) -> dict:
    return {"kind": "finding.review", "id": "F-001", "verdict": verdict}


def _port(state: str) -> dict:
    return {"kind": "map.upsert_host", "host": NAMED[CONSOLE], "ports": [{"port": 8443, "proto": "tcp", "state": state}]}


# By what is over when the pass comes: whose wait of `CLOSED` it is, the records that show it, the one that ends it and the one that gives it back.
OVER = {
    "a session ended the right": ("web application", [LOGIN], {**session_says("refused", SHOP, cred="ref:shop", **WEB), **W1}, LOGIN),
    "its finding is rejected": (
        "host's shell", [{**finding_event(SI, "upload", "file-upload"), **W1},
                         {**session_says("runs", NAMED[CONSOLE], accounts=["www-data"], finding="F-001"), **W1}], _review("reject"), _review("accept")),
    "the port closed": ("host's port", [_port("open")], _port("closed"), _port("open")),
    "the host is excluded": ("network range", [RANGE_IN], EXCLUDED, NOT_EXCLUDED),
    "the host is denied": ("network range", [RANGE_IN], {"kind": "scope.rule", "host": "10.0.3.7", "action": "deny", "note": "n", "actor": "operator"},
                           {"kind": "scope.rule_remove", "host": "10.0.3.7", "actor": "operator"}),
}


@pytest.mark.parametrize("over", OVER)
def test_what_is_over_when_the_pass_comes_meets_nothing_until_it_is_given_back_and_ends_no_meeting(tmp_path, over):
    what, shows, ends, back = OVER[over]
    s, _ = _session(tmp_path)
    _tie(s)
    s.apply(deadend(SI, **WAITS, awaits=[CLOSED[what][0]]))
    pass_ = Pass(s)
    for records, met in (([*shows, ends], 0), ([back], 1), ([ends], 1), ([back], 1)):
        for ev in records:
            as_worker(s, ev, ev.get("actor", "coordinator"))
        pass_.tick()
        assert len(_of_passes(s)[0]) == met
    assert DE.listed(s.state["dead_ends"][0]) == "met" and s.verify()


@pytest.mark.parametrize("word", (LC.keep_closed_event(SI), LC.defer_event(SI, "out of hours")), ids=("closed", "set aside"))
def test_a_row_the_operator_closed_or_set_aside_stays_so_though_its_route_is_open_again(tmp_path, word):
    s, call = _session(tmp_path)
    call("record_deadend", **_closure(1, CLOSED["host's port"][0]))
    _tie(s)
    _shut(s)
    s.apply(word, actor="operator")
    was, pass_ = LC.state(row(s, SI)), Pass(s)
    s.apply(_port("open"))
    pass_.tick()
    met, again = _of_passes(s)
    assert len(met) == 1 and again == [] and LC.state(row(s, SI)) == was


@pytest.mark.security
def test_i2_the_pass_alone_meets_a_condition_by_what_it_waits_for_and_only_where_the_ledger_shows_it(tmp_path):
    """I2: a hand names a record, which the pass never does. What the pass names is refused unless the ledger shows it: the login that gave
    the right, the open port, a host no entry of the scope excludes."""
    s, call = _session(tmp_path)
    _tie(s)
    s.apply(EXCLUDED)
    for n, (what, host, brings) in enumerate((("web application", SHOP, LOGIN), ("host's port", NAMED[CONSOLE], _port("open")),
                                              ("network range", "10.0.3.7", NOT_EXCLUDED)), 1):
        waits = CLOSED[what][0]
        call("record_deadend", **_closure(n, waits))
        by = {"kind": "deadend.meet", "deadend": f"DE-{n}", "condition": 1, "actor": "coordinator"}
        shown = {**by, "wait": waits["kind"], "host": host, **({"login": s.state["last_seq"] + 1} if waits["kind"] == "right" else {})}
        refused(s, shown, match="waits for")
        s.apply(brings)
        for wrong in ({"host": SI}, {"wait": "scope" if waits["kind"] == "port" else "port", "login": None}, {"login": 1}):
            refused(s, {**shown, **wrong})
        for actor in ("worker:w1", "planner", "operator"):
            refused(s, {**shown, "actor": actor}, match="only the coordinator")
        refused(s, {**by, "cred": "ref:shop"}, match="only the coordinator")
        assert call("record_met", deadend=f"DE-{n}", condition=1, wait=waits["kind"], host=host).startswith("REFUSED")
        s.apply(shown, actor="coordinator")
        assert DE.listed(s.state["dead_ends"][-1]) == "met"


@pytest.mark.security
def test_c5_a_right_by_a_denied_credential_meets_no_condition_until_his_approval_comes_back(tmp_path):
    """C5: nor does one by a credential that derives from it. The approval alone gives the right back, by the record that gave it."""
    s, _ = _session(tmp_path)
    _tie(s)
    s.apply(deadend(SI, **WAITS, awaits=[CLOSED["web application"][0]]))
    s.apply({"kind": "cred.set", "cred": "ref:session", "type": "token", "found_on": SI, "derived_from": "ref:shop"})
    s.apply({"kind": "account.set", "cred": "ref:shop", "status": "denied"}, actor="operator")
    pass_ = Pass(s)
    s.apply_many([LOGIN, came_of("ref:session", SHOP, accounts=["ana"], **WEB)])
    logins = (s.state["last_seq"] - 1, s.state["last_seq"])
    pass_.tick()
    assert _of_passes(s) == ([], [])
    s.apply({"kind": "account.set", "cred": "ref:shop", "status": "approved"}, actor="operator")
    pass_.tick()
    [met], _ = _of_passes(s)
    assert met["login"] in logins


@pytest.mark.security
def test_i5_a_forged_login_meets_a_condition_by_what_it_claims_and_reopens_its_row_once(tmp_path):
    """I5: a target's text can hold such a line, with no recorded credential. Below an administrator's it meets nothing."""
    s, call = _session(tmp_path)
    call("record_deadend", **_closure(1, {"kind": "right", "host": NAMED[CONSOLE]}))
    _shut(s)
    pass_ = Pass(s)
    for answer, account, times in (("opened", "svc", 0), ("runs", "svc", 0), ("admin", "svc", 1), ("admin", "root", 1)):
        s.apply({"kind": "login.seen", "realm": "corp", "service": "smb", "answers": {answer: {NAMED[CONSOLE]: [account]}}})
        pass_.tick()
        met, again = _of_passes(s)
        assert (len(met), len(again)) == (times, times)
        if not LC.done(row(s, SI)):
            s.apply({"kind": "coverage.close", "scope_item": SI, "state": "covered", "verdict": "exhausted_transient"}, actor="coordinator")
    assert LC.done(row(s, SI)) and s.verify()


def _entry(rng: random.Random) -> dict[str, Any]:
    """What a condition of a random run waits for, drawn from the names that its records use."""
    host, kind = rng.choice((*ROWS, *SITED)), rng.choice(("right", "right", "realm", "port", "scope", "judgement"))
    if kind == "judgement":
        return {"kind": kind}
    if kind == "scope":
        return {"kind": kind, "host": rng.choice((*(f"10.9.0.{n}" for n in (3, 5, 9, 17)), "app.other.test"))}
    if kind == "port":
        return {"kind": kind, "host": host, "port": rng.choice((22, 443, 445, 8443)), "proto": rng.choice(("tcp", "tcp", "udp"))}
    account = rng.choice(({}, {"account": f"U{rng.randrange(4)}"}))
    if kind == "right" and rng.random() < 0.3:
        return {"kind": kind, "host": host, "right": rng.choice(("logs-in", "administers")), **account,
                **rng.choice(({"at": "service"}, {"service": "443/tcp"}))}
    where = {"realm": rng.choice(("d0.test", "D0", host))} if kind == "realm" else {
        "host": host, **rng.choice(({}, {}, {"realm": rng.choice(("d0.test", "d0", host))}, {"at": "host"}))}
    return {"kind": "right", "right": rng.choice(("logs-in", "logs-in", "runs", "administers")), **account, **where}


def _moves(s: EventStore, rng: random.Random, i: int) -> tuple[dict[str, Any], str | None]:
    """A record that a random run lacks: a dead end that waits, a condition more, a port that opens or closes, a name of a host out of
    scope, an entry or a rule of the scope made or taken back, and what a tool's database relates."""
    pick, action = rng.random(), rng.choice(("allow", "deny"))
    if pick < 0.45:
        awaits = [Wait.model_validate(_entry(rng)).model_dump() for _ in range(rng.randrange(1, 4))]
        return deadend(rng.choice(ROWS), "transient", objective=f"wait {i}", facet=f"w{rng.randrange(4)}", severity="high",
                       unless=[f"condition {n} of {i}" for n, _ in enumerate(awaits)], awaits=awaits), None
    if pick < 0.5 and (held := [d for d in s.state["dead_ends"] if DE.conditional(d)]):
        return {"kind": "deadend.condition", "deadend": rng.choice(held)["id"], "unless": f"one more at {i}",
                "awaits": Wait.model_validate(_entry(rng)).model_dump()}, "planner"
    if pick < 0.65:
        return {"kind": "map.upsert_host", "host": rng.choice(ROWS), "ports": [
            {"port": rng.choice((443, 8443)), "proto": rng.choice(("tcp", "udp")), "state": rng.choice(("open", "closed", "filtered"))}]}, None
    if pick < 0.7:
        host, name = rng.choice((("10.9.0.3", "app.other.test"), ("10.9.0.9", "app.d0.test")))
        return {"kind": "map.upsert_host", "host": host, "hostnames": [name]}, None
    if pick < 0.85:
        section, kind, value = rng.choice((("in", "cidr", "10.9.0.0/28"), ("out", "cidr", "10.9.0.4/30"), ("out", "host", "app.other.test"),
                                           ("in", "domain", "other.test"), ("in", "url", "https://app.other.test/shop")))
        gone = any((x["section"], x["value"]) == (section, value) for x in s.state["scope"])
        return {"kind": "scope.remove" if gone else "scope.add", "section": section, "entry_kind": kind, "value": value, "source": "operator"}, None
    if pick < 0.95:
        host = rng.choice(("10.9.0.3", "10.9.0.16/30", "app.other.test"))
        ruled = any(r["host"] == host for r in s.state.get("scope_rules") or ())
        return {"kind": "scope.rule_remove", "host": host} if ruled else {"kind": "scope.rule", "host": host, "action": action, "note": "n"}, "operator"
    return {"kind": "login.seen", "basis": "database", "realm": rng.choice(("d0", "")), "service": "smb",
            "answers": {rng.choice(("admin", "opened")): {rng.choice((*ROWS, *SITED)): [f"u{rng.randrange(4)}"]}}}, None


@pytest.mark.parametrize("seed_", range(10))
def test_a_pass_meets_what_the_records_since_the_last_one_show_as_the_reference_model_tells_it(tmp_path, monkeypatch, seed_):
    """Records of every kind in any order, sometimes several between two passes, and a coordinator that starts anew. A pass meets a dead
    end by its first condition that shows, names what shows it and reopens its closed row, once. Asking every condition then finds no more."""
    s, rng, kinds, spans = mk(tmp_path), random.Random(f"waits {seed_}"), Counter[str](), Counter[bool]()
    pass_, due = Pass(s), WT.due

    def asked(st, mp, ch, log) -> list[dict[str, Any]]:
        spans[ch.whole] += 1
        return due(st, mp, ch, log)
    monkeypatch.setattr(WT, "due", asked)

    def passes() -> None:
        st, head = s.state, s.head()
        world = World(s.log.events(), st, RW.hosts(s.map))
        waiting = {d["id"]: DE.conditions(d) for d in st["dead_ends"] if DE.conditional(d)}
        shown = {id_: n for id_, held in waiting.items() if (n := next((n for n, _, w in held if world.met(w)), 0))}
        closed = {r["scope_item"] for r in st["coverage"] if LC.done(r) and not LC.set_aside(r)}
        pass_.tick()
        met = s.log.events(head[1], ("deadend.meet",))
        assert {e["deadend"]: e["condition"] for e in met} == shown and len(met) == len(shown)
        for e in met:
            w = waiting[e["deadend"]][e["condition"] - 1][2]
            assert (e["actor"], e["wait"]) == ("coordinator", w["kind"]) and world.bears_out(w, e), (w, e)
            kinds[w["kind"]] += 1
        again = [(e["scope_item"], e["key"]) for e in s.log.events(head[1], ("coverage.revisit",)) if e["reason"] == "condition"]
        first = {d["target"]: d["id"] for d in reversed(st["dead_ends"]) if d["id"] in shown and d["target"] in closed}
        assert sorted(again) == sorted(first.items())       # the second dead end of a row finds it open
        with s.borrowed() as (st, mp):
            assert due(st, mp, Changes(s.head(), whole=True), s.log.tail) == []

    def each(_ev: dict, _actor: str | None, _applied: bool) -> None:
        nonlocal pass_
        if rng.random() < 0.5:
            ev, actor = _moves(s, rng, s.state["last_seq"])
            try:
                s.apply(ev, actor=actor)
            except Refused:
                pass
        if rng.random() < 0.03:
            pass_ = Pass(s)
        if rng.random() < 0.6:
            passes()
    random_run(s, seed_, 70, each, facets=True, logins=True)
    passes()
    assert spans[False] > 20 and kinds.total() > 5
    s.close()
    with EventStore(tmp_path, readonly=True) as s, s.borrowed() as (st, mp):
        assert due(st, mp, Changes(s.head(), whole=True), s.log.tail) == [] and s.verify()
