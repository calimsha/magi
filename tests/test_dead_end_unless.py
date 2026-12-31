"""A dead end that says what would undo it (`deadend.add` with `unless`): what each condition waits for (`models.Wait`,
`state/waits.py`), a host's is listed to its tracks and closes no facet of theirs, its condition passes the secret gate,
which credential meets one, and the stages that follow a dormant facet."""
import re

import pytest
from fixtures.commands import operator_ctx
from fixtures.coordinator import CLEAN, SI, _cve_fact, handback, handler_script, lab, run_to_end
from fixtures.ledger_seed import (
    CLIENTS,
    as_worker,
    attempt,
    attempt_event,
    came_of,
    cut,
    deadend,
    gated_store,
    mk,
    on_a_line,
    refused,
    seed,
    session_says,
    spawn,
)
from fixtures.ledger_seed import REPO as AUDITED
from fixtures.pod import MemoryPod
from fixtures.raw_ledger import recorded
from fixtures.worker import context_of, mcp_over, text_caller

from magi.commands import CommandError, execute
from magi.engagement.render import Selection, render
from magi.state import EventStore
from magi.state import dead_ends as DE
from magi.state import leases as LS
from magi.state import waits as WT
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
NAMED = {SHOP: "10.0.0.7", API: "10.0.0.8", CONSOLE: "10.0.0.9"}         # the address the map holds each under
CREDS = {"ref:shop": {"username": "ana"}, "ref:api": {}, "ref:tenant": {"type": "api-key"}, "ref:backup": {"username": "CORP\\backup"}}


def _outcome(answer: str, host: str, **given) -> tuple[str, dict]:
    return "record_outcome", {"outcomes": [{"answers": {answer: [host]}, "place": "host", **given}]}


WEB = {"place": "service", "service": "443/tcp"}
# By what is closed: what its session waits for, the words for it, what then brings it under another name of the host or the realm (a
# call of the session, or an event), what the refusal of the same wait names, and a wait like it that still stands.
CLOSED = {
    "web application": (
        {"kind": "right", "host": SHOP, "at": "service"}, f"right: any account logs in at a service of {SHOP}",
        [_outcome("opened", NAMED[SHOP], cred="ref:shop", **WEB)], ("ana", f"{NAMED[SHOP]} 443/tcp alone: opened"),
        {"kind": "right", "host": SHOP, "at": "host"}),
    "API token": (
        {"kind": "right", "host": NAMED[API], "service": "443/TCP"}, f"right: any account logs in at 443/tcp of {NAMED[API]}",
        [_outcome("opened", API, cred="ref:api", **WEB)], ("ref:api", "443/tcp alone: opened"),
        {"kind": "right", "host": NAMED[API], "service": "8443/tcp"}),
    "cloud key": (
        {"kind": "right", "host": CLOUD.upper(), "right": "administers"}, f"right: any account administers {CLOUD}",
        [_outcome("opened", CLOUD, cred="ref:tenant", **WEB), _outcome("admin", CLOUD, cred="ref:tenant", **WEB)], ("ref:tenant", "admin"),
        {"kind": "right", "host": CLOUD, "right": "administers", "account": "root"}),
    "host's shell": (
        {"kind": "right", "host": CONSOLE, "right": "runs", "at": "host"}, f"right: any account runs commands on {CONSOLE} itself",
        [_outcome("runs", NAMED[CONSOLE], accounts=["www-data"])], ("www-data", f"{NAMED[CONSOLE]}: runs"),
        {"kind": "right", "host": CONSOLE, "right": "administers"}),
    "host's port": (
        {"kind": "port", "host": CONSOLE, "port": 8443}, f"port: 8443/tcp open on {CONSOLE}",
        [("record_map", {"hosts": [{"host": NAMED[CONSOLE], "ports": ["8443/tcp:https"]}]})], (f"8443/tcp is open on {NAMED[CONSOLE]}",),
        {"kind": "port", "host": CONSOLE, "port": 8443, "proto": "udp"}),
    "network range": (
        {"kind": "scope", "host": "10.0.3.7"}, "scope: 10.0.3.7",
        [{"kind": "scope.add", "section": "in", "entry_kind": "cidr", "value": "10.0.3.0/24", "source": "engagement.yaml"}], ("10.0.3.7 is in scope",),
        {"kind": "scope", "host": "10.0.4.7"}),
    "directory account": (
        {"kind": "right", "account": "backup@corp.test"}, "right: backup of corp.test logs in at any host",
        [_outcome("opened", SI, cred="ref:backup"), {"kind": "directory.upsert", "domain": "corp.test", "netbios": "CORP", "hosts": [SI]}],
        ("corp.test\\backup", "opened"), {"kind": "right", "account": "backup@other.test"}),
}


def _session(tmp_path):
    """(the ledger, the tools of a handler on SI as a run serves them) of a lab whose hosts go by a name and an address, one by the
    name of a domain in scope."""
    d = lab(tmp_path)
    s = seed(EventStore(d), SI)
    spawn(s, SI, worker_id="worker:w1")
    for kind, value in (("cidr", "10.0.0.0/24"), ("host", CLOUD), ("domain", SHOP)):
        s.apply({"kind": "scope.add", "section": "in", "entry_kind": kind, "value": value, "source": "engagement.yaml"})
    for name, address in NAMED.items():
        s.apply({"kind": "map.upsert_host", "host": address, "hostnames": [name]})
    for ref, given in CREDS.items():
        s.apply({"kind": "cred.set", "cred": ref, "type": "token", "found_on": SI, **given})
    return s, text_caller(mcp_over(context_of(d, "handler", "w1", store=s)))


def _closure(n: int, *awaits: dict) -> dict:
    """The arguments that close route `n`, with a condition for each of `awaits`."""
    conditional = {"unless": [f"{COND}, part {k}" for k, _ in enumerate(awaits)], "awaits": [*awaits], "facet": f"route {n}", "severity": "high"}
    return {"objective": f"route {n}", "failure_signature": "a login page", "deadend_kind": "transient", **(conditional if awaits else {})}


@pytest.mark.parametrize("what", CLOSED)
def test_a_condition_says_what_it_waits_for_and_is_refused_once_the_run_holds_it_by_any_name(tmp_path, what):
    waits, words, brings, held, stands = CLOSED[what]
    s, call = _session(tmp_path)
    assert "DE-1" in call("record_deadend", **_closure(1, waits))
    assert on_a_line(viewed(s, "spawn-brief", SI), "DE-1", f"(1) {COND}, part 0 [{words}]")
    for step in brings:
        said = s.apply(step) if isinstance(step, dict) else call(step[0], **step[1])
        assert not said.startswith(("REFUSED", "ERROR")), said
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
