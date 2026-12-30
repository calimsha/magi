"""A dead end that says what would undo it (`deadend.add` with `unless`): a host's is listed to its tracks and closes
no facet of theirs, its condition passes the secret gate, which credential meets one, and the stages that follow a
dormant facet."""
import re

import pytest
from fixtures.commands import operator_ctx
from fixtures.coordinator import CLEAN, SI, _cve_fact, handback, handler_script, lab, run_to_end
from fixtures.ledger_seed import REPO as AUDITED
from fixtures.ledger_seed import (
    attempt,
    attempt_event,
    cut,
    deadend,
    gated_store,
    mk,
    on_a_line,
    refused,
    seed,
    spawn,
)
from fixtures.pod import MemoryPod
from fixtures.worker import context_of, mcp_over, text_caller

from magi.commands import CommandError, execute
from magi.state import EventStore
from magi.state import dead_ends as DE
from magi.state import leases as LS
from magi.state.views import viewed

REPO = "/workspace/app"
AUTH, PATHS = f"{REPO}#auth-session", f"{REPO}#path-handling"
FACET, COND = "forge the session cookie", "the signing key disclosed"
WAITS = {"objective": FACET, "failure_signature": "the signing key is not known", "unless": [COND], "facet": FACET,
         "severity": "high"}
CVE_A, CVE_B = "CVE-2021-41773", "CVE-2021-42013"
_MILESTONE = "a lab milestone, not a flaw"
AWS_KEY = "AKIA" + "IOSFODNN7" + "EXAMPLE"         # the shape of an AWS access key id, spelled in parts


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


def test_a_condition_that_holds_a_literal_secret_is_refused_on_a_type_that_gates_secrets(tmp_path):
    s = gated_store(tmp_path, "h1")
    refused(s, deadend(**{**WAITS, "unless": [f"the key {AWS_KEY} disclosed"]}), match="literal secret")
    s.apply(deadend(**WAITS))
    assert [DE.listed(d) for d in s.state["dead_ends"]] == ["conditional"]


def test_a_credential_meets_a_condition_as_its_one_record_unless_no_row_may_use_it(tmp_path):
    """Refused to a worker and to the operator: one the ledger does not hold, one the operator denied and what derives
    from it, a test account denied on its gate, a provided account the login check did not log in, and a credential
    beside another record."""
    d = lab(tmp_path)
    with EventStore(d) as s:
        seed(s, SI)
        spawn(s, SI, worker_id="worker:w1")
        s.apply(deadend(SI, **WAITS))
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
