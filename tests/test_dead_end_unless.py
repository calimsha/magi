"""A dead end that says what would undo it (`deadend.add` with `unless`): a host's is listed to its tracks and closes
no facet of theirs, its condition passes the secret gate, and the stages that follow a dormant facet."""
import re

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
)

from magi.state import EventStore
from magi.state import dead_ends as DE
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


def test_a_row_whose_only_closed_facet_is_dormant_runs_again_and_one_with_an_exhausted_facet_beside_it_closes(tmp_path):
    """A dormant facet waits for its condition, so the row is not spent."""
    closes = [attempt_event(SI, FACET, "structural"), deadend(SI, **WAITS)]
    d = lab(tmp_path / "dormant")
    script, calls = handler_script(handback("the cookie cannot be forged", emit=closes), CLEAN)
    assert run_to_end(d, script) == "done" and len(calls) == 2
    d = lab(tmp_path / "exhausted")
    emit = [*closes, attempt_event(SI, "web-foothold", "structural")]
    script, calls = handler_script(handback("both routes dead", emit=emit), CLEAN)
    assert run_to_end(d, script, wait_for_operator=False) == "done" and len(calls) == 1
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
