"""A finding's capability is read from its gate (GLOSSARY: Capability; security.md G1): the gate's first decision is
the finding's, kept by the gate history; no record writes it on the finding."""
from fixtures.ledger_seed import as_worker, mk, refused, seed, spawn

from magi.state import capability as CP
from magi.state import gates as GT
from magi.state.views import viewed

FIXTURE = {"kind": "fixture.add", "what": "a local admin", "where": "h1 SAM", "removal": "delete the user"}


def _accepted(s, n: int) -> str:
    s.apply({"kind": "finding.add", "title": f"weak acl {n}", "severity": "high", "scope_item": "h1",
             "draft": f"findings/h1-acl-{n}.md", "artifact": f"evidence/acl-{n}.txt", "root_cause": f"weak-acl-{n}"})
    fid = s.state["findings"][-1]["id"]
    s.apply({"kind": "finding.review", "id": fid, "verdict": "accept"})
    return fid


def _asked(s, si: str, fid: str) -> dict:
    """The `capability` gate a session on row `si` opens for accepted finding `fid` (`capability.gate`)."""
    f = CP.named(s.state, fid)
    assert f is not None
    return CP.gate(si, f)


def test_a_capability_is_its_gates_first_decision_for_every_row_and_no_record_writes_it_on_the_finding(tmp_path):
    s = mk(tmp_path)
    seed(s, "h1", "h2")
    yes, no = _accepted(s, 1), _accepted(s, 2)
    spawn(s, "h1", worker_id="worker:w1")
    spawn(s, "h2", worker_id="worker:w2")
    refused(s, {**FIXTURE, "capability": yes, "actor": "worker:w1"}, match=f"capability of {yes} is not approved")
    asked = {fid: _asked(s, "h1", fid) for fid in (yes, no)}
    for ev in asked.values():
        as_worker(s, ev, "worker:w1")
    refused(s, {**_asked(s, "h2", yes), "actor": "worker:w2"}, match="a capability gate is open")
    for fid, status in ((yes, "approved"), (no, "denied")):
        s.apply({"kind": "gate.decide", "scope_item": "h1", "next_step": asked[fid]["next_step"], "status": status},
                actor="operator")
    assert GT.recorded(s, lambda h: (h.capability(yes), h.capability(no))) == ("approved", "denied")
    as_worker(s, {**FIXTURE, "scope_item": "h2", "capability": yes}, "worker:w2")
    refused(s, {**FIXTURE, "capability": no, "actor": "worker:w1"}, match=f"capability of {no} is denied")
    refused(s, {**_asked(s, "h2", yes), "actor": "worker:w2"}, match="is approved: one decision")
    assert all("capability" not in f for f in s.state["findings"])
    brief = viewed(s, "spawn-brief", "h1")
    assert "capability approved (built with it: fx-1 on h2)" in brief and "capability denied" in brief
    assert s.verify()
