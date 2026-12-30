"""A chain link follows its finding's review without another recording, and keeps its ledger number."""
import pytest
from fixtures.ledger_seed import finding_event, mk, refused, reopened, seed

from magi.state import chain_links as CL
from magi.state.views import viewed
from magi.web import chain_graph as CG

LINK = {"kind": "chainlink", "from": "h1", "to": "root@h2", "via": "ssh key", "finding": "F-001"}


def _finding(s, name="key", root="exposed-key"):
    s.apply(finding_event("h1", name, root))


def _links(s) -> list[tuple]:
    return [(x["from"], x["to"], x["via"], x.get("credential"), x.get("status")) for x in s.state["attack_chain"]]


def test_a_link_recorded_again_is_one_row_updated_in_place(tmp_path):
    s = mk(tmp_path)
    seed(s, "h1", "h2")
    _finding(s)
    s.apply({"kind": "finding.review", "id": "F-001", "verdict": "accept"})
    s.apply({**LINK, "credential": "evidence/id_rsa"})
    s.apply(LINK)
    assert _links(s) == [("h1", "root@h2", "ssh key", "evidence/id_rsa", None)] and s.verify()
    s.apply({**LINK, "status": "hypothesis"})
    assert s.verify()
    s.apply({**LINK, "status": "confirmed"})
    assert _links(s) == [("h1", "root@h2", "ssh key", "evidence/id_rsa", "confirmed")] and s.verify()
    s.apply({**LINK, "via": "password reuse", "status": "hypothesis"})
    assert len(_links(s)) == 2 and s.verify()
    s.apply({**LINK, "via": "password reuse", "status": "failed"})
    assert _links(s)[1] == ("h1", "root@h2", "password reuse", None, "failed") and s.verify()
    s.apply({**LINK, "credential": "evidence/id_ed25519"})
    assert _links(s) == [("h1", "root@h2", "ssh key", "evidence/id_ed25519", "confirmed"),
                         ("h1", "root@h2", "password reuse", None, "failed")]
    s.apply({**LINK, "status": "hypothesis"})
    assert _links(s)[0][4] == "hypothesis" and s.verify()
    assert [e.get("status") for e in s.log.events() if e["kind"] == "chainlink"] == [
        None, None, "hypothesis", "confirmed", "hypothesis", "failed", None, "hypothesis"]
    s.rebuild()
    s = reopened(s, tmp_path)
    assert _links(s)[0] == ("h1", "root@h2", "ssh key", "evidence/id_ed25519", "hypothesis") and s.verify()
    refused(s, {**LINK, "status": "proven"}, match="bad event")


@pytest.mark.parametrize("verdict", ["accept", "revise", "reject", "merge"])
def test_a_waiting_link_follows_the_findings_review_in_every_path_reader(tmp_path, verdict):
    s = mk(tmp_path)
    seed(s, "h1", "h2")
    _finding(s)
    _finding(s, "other", "other-flaw")
    s.apply({"kind": "finding.review", "id": "F-002", "verdict": "accept"})
    reply = s.apply({**LINK, "status": "confirmed"})
    s.apply({**LINK, "to": "h1", "via": "other", "finding": "F-002", "status": "confirmed"})
    assert "waiting" in reply and CL.standing(s.state)[0][0] == 2
    assert CL.links(s.state, waiting=True)[0][1]["status"] == "waiting"
    assert "[waiting]" in viewed(s, "chain") and "ssh key" not in viewed(s, "debrief")
    assert not any("ssh key" in e["label"] for e in CG.build(s.state, s.map)["edges"])
    event = {"kind": "finding.review", "id": "F-001", "verdict": "accept" if verdict == "merge" else verdict}
    if verdict == "merge":
        event["duplicate_of"] = "F-002"
    s.apply(event)
    numbered = [n for n, _ in CL.standing(s.state)]
    assert numbered == ([1, 2] if verdict == "accept" else [2])
    assert ("ssh key" in viewed(s, "debrief")) == (verdict == "accept")
    assert ("[waiting]" in viewed(s, "chain")) == (verdict == "revise")
    assert [n for n, _ in CL.links(s.state, waiting=True)] == ([1, 2] if verdict in ("accept", "revise") else [2])
    assert len(s.log.events(kinds=("chainlink",))) == 2 and s.verify()
    s.rebuild()
    s = reopened(s, tmp_path)
    assert [n for n, _ in CL.standing(s.state)] == numbered and s.verify()


def test_a_link_refuses_a_lead_a_rejected_unknown_or_missing_finding(tmp_path):
    s = mk(tmp_path)
    seed(s, "h1", "h2")
    s.apply({"kind": "finding.lead", "title": "possible key", "severity": "low", "scope_item": "h1",
             "lead_from": "labs/other F-001", "root_cause": "possible-key"})
    refused(s, LINK, match="lead")
    _finding(s)
    s.apply({"kind": "finding.review", "id": "F-002", "verdict": "reject"})
    refused(s, {**LINK, "finding": "F-002"}, match="reject")
    refused(s, {**LINK, "finding": "F-009"}, match="no finding")
    refused(s, {k: v for k, v in LINK.items() if k != "finding"}, match="finding")
    assert s.state["attack_chain"] == [] and s.verify()
