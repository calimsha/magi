"""A chain link follows the review of the finding it names without another recording, and keeps its ledger number."""
import pytest
from fixtures.ledger_seed import attempt, finding_event, mk, refused, reopened, seed
from fixtures.worker import mcp_over, text_caller, worker_ctx

from magi.state import chain_links as CL
from magi.state.views import viewed
from magi.web import chain_graph as CG

LINK = {"kind": "chainlink", "from": "h1", "to": "root@h2", "via": "ssh key"}
MADE = {**LINK, "finding": "F-001"}


def _finding(s, name="key", root="exposed-key"):
    s.apply(finding_event("h1", name, root))


def _links(s) -> list[tuple]:
    return [(x["from"], x["to"], x["via"], x.get("credential"), x.get("status")) for x in s.state["attack_chain"]]


def test_a_link_recorded_again_is_one_row_updated_in_place(tmp_path):
    s = mk(tmp_path)
    seed(s, "h1", "h2")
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
    s.apply({**MADE, "status": "hypothesis"})
    reply = s.apply({**LINK, "status": "confirmed"})                # recorded again without its finding: it still waits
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
    assert len(s.log.events(kinds=("chainlink",))) == 3 and s.verify()
    s.rebuild()
    s = reopened(s, tmp_path)
    assert [n for n, _ in CL.standing(s.state)] == numbered and s.verify()


def test_a_link_refuses_a_lead_a_rejected_or_an_unknown_finding(tmp_path):
    s = mk(tmp_path)
    seed(s, "h1", "h2")
    s.apply({"kind": "finding.lead", "title": "possible key", "severity": "low", "scope_item": "h1",
             "lead_from": "labs/other F-001", "root_cause": "possible-key"})
    refused(s, MADE, match="lead")
    _finding(s)
    s.apply({"kind": "finding.review", "id": "F-002", "verdict": "reject"})
    refused(s, {**LINK, "finding": "F-002"}, match="reject")
    refused(s, {**LINK, "finding": "F-009"}, match="no finding")
    assert s.state["attack_chain"] == [] and s.verify()


def _goal(s, text: str, **kw) -> str:
    s.apply({"kind": "goal.set", "goal_kind": "result", "text": text, **kw}, actor="operator")
    return s.state["goals"][-1]["id"]


def test_a_hop_that_gives_more_than_was_held_names_the_unmet_goals_of_its_target_and_of_the_engagement(tmp_path):
    ctx = worker_ctx(tmp_path, "handler")
    s, call = ctx.store, text_caller(mcp_over(ctx))
    seed(s, "h2")
    for host in ("h1", "h2"):
        s.apply({"kind": "scope.add", "section": "in", "entry_kind": "host", "value": host, "source": "engagement.yaml"})
    _finding(s)
    hop = {"from": "visitor", "to": "shop administrator", "via": "a forged role", "finding": "F-001", "status": "confirmed"}

    def named(**more) -> set[str]:
        said = call("record_chainlink", **hop | more)
        assert not said.startswith("REFUSED"), said
        return {g["id"] for g in s.state.get("goals") or () if f"{g['id']}: {g['text']}" in said}
    s.apply({"kind": "goal.set", "goal_kind": "coverage", "text": "every target is covered"}, actor="operator")
    before = call("record_chainlink", **hop | {"to": "shop customer"})
    assert "goal" not in before and not [e for e in s.log.events(kinds=("chainlink",)) if e.get("gains")]
    whole, own = _goal(s, "read the unreleased price list"), _goal(s, "export the orders of h1", rows=["h1"])
    _goal(s, "read the vault of h2", rows=["h2"])
    assert named(status="hypothesis") == named(status="failed") == set()
    assert named() == {whole, own}
    assert named() == named(via="a stolen session") == named(to="shop customer", via="a guess") == set()
    attempt(s, "h1", "export", "achieved", goal=own, not_a_finding="the goal itself")
    s.apply({"kind": "goal.met", "id": own, "note": "exported"}, actor="operator")
    assert named(to="h2 as deploy", via="a build key") == {whole}
    s.apply({"kind": "finding.review", "id": "F-001", "verdict": "reject"})
    _finding(s, "other", "other-flaw")
    assert named(finding="F-002", via="a second flaw") == {whole}
    s.apply({"kind": "cred.set", "cred": "evidence/session.txt", "type": "token", "found_on": "h1", "valid_on": ["h1"]})
    said = call("record_chainlink", **{"from": "h1", "to": "the payment console", "via": "a session token in a backup",
                                       "credential": "evidence/session.txt", "status": "confirmed"})
    assert f"{whole}: " in said and "waiting" not in said           # rights a credential gave: no finding makes the hop
    assert CL.standing(s.state)[-1][1]["to"] == "the payment console" and "the payment console" in viewed(s, "debrief")
    assert s.log.events(kinds=("chainlink",))[-1].get("gains")
    ctx.wrapping_up = True                                          # a turn that must end is not told to go on
    said = call("record_chainlink", **hop | {"to": "the build server", "finding": "F-002"})
    assert f"{whole}: " in said and "next stage" in said and s.verify()
