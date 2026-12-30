"""Chain links in the ledger (GLOSSARY: Chain link, Link status): a link is its `from`, `to` and `via`, recording it
again updates its row in place (the named status replaces the link's, a credential or finding only when named), a
link names only an accepted finding, the log keeps every record and the snapshot equals a replay after each."""
from fixtures.ledger_seed import mk, refused, reopened, seed

from magi.state.chain_links import fmt_link

LINK = {"kind": "chainlink", "from": "h1", "to": "root@h2", "via": "ssh key"}


def _links(s) -> list[tuple]:
    return [(x["from"], x["to"], x["via"], x.get("credential"), x.get("status")) for x in s.state["attack_chain"]]


def test_a_link_recorded_again_is_one_row_updated_in_place(tmp_path):
    s = mk(tmp_path)
    seed(s, "h1", "h2")
    s.apply({**LINK, "credential": "evidence/id_rsa"})
    s.apply(LINK)                                                                          # recorded again, naming less
    assert _links(s) == [("h1", "root@h2", "ssh key", "evidence/id_rsa", None)] and s.verify()   # the credential kept
    s.apply({**LINK, "status": "hypothesis"})
    assert s.verify()
    s.apply({**LINK, "status": "confirmed"})
    assert _links(s) == [("h1", "root@h2", "ssh key", "evidence/id_rsa", "confirmed")] and s.verify()
    s.apply({**LINK, "via": "password reuse", "status": "hypothesis"})                    # another technique: another link
    assert len(_links(s)) == 2 and s.verify()
    s.apply({**LINK, "via": "password reuse", "status": "failed"})
    assert _links(s)[1] == ("h1", "root@h2", "password reuse", None, "failed") and s.verify()
    s.apply({**LINK, "credential": "evidence/id_ed25519"})                                  # no status named: kept
    assert _links(s) == [("h1", "root@h2", "ssh key", "evidence/id_ed25519", "confirmed"),
                         ("h1", "root@h2", "password reuse", None, "failed")]
    assert s.verify()
    s.apply({**LINK, "status": "hypothesis"})                                               # any transition, last wins
    assert _links(s)[0][4] == "hypothesis" and s.verify()
    assert [e.get("status") for e in s.log.events() if e["kind"] == "chainlink"] == [
        None, None, "hypothesis", "confirmed", "hypothesis", "failed", None, "hypothesis"]  # the log keeps every record
    assert s.replay()[0]["attack_chain"] == s.state["attack_chain"]
    s.rebuild()
    assert len(_links(s)) == 2 and s.verify()
    s = reopened(s, tmp_path)                                                               # the tables hold the rows
    assert _links(s)[0] == ("h1", "root@h2", "ssh key", "evidence/id_ed25519", "hypothesis")
    refused(s, {**LINK, "status": "proven"}, match="bad event")


def test_a_link_names_only_an_accepted_finding_and_carries_it(tmp_path):
    """`finding` names the accepted finding that makes the hop: an unknown, pending or rejected one is refused and
    leaves no trace; a link recorded again without one keeps it; the chain's line and the table carry it."""
    s = mk(tmp_path)
    seed(s, "h1", "h2")
    for n in (1, 2):
        s.apply({"kind": "finding.add", "title": f"flaw {n}", "severity": "high", "artifact": f"f{n}.md",
                 "scope_item": "h1"})
    refused(s, {**LINK, "finding": "F-009"}, match="F-009")
    refused(s, {**LINK, "finding": "F-001"}, match="F-001")                                  # pending review
    s.apply({"kind": "finding.review", "id": "F-001", "verdict": "reject"})
    refused(s, {**LINK, "finding": "F-001"}, match="F-001")
    assert s.state["attack_chain"] == [] and s.verify()
    s.apply({"kind": "finding.review", "id": "F-002", "verdict": "accept"})
    s.apply({**LINK, "finding": "F-002", "status": "confirmed"})
    s.apply({**LINK, "status": "confirmed"})                                                # recorded again, naming none
    assert [x.get("finding") for x in s.state["attack_chain"]] == ["F-002"] and s.verify()
    assert "F-002" in fmt_link(1, s.state["attack_chain"][0])
    assert s.replay()[0]["attack_chain"] == s.state["attack_chain"]
    s = reopened(s, tmp_path)                                                               # the table holds it
    assert s.state["attack_chain"][0]["finding"] == "F-002"
