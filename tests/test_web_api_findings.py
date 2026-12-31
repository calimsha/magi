"""The client's Findings page over the JSON API: the findings, leads and dead ends and their panes, the report pages,
the debrief and the rendered cuts, for a live and for an archived engagement."""
import re
import shutil
from collections import defaultdict

import pytest
from fixtures.engyaml import amend_engagement, new_engagement
from fixtures.ledger_seed import as_worker, finding_event, host_lead, proof_checked, seed
from fixtures.picked import CLAIM, LEADS, QUESTION, UNPICKED, WILD, host_of, picked_ledger
from fixtures.raw_ledger import written_elsewhere
from fixtures.web import (
    BOUNTY_REVIEWS,
    ENG,
    GATED,
    HOSTILE_MARKUP,
    ArchiveWatch,
    archived,
    bounty_client,
    command,
    evidence_client,
    pod_running,
    pod_status_is,
    read_only_client,
    seed_engagement,
    seeded_client,
    signed_in,
)

from magi.state import EventStore
from magi.state import lines as LN
from magi.state import picks as PK
from magi.state.text import short_name
from magi.state.views import plan as PL
from magi.state.views import viewed
from magi.web.tabs import SUBTABS
from magi.web.tabs import findings as FT


def test_a_finding_reads_in_place_with_its_ledger_fields_and_a_sanitised_body(tmp_path):
    c, _root, d = seeded_client(tmp_path, browser=True)
    with EventStore(d) as st:
        st.apply(finding_event("10.0.0.5", "ssrf", "unfiltered-fetch", "high", preconditions=["a mailbox session"]))
        fid = next(f["id"] for f in st.state["findings"] if f["title"] == "ssrf")
        st.apply({"kind": "finding.review", "id": fid, "verdict": "revise",
                  "note": "needs evidence/ssrf/response.txt and ref:cred-7"})
    (d / "findings").mkdir(exist_ok=True)
    (d / "findings" / "10.0.0.5-ssrf.md").write_text("# SSRF\n\n<script>alert(1)</script>\n\nbody text\n")
    r = c.get(f"{ENG}/findings/{fid}").json()
    assert (r["f"]["root_cause"], r["f"]["preconditions"], r["f"]["review"]) == ("unfiltered-fetch", ["a mailbox session"], "revise")
    assert r["refs"] == ["evidence/ssrf/response.txt", "ref:cred-7"] and r["source"] == "promoted"
    assert "body text" in r["html"] and "<script" not in r["html"]
    rows = _shown(c)
    assert [x["id"] for x in rows] == [fid, "F1"]                                  # highest severity first
    assert c.get(f"{ENG}/findings/F9").status_code == 404


def test_the_report_pages_list_with_their_reviews_and_read_as_pages(tmp_path):
    c, _root, _d = seeded_client(tmp_path, browser=True)
    docs = c.get(f"{ENG}/tabs/findings", params={"sub": "deliverables"}).json()
    assert [(x["name"], x["host"]) for x in docs["docs"]] == [("analysis.md", False), ("writeup.md", True)]
    page = c.get(f"{ENG}/docs/writeup.md").json()
    assert "<table>" in page["html"] and page["source"] == "promoted (engagement dir)"
    assert c.get(f"{ENG}/docs/nope.md").status_code == 404


# ---------------------------------------------------------------- the list, the reader and what it may show

BB = "/api/e/bugbounty/prog"


def _docs(c, base=ENG):
    """The Deliverables sub-tab's model: document name → its row."""
    m = c.get(f"{base}/tabs/findings", params={"sub": "deliverables"}).json()
    return m, {x["name"]: x for x in m["docs"]}


def _shown(c, base=ENG, **q) -> list[dict]:
    """The finding rows of the Findings list, every group's in order."""
    m = c.get(f"{base}/tabs/findings", params={"sub": "findings", **q}).json()
    return [r for g in m["groups"] for r in g["rows"]]


def _list(c, sub: str, base=ENG, **q) -> dict:
    """A list of the tab as its page reads it, each group by its key."""
    m = c.get(f"{base}/tabs/findings", params={"sub": sub, **q}).json()
    return m | {"groups": {g["key"]: g for g in m["groups"]}}


def _ids(m: dict) -> dict[str, list[str]]:
    return {key: [r["id"] for r in g["rows"]] for key, g in m["groups"].items()}


def test_the_findings_are_lines_by_severity_with_what_the_sentence_counts(tmp_path):
    c, _root, d = seeded_client(tmp_path, browser=True)
    with EventStore(d) as st:
        st.apply({"kind": "finding.add", "id": "F2", "title": HOSTILE_MARKUP, "severity": "critical", "artifact": "evidence/F2.txt",
                  "scope_item": "10.0.0.5"})
    m = _list(c, "findings")
    assert list(m["groups"]) == ["critical", "low"] and [(r["id"], r["name"], r["where"], r["review"]) for r in _shown(c)] == [
        ("F2", HOSTILE_MARKUP, "10.0.0.5", "pending"), ("F1", "weak config", "10.0.0.5", "pending")]
    assert (m["tally"], m["demonstrated"]) == ({"critical": 1, "low": 1}, 0)
    assert m["reviews"] == {"pending": 2, "accept": 0, "revise": 0, "reject": 0}
    assert c.get(f"{ENG}/frags/findings").json()["rows"] == [r for g in m["groups"].values() for r in g["rows"]]    # the Overview's


def test_a_group_opens_with_ten_lines_and_gives_the_rest_fifty_at_a_time(tmp_path):
    c, _root, d = seeded_client(tmp_path, browser=True)
    with EventStore(d) as st:
        st.apply_many([{"kind": "finding.add", "id": f"H{n:02d}", "title": f"h{n}", "severity": "high",
                        "artifact": f"evidence/H{n:02d}.txt", "scope_item": "10.0.0.5"} for n in range(75)])
    first = _list(c, "findings")["groups"]
    assert (first["high"]["total"], len(first["high"]["rows"]), first["high"]["left"], first["low"]["left"]) == (75, 10, 65, 0)
    rest = [_list(c, "findings", group="high", page=n) for n in (2, 3, 4)]
    assert [list(m["groups"]) for m in rest] == [["high"]] * 3                       # the group asked, alone
    assert [(len(m["groups"]["high"]["rows"]), m["groups"]["high"]["left"]) for m in rest] == [(50, 15), (15, 0), (0, 0)]
    assert [r["id"] for m in (first["high"], *(m["groups"]["high"] for m in rest)) for r in m["rows"]] == [f"H{n:02d}" for n in range(75)]


def _twice(st: EventStore, si: str, title: str, again: str) -> str:
    """The id of the finding `title` of row `si`, drafted a second time as `again`: an instance of it."""
    for name in (title, again):
        st.apply(finding_event(si, name, "export", "high"))
    return st.state["findings"][-1]["id"]


def test_one_search_box_reads_an_address_a_cve_and_any_other_text(tmp_path):
    """An address or a network finds the findings on it; a CVE id those that name it in any text of theirs or of an
    instance, and no longer id that starts with it; the rest is text of the line or part of a host's name."""
    c, _root, d = seeded_client(tmp_path, browser=True)
    with EventStore(d) as st:
        seed(st, "10.0.1.9", "shop.example.com")
        for si, title, cause in (("10.0.1.9", "path traversal, CVE-2021-41773", "old-httpd"),
                                 ("10.0.0.5", "a longer id, CVE-2021-417731", "other-httpd")):
            st.apply(finding_event(si, title, cause, "high"))
        export = _twice(st, "shop.example.com", "open export", "cve-2021-9999")
        ids = {f["title"]: f["id"] for f in st.state["findings"]}

    def found(q: str, **more) -> set[str]:
        return {x for rows in _ids(_list(c, "findings", q=q, **more)).values() for x in rows}
    traversal, longer = ids["path traversal, CVE-2021-41773"], ids["a longer id, CVE-2021-417731"]
    assert found("10.0.1.9") == found("10.0.1.0/24") == {traversal}
    assert found("10.0.0.0/24") == {"F1", longer}
    assert found("cve-2021-41773") == {traversal} and found("CVE-2021-9999") == {export} and found("Shop.example") == {export}
    assert found("WEAK") == {"F1"} == found("f1") and found("nothing") == set()
    m = _list(c, "findings", q="10.0.1.0/24", status="accept")
    assert (m["total"], m["of"], m["status"]["pending"], m["status"]["accept"]) == (0, 4, 1, 0)                 # a chip counts what it would list


def test_a_finding_is_read_by_the_id_of_an_instance_of_it(tmp_path):
    c, _root, d = seeded_client(tmp_path, browser=True)
    with EventStore(d) as st:
        fid = _twice(st, "10.0.0.5", "open export", "export again")
        for rid in (fid, f"{fid}.1"):
            st.apply({"kind": "finding.review", "id": rid, "verdict": "accept"})
    [held] = c.get(f"{ENG}/findings/{fid}").json()["f"]["instances"]
    whole, of = (c.get(f"{ENG}/findings/{i}").json() for i in (fid, held["id"]))
    assert of["f"]["id"] == fid
    for m, named, back in ((whole, fid, ""), (of, held["id"], f"send back {fid}")):      # each is rated by its own id
        rate, send = m["a"]["finding-rate"], m["a"]["finding-send-back"]
        assert named in rate["choices"]["finding"] and rate["why_not"] == "", named
        assert (named in send["choices"]["finding"]) is not bool(back) and send["why_not"].endswith(back), named
    assert {r["id"]: r["also"] for r in _shown(c)} == {fid: 1, "F1": 0}


# ---------------------------------------------------------------- leads and dead ends

@pytest.fixture
def picked(tmp_path):
    """A client of `picked_ledger`, its address and its directory."""
    d = picked_ledger(tmp_path)
    return signed_in(d.parents[1]), f"/api/e/client/{d.name}", d


def test_the_leads_are_one_list_by_how_each_stands(picked):
    c, url, _d = picked
    m = _list(c, "leads", url)
    assert {key: {r["state"] for r in g["rows"]} for key, g in m["groups"].items()} == {
        "settle": {"", PK.LEFT}, "scout": {PK.DUE, PK.HELD, PK.REVIEW, PK.BACK}, "client": {PK.CLIENT}, "held": {PK.HOLDS},
        "closed": {PK.CLEAR, PK.RULED_OUT, PK.ASIDE}}
    assert (m["total"], m["of"]) == (11, 11)
    [client] = m["groups"]["client"]["rows"]
    assert client == {"id": LEADS[PK.CLIENT], "name": f"The export page of {host_of(PK.CLIENT)} answers anyone",
                      "where": host_of(PK.CLIENT), "state": PK.CLIENT, "met": False, "by": "DE-2"}
    assert _ids(_list(c, "leads", url, q=LEADS[PK.HELD].lower())) == {"scout": [LEADS[PK.HELD]]}
    assert _ids(_list(c, "leads", url, q=f"front page of {UNPICKED}")) == {"settle": ["F-011"]}      # what was seen
    assert [*_list(c, "leads", url, group="held")["groups"]] == ["held"]


def test_the_counts_say_what_each_list_holds_a_lead_in_every_standing_and_an_archive_alike(picked):
    c, url, d = picked
    with EventStore(d) as st:
        st.apply(finding_event(WILD, "open export", "export", "high"))
        st.apply({"kind": "finding.lead", "title": "a key leak", "scope_item": WILD, "root_cause": "key-leak", "affected": UNPICKED,
                  "lead_from": "client/old", "severity": "high"}, actor="operator")     # imported: no scout can be sent to it
    counts = c.get(f"{url}/frags/counts").json()
    assert counts["leads"] == {"settle": 2, "owed": 1, "scout": 4, "client": 1, "held": 1, "closed": 3}
    assert counts["dead-ends"] == {"conditional": 1, "claimed": 1}
    for part in ("findings", "leads", "dead-ends"):
        assert counts[part] == _list(c, part, url)["tally"], part
    assert counts["hosts"] == c.get(f"{url}/tabs/targets").json()["of"] and counts["targets"] == 1
    arc = archived(d.parents[1], d)
    old = signed_in(d.parents[1]).get(f"/api/e/labs/{arc.name}/frags/counts").json()
    assert all(old[k] == counts[k] for k in ("findings", "leads", "dead-ends", "hosts", "targets"))


def test_a_lead_waits_for_the_review_of_the_very_record_that_proves_it(tmp_path):
    """The finding is accepted and the instance of it that names the lead is not judged yet."""
    c, _root, d = seeded_client(tmp_path, browser=True)
    with EventStore(d) as st:
        lead = host_lead(st, "10.0.0.5", "/export")
        st.apply(finding_event("10.0.0.5", "open export", "export", "high"))
        fid = st.state["findings"][-1]["id"]
        st.apply({"kind": "finding.review", "id": fid, "verdict": "accept"})
        again = finding_event("10.0.0.5", "again", "export", "high", facet=lead, proof=EFFECT)
        as_worker(st, again, "worker:handler-1")
        assert [(key, g["rows"][0]["state"], g["rows"][0]["by"]) for key, g in _list(c, "leads")["groups"].items()] == [("closed", PK.UNPROVEN, None)]
        proof_checked(st, again["draft"], EFFECT, grade="effect")
        assert _list(c, "leads")["groups"]["scout"]["rows"][0]["by"] == fid
        st.apply({"kind": "finding.review", "id": f"{fid}.1", "verdict": "accept"})
    assert [(key, g["rows"][0]["state"]) for key, g in _list(c, "leads")["groups"].items()] == [("held", PK.HOLDS)]
    assert c.get(f"{ENG}/findings/{fid}").json()["proves"] == [lead]


def test_a_leads_pane_holds_it_whole_with_the_command_that_settles_it(picked):
    c, url, _d = picked
    m = c.get(f"{url}/frags/lead", params={"id": "F-011"}).json()
    assert m["lead"]["title"] == CLAIM.format(UNPICKED) and m["lead"]["lead_by"]["saw"].startswith("a link to /reports")
    assert (m["a"]["lead-settle"]["choices"]["lead"], m["a"]["lead-settle"]["why_not"]) == (["F-011"], "")
    due = c.get(f"{url}/frags/lead", params={"id": LEADS[PK.DUE]}).json()["a"]["lead-settle"]
    assert due["choices"]["lead"] == [] and "its scout is due" in due["why_not"]
    assert c.get(f"{url}/frags/lead", params={"id": "F-999"}).json()["lead"] is None


def test_the_dead_ends_are_listed_by_what_would_open_them_again(picked):
    c, url, d = picked
    long = "whether the admin console of a-rather-long-name-of-a-host.internal.example.com takes the default password"
    with EventStore(d) as st:
        for objective in (long, HOSTILE_MARKUP):
            st.apply({"kind": "deadend.add", "objective": objective, "failure_signature": "401 to every try", "target": WILD,
                      "deadend_kind": "transient", "why": "tried twice"}, actor="operator")
        st.apply({"kind": "deadend.lift", "id": "DE-4", "lifted_by": "the wrong page"}, actor="operator")
    m = _list(c, "dead-ends", url)
    assert _ids(m) == {"conditional": ["DE-2"], "claimed": ["DE-1"], "settled": ["DE-4", "DE-3"]}
    assert [r["state"] for r in m["groups"]["settled"]["rows"]] == ["lifted", "standing"]
    assert _ids(_list(c, "dead-ends", url, q="default password")) == {"settled": ["DE-3"]}
    whole = c.get(f"{url}/frags/dead_end", params={"id": "DE-3"}).json()["dead_end"]
    assert (whole["objective"], whole["failure_signature"], whole["why"]) == (long, "401 to every try", "tried twice")
    asks = c.get(f"{url}/frags/dead_end", params={"id": "DE-2"}).json()["dead_end"]
    assert (asks["unless"], asks["met"], asks["named"]) == ([{"text": QUESTION, "wait": "client", "detail": None}], None, [LEADS[PK.CLIENT]])
    assert c.get(f"{url}/frags/dead_end", params={"id": "DE-9"}).json()["dead_end"] is None


def test_a_dead_ends_pane_offers_what_applies_to_it_and_a_form_its_own_conditions_and_the_facts_of_the_host_picked(tmp_path):
    c, _root, d = seeded_client(tmp_path, browser=True)
    add = {"kind": "deadend.add", "objective": "forge the cookie", "failure_signature": "the key is not known", "target": "10.0.0.5",
           "deadend_kind": "transient"}
    with EventStore(d) as st:
        st.apply({**add, "unless": ["the key leaks", "the console answers"], "facet": "the cookie", "severity": "high",
                  "awaits": [{"kind": "judgement"}, {"kind": "port", "host": "10.0.0.6", "port": 8443}]}, actor="operator")
        st.apply({**add, "objective": "guess the key"}, actor="operator")
        st.apply({"kind": "map.upsert_host", "host": "10.0.0.5", "facts": [{"what": "signing key", "method": "read", "value": "in /app.js"}]})
        st.apply({"kind": "map.upsert_host", "host": "10.0.0.6"})
        st.apply({**add, "objective": "sign a token", "unless": ["the key leaks"], "awaits": [{"kind": "judgement"}], "facet": "a token",
                  "severity": "high"}, actor="operator")
        st.apply({"kind": "cred.set", "cred": "evidence/app.key", "type": "api-key", "found_on": "10.0.0.6"})

    def why(did: str) -> dict[str, str]:
        a = c.get(f"{ENG}/frags/dead_end", params={"id": did}).json()["a"]
        assert all((did in rec["choices"].get("deadend", [])) is not bool(rec["why_not"]) for rec in a.values())
        return {slug: rec["why_not"] for slug, rec in a.items()}
    assert why("DE-1") == {"deadend": "", "met": ""} and why("DE-2") == {"deadend": "", "met": "it waits for no condition"}

    def offered(**given: str) -> dict[str, list[dict]]:
        return c.get(f"{ENG}/actions/met", params={"deadend": "DE-1", **given}).json()

    def may(**given: str) -> dict[str, list[str]]:
        return {k: [x["value"] for x in v] for k, v in offered(**given).items()}
    asked = may()
    assert (asked["condition"], asked["on"], asked["fact"]) == (["1", "2"], ["10.0.0.5"], []) and "F1" in asked["finding"]
    assert "8443/tcp open on 10.0.0.6" in str(offered()["condition"][1])
    assert "signing-key" in may(on="10.0.0.5")["fact"]
    r = command(c, "met", deadend="DE-1", condition="2", on="10.0.0.5", fact="signing-key")
    assert r.status_code == 200, r.text
    whole = c.get(f"{ENG}/frags/dead_end", params={"id": "DE-1"}).json()["dead_end"]
    assert (whole["state"], whole["met"], whole["met_by"]) == ("met", 2, "fact signing-key on 10.0.0.5")
    assert whole["unless"] == [{"text": "the key leaks", "wait": "judgement", "detail": None},
                               {"text": "the console answers", "wait": "port", "detail": "8443/tcp open on 10.0.0.6"}]
    assert _ids(_list(c, "dead-ends", ENG, q="8443/tcp")) == {"settled": ["DE-1"]}
    assert why("DE-1") == {"deadend": "it is an open route already", "met": "it waits for no condition"}
    assert "evidence/app.key" in may(deadend="DE-3")["cred"]
    r = command(c, "met", deadend="DE-3", condition="1", cred="evidence/app.key")
    assert r.status_code == 200, r.text
    assert c.get(f"{ENG}/frags/dead_end", params={"id": "DE-3"}).json()["dead_end"]["met_by"] == "credential evidence/app.key"
    with EventStore(d) as st:
        st.apply({**add, "objective": "log in to the console", "unless": ["it answers"], "facet": "the console", "severity": "high",
                  "awaits": [{"kind": "port", "host": "10.0.0.6", "port": 8443}]}, actor="operator")
        st.apply({"kind": "map.upsert_host", "host": "10.0.0.6", "ports": ["8443/tcp:https"]})
        st.apply({"kind": "deadend.meet", "deadend": "DE-4", "condition": 1, "wait": "port", "host": "10.0.0.6"}, actor="coordinator")
    assert c.get(f"{ENG}/frags/dead_end", params={"id": "DE-4"}).json()["dead_end"]["met_by"] == "port 8443/tcp open on 10.0.0.6"
    for lines in (c.get(f"{ENG}/tabs/console").json()["lines"], c.get(f"{ENG}/targets/10.0.0.5").json()["card"]["lines"]):
        assert [x["target"] for x in lines if "DE-4 is open again by itself" in x["text"] and "10.0.0.6" in x["text"]] == ["10.0.0.5"]


def test_a_lead_and_a_dead_end_go_by_the_name_their_recorder_gave_with_the_sentence_whole_in_the_pane(tmp_path):
    """Holds on the lists, in the search, among a target's facets and in the journal; a record with no name goes by its
    first clause."""
    c, _root, d = seeded_client(tmp_path, browser=True)
    claim, objective = "the order export answers a request with no cookie", "whether the login takes a default password"
    with EventStore(d) as st:
        lead, plain = (host_lead(st, "10.0.0.5", None, claim=claim, **kw) for kw in ({"name": "open <b>export</b>\n of orders"}, {}))
        for kw in ({"name": "no `default` password", "generalizes": True}, {}):
            st.apply({"kind": "deadend.add", "objective": objective, "failure_signature": "401 to every try", "target": "10.0.0.5",
                      "deadend_kind": "transient", **kw}, actor="operator")
        debrief = viewed(st, "debrief")
    called, unnamed = "Open <b>export</b> of orders", "The order export answers a request with no cookie"
    assert all(f"{fid} [lead] 10.0.0.5 {name!r}" in debrief for fid, name in ((lead, called), (plain, unnamed)))
    assert "[transient,generalizes] No default password -> 401" in debrief and objective not in debrief
    [group] = _list(c, "leads")["groups"].values()
    assert {r["id"]: r["name"] for r in group["rows"]} == {lead: called, plain: unnamed}
    [group] = _list(c, "dead-ends")["groups"].values()
    assert {r["id"]: r["name"] for r in group["rows"]} == {"DE-1": "No default password", "DE-2": "Whether the login takes a default password"}
    assert _ids(_list(c, "leads", q="<b>export")) == {"owed": [lead]} and _ids(_list(c, "dead-ends", q="no default")) == {"settled": ["DE-1"]}
    whole = c.get(f"{ENG}/frags/lead", params={"id": lead}).json()["lead"]
    assert (whole["name"], whole["title"]) == (called, claim)
    whole = c.get(f"{ENG}/frags/dead_end", params={"id": "DE-1"}).json()["dead_end"]
    assert (whole["name"], whole["objective"]) == ("No default password", objective)
    with EventStore(d, readonly=True) as st:
        facets = {f["id"]: (f["name"], f["claim"]) for f in PL.row_facets(st.state, st.map, "10.0.0.5") if f.get("claim")}
        lines = [x["text"] for x in LN.lines_of(st.log.tail(0, ("lead.add", "deadend.add")), st.state)]
    assert facets == {lead: (called, claim), plain: (unnamed, claim)}
    assert [x.partition(": ")[2] for x in lines] == [called, unnamed, "No default password → 401 to every try",
                                                     "Whether the login takes a default password → 401 to every try"]


HOST = "a-rather-long-name-of-a-host.internal.example.com"


@pytest.mark.parametrize(("said", "name"), [
    ("the export page of the shop answers anyone; the login does not", "The export page of the shop answers anyone"),
    ("is the export at /reports meant to be public? It holds invoices", "Is the export at /reports meant to be public?"),
    ("the server at 10.0.0.5 runs v1.2.3 of it. An older one leaks", "The server at 10.0.0.5 runs v1.2.3 of it"),
    ("**The** `admin` page takes [a token](https://x.example/?q=1) from anyone", "The admin page takes a token from anyone"),
    ("*.example.com answers with the same page", "*.example.com answers with the same page"),
    ("Settle lead F-012 on shop.example.com by looking: the export answers anyone", "The export answers anyone"),
    ("short; not a name", "Short; not a name"), ("", "")])
def test_a_record_without_a_name_is_named_by_its_first_clause(said, name):
    assert short_name(said) == name


def test_a_long_claim_with_no_clause_end_is_cut_at_a_word_and_inside_a_long_host_name():
    words = short_name("the search field of the public catalogue passes what is typed to the database without any quoting at all")
    assert words == "The search field of the public catalogue passes what is typed to the database…"
    host = short_name(f"the password reset form that is served by the host {HOST} answers")
    assert len(host) == 80 and host.endswith("host a-rather-long-name-of-a-host…")


def test_an_unreadable_finding_body_falls_back_to_the_ledger_fields_with_the_reason(tmp_path, monkeypatch):
    c, _root, d = seeded_client(tmp_path, browser=True)
    (d / "findings" / "F1.md").unlink()                                                 # not promoted
    with EventStore(d) as st:
        st.apply({"kind": "finding.review", "id": "F1", "verdict": "revise",
                  "note": "claim needs evidence/ssh/banner.txt and ref:cred-7 <script>alert(1)</script>"})
    r = c.get(f"{ENG}/findings/F1").json()
    f = r["f"]
    assert (f["title"], f["severity"], f["scope_item"], f["review"], f["container_artifact"]) == (
        "weak config", "low", "10.0.0.5", "revise", "findings/F1.md")
    assert r["refs"] == ["evidence/ssh/banner.txt", "ref:cred-7"] and r["html"] is None and r["source"] == ""
    assert f["note"].endswith("<script>alert(1)</script>")                              # data: the client shows it as text
    assert r["missing"] and r["draft_reason"]
    pod_running(monkeypatch, {"/workspace/findings/F1.md": "# Draft body\n"})           # with the pod running: the draft
    r = c.get(f"{ENG}/findings/F1").json()
    assert "Draft body" in r["html"] and r["draft_reason"] is None and r["missing"] == ""


def test_a_finding_with_no_artifact_recorded_has_no_body_and_no_reason_to_read_one(tmp_path):
    _root, d = seed_engagement(tmp_path)
    with EventStore(d, readonly=True) as st:
        bare = FT.finding_view({"id": "X", "title": "t", "severity": "low", "review": "pending"}, d, st.instances)
    assert bare["html"] is None and bare["missing"] and bare["draft_reason"] is None


def test_a_draft_is_read_from_the_pod_at_its_workspace_path_within_the_line_caps(tmp_path, monkeypatch):
    c, _root, d = seeded_client(tmp_path, browser=True)
    (d / "findings" / "F1.md").unlink()
    with EventStore(d) as st:
        st.apply(finding_event("10.0.0.5", "abs", "absolute-draft", draft="/workspace/findings/abs.md"))
    reads: list[tuple[str, int]] = []

    def pod_read(_container, path, *, limit, **_kw):
        reads.append((path, limit))
        return "# Read\n"
    pod_status_is(monkeypatch, {"status": "running"})
    monkeypatch.setattr("magi.web.pods.pod_read", pod_read)
    ids = {x["name"]: x["id"] for x in _shown(c)}
    c.get(f"{ENG}/findings/F1")                                                         # a relative draft: under /workspace
    c.get(f"{ENG}/findings/{ids['abs']}")                                               # an absolute one stays as recorded
    c.get(f"{ENG}/docs/analysis.md")                                                    # a document: /workspace/<name>
    assert reads == [("/workspace/findings/F1.md", 2000), ("/workspace/findings/abs.md", 2000),
                     ("/workspace/analysis.md", 5000)]
    n = len(reads)
    for name in ("../etc/passwd", "report.md", "findings/F1.md", "engagement.yaml"):    # not the set's: the pod is never asked
        assert c.get(f"{ENG}/docs/{name}").status_code == 404, name
    assert len(reads) == n


def test_a_finding_and_a_documents_draft_are_shown_as_the_pod_holds_them_on_a_type_that_gates_secrets(tmp_path, monkeypatch):
    """On a secret-gated engagement the operator reads a draft in the pod as written, passwords included, as in its
    terminal."""
    seed_engagement(tmp_path)
    acme = new_engagement(tmp_path / "engagements" / "client" / "acme", "acme", "client")
    with EventStore(acme) as st:
        st.apply({"kind": "finding.add", "id": "F1", "title": "weak config", "severity": "low",
                  "artifact": "findings/F1.md", "scope_item": "10.0.0.5"})
    pod_running(monkeypatch, defaultdict(lambda: "# Draft\n\npassword: Hunter2!\n"))
    c = signed_in(tmp_path / "engagements")
    for r in (c.get("/api/e/client/acme/findings/F1").json(),
              c.get("/api/e/client/acme/docs/analysis.md", params={"draft": 1}).json()):
        assert r["source"] == "draft in the pod" and "password: Hunter2!" in r["html"]


@pytest.mark.skipif(not shutil.which("realpath"), reason="needs realpath")
def test_on_a_secret_gated_type_a_findings_draft_never_shows_the_file_of_a_recorded_credential(tmp_path, monkeypatch):
    """The artifact is the credential's evidence file, holding only a short value that no prose redaction finds."""
    c, root, tree = evidence_client(tmp_path, monkeypatch, {"evidence/creds/pw.txt": "hunter2\n"})
    (tree / "evidence" / "pw-hard.txt").hardlink_to(tree / "evidence" / "creds" / "pw.txt")
    for eng in ("client/acme", "labs/box1"):
        with EventStore(root / eng) as st:
            st.apply({"kind": "cred.set", "cred": "evidence/creds/pw.txt", "type": "password", "username": "svc",
                      "found_on": "10.0.0.5"})
            for fid, name in (("F7", "creds/pw.txt"), ("F8", "pw-hard.txt")):
                st.apply({"kind": "finding.add", "id": fid, "title": "weak password", "severity": "low",
                          "artifact": str(tree / "evidence" / name), "scope_item": "10.0.0.5"})
    for fid in ("F7", "F8"):
        r = c.get(f"{GATED}/findings/{fid}")
        assert (r.json()["html"], r.json()["missing"]) == (None, "not promoted; draft unavailable") and "hunter2" not in r.text
        assert "hunter2" in c.get(f"{ENG}/findings/{fid}").json()["html"], fid


@pytest.mark.skipif(not shutil.which("realpath"), reason="needs realpath")
def test_on_a_secret_gated_type_a_findings_draft_withholds_a_credential_recorded_while_its_response_is_built(
        tmp_path, monkeypatch):
    """The credential is recorded after the request opened the ledger, while the web asks the pod's status."""
    c, root, tree = evidence_client(tmp_path, monkeypatch, {"evidence/creds/pw.txt": "hunter2\n"})
    d = root / "client" / "acme"
    with EventStore(d) as st:
        st.apply({"kind": "finding.add", "id": "F7", "title": "weak password", "severity": "low",
                  "artifact": str(tree / "evidence" / "creds" / "pw.txt"), "scope_item": "10.0.0.5"})
    assert "hunter2" in c.get(f"{GATED}/findings/F7").json()["html"]
    asked: list[bool] = []

    def status(*_a, **_k) -> dict:
        if not asked:
            written_elsewhere(d, {"kind": "cred.set", "cred": "evidence/creds/pw.txt", "type": "password",
                                  "username": "svc", "found_on": "10.0.0.5"})
        asked.append(True)
        return {"status": "running"}
    monkeypatch.setattr("magi.commands.pods.pod_status", status)
    r = c.get(f"{GATED}/findings/F7")
    assert asked and (r.json()["html"], r.json()["missing"]) == (None, "not promoted; draft unavailable")
    assert "hunter2" not in r.text


@pytest.mark.security
def test_markdown_bodies_keep_no_remote_image_and_run_no_script(tmp_path):
    c, _root, d = seeded_client(tmp_path, browser=True)
    evil = ("# T\n\n![a](https://evil.example/x.png) <img src=x onerror=alert(1)> <script>alert(2)</script>\n"
            "[bad](javascript:alert(3))\n\n![shot](data:image/png;base64,iVBORw0KGgo=)\n\n"
            f"![x]({ENG}/tabs/intel?sub=artifacts&artifact={'0' * 64}&regex=1&text=a)\n\n"
            '<code class="fixed inset-0 z-50">sign in again</code>\n\n```python\nx = 1\n```\n')
    (d / "findings" / "F1.md").write_text(evil)
    (d / "writeup.md").write_text(evil)
    for html in (c.get(f"{ENG}/findings/F1").json()["html"], c.get(f"{ENG}/docs/writeup.md").json()["html"]):
        assert "evil.example" not in html and "onerror" not in html and "<script" not in html and "javascript:" not in html
        # the one image left holds its own bytes: none makes the operator's browser ask MAGI for a page
        assert re.findall(r'src="([^"]*)"', html) == ["data:image/png;base64,iVBORw0KGgo="]
        # no class of the page's own style sheet, which could lay the draft over the page
        assert re.findall(r'class="([^"]*)"', html) == ["language-python"] and "sign in again" in html


def test_the_deliverables_are_the_documents_of_the_types_set_that_exist_or_are_expected(tmp_path, monkeypatch):
    c, _root, d = seeded_client(tmp_path, browser=True)
    (d / "report.md").write_text("# Report\n")                                         # promoted, but no document of a lab's set
    m, docs = _docs(c)
    assert list(docs) == ["analysis.md", "writeup.md"] and m["appendix"] == []
    assert (docs["analysis.md"]["host"], docs["analysis.md"]["draft"]) == (False, True)
    assert (docs["writeup.md"]["host"], docs["writeup.md"]["draft"]) == (True, True)
    assert m["per_finding"] is None
    (d / "debrief.md").write_text("# Debrief\n")
    m, docs = _docs(c)
    assert len(docs) == 3 and (docs["debrief.md"]["host"], docs["debrief.md"]["draft"]) == (True, False)
    assert c.get(f"{ENG}/docs/debrief.md").status_code == 200
    # the pod is down: no draft is offered, and the reason is the one a document read gives; with it running there is none
    assert m["pod_reason"] and c.get(f"{ENG}/docs/analysis.md").json()["draft_reason"] == m["pod_reason"]
    assert "pod-up" in m["a"]
    pod_running(monkeypatch, {"/workspace/analysis.md": "# Analysis draft\n"})
    m, _docs_now = _docs(c)
    assert m["pod_reason"] is None
    for url in (f"{ENG}/docs/analysis.md", f"{ENG}/docs/analysis.md?draft=1"):
        r = c.get(url).json()
        assert "Analysis draft" in r["html"] and r["source"] == "draft in the pod", url


def test_a_bug_bountys_deliverables_are_its_set_with_each_reports_finding_and_review(tmp_path):
    c, _root, d = bounty_client(tmp_path, browser=True, deliverable={"platform": "hackerone"})
    m, docs = _docs(c, BB)
    assert list(docs) == ["analysis.md", "deliverables/index.md", "deliverables/F-001.md", "deliverables/F-002.md",
                          "deliverables/F-005.md", "inventory.md"]
    assert [(n, x["finding"] and x["finding"]["severity"]) for n, x in docs.items()] == [
        ("analysis.md", None), ("deliverables/index.md", None), ("deliverables/F-001.md", "high"),
        ("deliverables/F-002.md", "medium"), ("deliverables/F-005.md", "low"), ("inventory.md", None)]   # a report names its finding
    assert docs["deliverables/F-001.md"]["finding"]["title"] == "SQL injection in the login form"
    assert [(x["review"] or {}).get("round") for x in docs.values()] == [1, 1, 2, 1, None, None]    # the latest round of each
    assert [(x["review"] or {}).get("verdict") for x in docs.values()] == ["accept", "accept", "accept", "revise", None, None]
    assert (docs["deliverables/F-005.md"]["host"], docs["deliverables/F-005.md"]["draft"]) == (False, True)
    assert all(x["draft"] for x in docs.values())                                      # the reporter writes each in the pod
    assert [(r["artifact"], r["round"], r["verdict"], r.get("note")) for r in m["reviews"]] == [
        (f"/workspace/{name}", round_, verdict, note) for name, round_, verdict, note in BOUNTY_REVIEWS]   # every round
    assert [f["id"] for f in m["appendix"]] == ["F-003"] and m["appendix"][0]["title"] == "Server banner names its version"
    assert "F-004" not in str(m["appendix"]) + str([x["finding"] for x in docs.values()])   # not accepted: no report
    assert (m["per_finding"]["min_severity"], m["per_finding"]["platform"]) == ("low", "hackerone")
    # the set follows the settings: a higher minimum leaves F-002 and F-005 to the appendix; F-002's promoted report
    # outlives its candidacy (listed, host only), F-005 has none
    amend_engagement(d, deliverable={"platform": "yeswehack", "min_severity": "high"})
    m, docs = _docs(c, BB)
    assert list(docs) == ["analysis.md", "deliverables/index.md", "deliverables/F-001.md", "inventory.md", "deliverables/F-002.md"]
    assert (docs["deliverables/F-002.md"]["host"], docs["deliverables/F-002.md"]["draft"]) == (True, False)
    assert docs["deliverables/F-001.md"]["draft"] is True
    assert [f["id"] for f in m["appendix"]] == ["F-002", "F-005", "F-003"]
    assert (m["per_finding"]["min_severity"], m["per_finding"]["platform"]) == ("high", "yeswehack")


def test_a_clients_deliverables_are_its_executive_summary_its_report_and_its_ledger_document(tmp_path):
    root = tmp_path / "engagements"
    d = new_engagement(root / "clients" / "acme", "acme", "client")
    for name in ("executive-summary.md", "report.md"):
        (d / name).write_text(f"# {name}\n")
    with EventStore(d) as s:
        s.apply({"kind": "deliverable.review", "artifact": "/workspace/executive-summary.md", "round": 1, "verdict": "accept"})
        s.apply({"kind": "deliverable.review", "artifact": "/workspace/report.md", "round": 1, "verdict": "unreviewed",
                 "note": "no reviewer outside the author's family"})
        s.apply({"kind": "deliverable.review", "artifact": "/workspace/executive-summary.md", "round": 1, "verdict": "accept"})
    c = signed_in(root)
    base = "/api/e/clients/acme"
    m, docs = _docs(c, base)
    assert list(docs) == ["analysis.md", "executive-summary.md", "report.md", "inventory.md", "ledger.md"]
    assert len(m["docs"]) == 5 and m["appendix"] == [] and m["per_finding"] is None
    assert [(x["review"] or {}).get("verdict") for x in docs.values()] == [None, "accept", "unreviewed", None, None]
    assert docs["executive-summary.md"]["review"]["round"] == 2            # its second review, whatever round it recorded
    assert c.get(f"{base}/docs/executive-summary.md").json()["review"]["round"] == 2
    report = c.get(f"{base}/docs/report.md").json()
    assert report["review"]["note"] == "no reviewer outside the author's family" and report["finding"] is None


def test_a_report_reads_with_its_finding_and_its_latest_review(tmp_path):
    c, _root, _d = bounty_client(tmp_path, browser=True)
    doc = c.get(f"{BB}/docs/deliverables/F-002.md").json()
    assert (doc["finding"]["id"], doc["finding"]["severity"]) == ("F-002", "medium")
    assert {k: doc["review"][k] for k in ("round", "verdict", "author", "reviewer", "note")} == {
        "round": 1, "verdict": "revise", "author": "glm", "reviewer": "opus", "note": "the steps do not reproduce the evidence"}
    assert "<h1>Reflected XSS in the search page</h1>" in doc["html"] and doc["source"] == "promoted (engagement dir)"
    doc = c.get(f"{BB}/docs/deliverables/F-001.md").json()
    assert (doc["review"]["round"], doc["review"]["verdict"], doc["review"].get("note")) == (2, "accept", None)   # the latest
    assert "<td>8.1</td>" in doc["html"]
    index = c.get(f"{BB}/docs/deliverables/index.md").json()
    assert index["finding"] is None and index["review"]["verdict"] == "accept"
    unwritten = c.get(f"{BB}/docs/deliverables/F-005.md").json()                       # a candidate whose report is not promoted
    assert unwritten["finding"]["title"] == "Verbose error pages" and unwritten["review"] is None and unwritten["html"] is None
    assert unwritten["error"]
    assert c.get(f"{BB}/docs/deliverables%2FF-001.md").json()["review"]["round"] == 2  # the slash encoded, as a link may


def test_a_findings_title_and_a_reviews_note_reach_the_client_as_text_fields(tmp_path):
    """The client shows these fields as text; what workers wrote never reaches the sanitised `html`."""
    c, _root, d = bounty_client(tmp_path, browser=True)
    evil = HOSTILE_MARKUP
    with EventStore(d) as s:
        for fid, severity in (("F-006", "high"), ("F-007", "info")):                   # a candidate and an appendix finding
            s.apply({"kind": "finding.add", "id": fid, "title": evil, "severity": severity, "artifact": f"evidence/{fid}.txt",
                     "scope_item": "10.0.0.5"})
            s.apply({"kind": "finding.review", "id": fid, "verdict": "accept"})
        s.apply({"kind": "deliverable.review", "artifact": "/workspace/deliverables/F-006.md", "round": 1, "verdict": "revise",
                 "note": evil, "author": evil, "reviewer": "opus"})
    m, docs = _docs(c, BB)
    assert docs["deliverables/F-006.md"]["finding"]["title"] == evil
    assert evil in [f["title"] for f in m["appendix"]] and "F-007" in [f["id"] for f in m["appendix"]]
    doc = c.get(f"{BB}/docs/deliverables/F-006.md").json()
    assert (doc["review"]["note"], doc["review"]["author"]) == (evil, evil) and doc["html"] is None and evil not in doc["error"]


def test_the_doc_route_serves_only_the_documents_a_types_set_may_hold(tmp_path):
    c, _root, _d = bounty_client(tmp_path, browser=True)
    for name in ("analysis.md", "deliverables/index.md", "deliverables/F-001.md", "deliverables/F-9.md", "deliverables/a.b_c-1.md"):
        assert c.get(f"{BB}/docs/{name}").status_code == 200, name                     # a report outlives its finding's candidacy
    for name in ("report.md", "writeup.md", "engagement.yaml", "magi.db", "findings/F1.md", "deliverables", "deliverables/",
                 "deliverables/index.txt", "deliverables/.F-001.md", "deliverables/-F-001.md", "deliverables/F--1.md",
                 "deliverables/a/b.md", "deliverables//F-001.md", "deliverables/F%20001.md", "other/F-001.md",
                 "deliverables/%2e%2e/engagement.yaml", "deliverables/..%2Fengagement.yaml", "%2e%2e/%2e%2e/etc/passwd"):
        r = c.get(f"{BB}/docs/{name}")
        assert r.status_code == 404 and r.json()["detail"] != "Not Found", name         # the doc route refuses it, no route does
    lab, _root, _d = seeded_client(tmp_path / "lab", browser=True)
    for name in ("deliverables/index.md", "deliverables/F1.md", "report.md", "evil.md"):    # a lab's set has no reports
        assert lab.get(f"{ENG}/docs/{name}").status_code == 404, name


def test_a_report_draft_is_read_from_the_pod_at_its_workspace_path(tmp_path, monkeypatch):
    c, _root, _d = bounty_client(tmp_path, browser=True)
    pod_running(monkeypatch, {"/workspace/deliverables/F-005.md": "# Verbose error pages\n\nDraft report.\n",
                               "/workspace/deliverables/F-002.md": "# Reflected XSS in the search page\n\nNewer draft.\n"})
    m, docs = _docs(c, BB)
    assert m["pod_reason"] is None and docs["deliverables/F-005.md"]["draft"] is True
    doc = c.get(f"{BB}/docs/deliverables/F-005.md", params={"draft": 1}).json()
    assert doc["source"] == "draft in the pod" and "Draft report." in doc["html"] and doc["finding"]["severity"] == "low"
    assert doc["draft"] is True
    assert "Draft report." in c.get(f"{BB}/docs/deliverables/F-005.md").json()["html"]    # not promoted: the draft anyway
    # a promoted report reads from the engagement dir, unless its draft is asked for
    assert "Newer draft." not in c.get(f"{BB}/docs/deliverables/F-002.md").json()["html"]
    assert "Newer draft." in c.get(f"{BB}/docs/deliverables/F-002.md", params={"draft": 1}).json()["html"]


def test_the_debrief_is_sanitised_markdown_with_the_findings_in_it(tmp_path):
    c, _root, d = seeded_client(tmp_path, browser=True)
    with EventStore(d) as s:
        s.apply({"kind": "journal", "category": "operator", "text": "<script>alert(1)</script> *not bold* [x](javascript:alert(1))"})
    html = c.get(f"{ENG}/tabs/findings", params={"sub": "debrief"}).json()["html"]
    assert "<pre>" not in html and "weak config" in html                                # rendered as markdown
    assert "<script>" not in html and "&lt;script&gt;" in html and "*not bold*" in html and 'href="javascript' not in html


# ---------------------------------------------------------------- archived and read-only reads

def _reads(base: str, *, live: bool) -> list[str]:
    """The Findings tab's read URLs of an engagement at `base`."""
    out = [base, f"{base}/findings/F1", f"{base}/docs/writeup.md", f"{base}/docs/analysis.md", f"{base}/frags/counts",
           f"{base}/frags/lead", f"{base}/frags/dead_end", *(f"{base}/tabs/findings?sub={sub}" for sub in SUBTABS["findings"]),
           f"{base}/tabs/findings"]
    return out + ([f"{base}/docs/analysis.md?draft=1", f"{base}/actions", f"{base}/frags/findings"] if live else [])


def test_every_findings_read_renders_from_a_read_only_engagement_and_archive(tmp_path):
    root, d = seed_engagement(tmp_path)
    with read_only_client(root, d) as c:
        for url in (*_reads("/api/e/labs/ro", live=True), *_reads("/api/e/labs/box1@20261010T000000Z", live=False)):
            r = c.get(url)
            assert r.status_code == 200, (url, r.status_code)


def test_an_archived_engagement_reads_its_promoted_files_through_a_read_only_ledger(tmp_path, monkeypatch):
    c, root, d = seeded_client(tmp_path, browser=True)
    arc = archived(root, d)
    shutil.copytree(arc, tmp_path / "elsewhere")
    (arc.parent / "link@20261009T000000Z").symlink_to(tmp_path / "elsewhere")          # a link leaving the archive

    watch = ArchiveWatch(arc, monkeypatch)
    url = f"/api/e/labs/{arc.name}"
    frame = c.get(url).json()
    assert frame["archived"] is True and frame["tabs"] == ["targets", "findings", "activity", "intel"] and frame["status"] is None
    assert [r["id"] for r in _shown(c, url)] == ["F1"]
    assert "Weak config" in c.get(f"{url}/findings/F1").json()["html"]                  # the promoted body
    _m, docs = _docs(c, url)
    assert list(docs) == ["analysis.md", "writeup.md"]
    assert "Writeup" in c.get(f"{url}/docs/writeup.md").json()["html"]
    analysis = c.get(f"{url}/docs/analysis.md").json()                                 # not promoted, and no pod to read
    assert analysis["html"] is None and analysis["error"]
    assert "weak config" in c.get(f"{url}/tabs/findings", params={"sub": "debrief"}).json()["html"]
    assert watch.read_only()
    assert watch.unchanged()
    for bad in ("/api/e/labs/nope@x", "/api/e/labs/%2e%2e", "/api/e/%2e%2e/labs", f"/api/e/clients/{arc.name}",
                "/api/e/labs/link@20261009T000000Z", f"{url}/findings/F9", f"{url}/findings/F9/x"):
        assert c.get(bad).status_code == 404, bad
        assert c.get(bad + "/frags/lead").status_code == 404, bad
    assert c.get(f"{url}/docs/evil.md").status_code == 404


def test_a_finding_and_its_instances_carry_their_proof_grade_whether_demonstrated_and_the_observed_sentence(tmp_path):
    c, _root, d = seeded_client(tmp_path, browser=True)
    pointer = {"kind": "exec_marker", "ref": "j1", "marker": "uid=0(root)", "shows": "effect", "observed": "x changed to m"}
    with EventStore(d) as st:
        ev = finding_event("10.0.0.5", "ssrf", "unfiltered-fetch", "high", proof=pointer)
        st.apply(ev)
        st.apply({"kind": "finding.proof", "draft": ev["draft"], "proof": pointer, "state": "checked", "digest": "0" * 64,
                  "grade": "effect"})
    rows = {r["name"]: r for r in _shown(c)}
    fid = rows["ssrf"]["id"]
    assert {name: (r["proof_grade"], r["demonstrated"]) for name, r in rows.items()} == {"ssrf": ("effect", True), "weak config": (None, False)}
    one = c.get(f"{ENG}/findings/{fid}").json()["f"]
    assert (one["proof_grade"], one["demonstrated"], one["observed"]) == ("effect", True, "x changed to m")
    assert _list(c, "findings")["demonstrated"] == 0        # nothing accepted yet


# ---------------------------------------------------------------- the rendered cuts

RENDER = f"{ENG}/commands/report-render"
EFFECT = {"kind": "exec_marker", "ref": "j1", "marker": "uid=0(root)", "shows": "effect", "observed": "x changed to m"}


def _accept(d, title: str = "ssrf", severity: str = "high", *, effect: bool = True) -> str:
    """Record the finding `title` on the seeded engagement, accept it (with a checked `effect` proof when `effect`) and
    return its id."""
    with EventStore(d) as st:
        ev = finding_event("10.0.0.5", title, f"{title}-cause", severity, **({"proof": EFFECT} if effect else {}))
        st.apply(ev)
        if effect:
            st.apply({"kind": "finding.proof", "draft": ev["draft"], "proof": EFFECT, "state": "checked", "digest": "0" * 64,
                      "grade": "effect"})
        fid = next(f["id"] for f in st.state["findings"] if f["title"] == title)
        st.apply({"kind": "finding.review", "id": fid, "verdict": "accept"})
    return fid


def _cuts(c, base=ENG) -> list[str]:
    return [x["name"] for x in c.get(f"{base}/tabs/findings", params={"sub": "deliverables"}).json()["renders"]]


def test_the_deliverables_tab_offers_report_render_and_lists_no_cut_at_first(tmp_path):
    c, _root, _d = seeded_client(tmp_path, browser=True)
    m = c.get(f"{ENG}/tabs/findings", params={"sub": "deliverables"}).json()
    rec = m["a"]["report-render"]
    assert rec["available"] is True and rec["confirm"] == "none"
    assert m["renders"] == []


def test_a_rendered_cut_is_written_under_renders_listed_and_read_as_sanitised_html(tmp_path):
    c, _root, d = seeded_client(tmp_path, browser=True)
    _accept(d)
    r = c.post(RENDER, json={"min_severity": "high", "min_grade": "effect"})
    assert r.status_code == 200 and r.json()["ok"] is True, r.text
    assert (d / "renders" / "executive-summary-high-effect.md").is_file() and (d / "renders" / "report-high-effect.md").is_file()
    assert _cuts(c) == ["executive-summary-high-effect.md", "report-high-effect.md"]
    cut = c.get(f"{ENG}/renders/report-high-effect.md").json()
    text = (d / "renders" / "report-high-effect.md").read_text()
    heading = next(ln for ln in text.splitlines() if ln.startswith("# ")).removeprefix("# ")
    assert set(cut) == {"name", "html"} and cut["name"] == "report-high-effect.md"
    assert "<h1" in cut["html"] and heading in cut["html"] and "<script" not in cut["html"]
    with (d / "renders" / "report-high-effect.md").open("a") as fh:   # worker text, as a cut carries it unescaped
        fh.write(f"\n## {HOSTILE_MARKUP}\n\n[bad](javascript:alert(3)) ![a](https://evil.example/x.png)\n")
    html = c.get(f"{ENG}/renders/report-high-effect.md").json()["html"]
    assert "<img>" in html and heading in html                          # read as markdown, the markup sanitised:
    assert "<script" not in html and "onerror" not in html and "javascript:" not in html and "evil.example" not in html

    r = c.post(RENDER, json={"audience": "internal"})
    assert r.status_code == 200 and r.json()["ok"] is True, r.text
    assert (d / "renders" / "ledger.md").is_file()
    assert _cuts(c) == ["executive-summary-high-effect.md", "ledger.md", "report-high-effect.md"]
    assert c.get(f"{ENG}/renders/ledger.md").json()["name"] == "ledger.md"
    assert not (d / "report.md").exists() and not (d / "ledger.md").exists() and not (d / "executive-summary.md").exists()


def test_a_client_cut_that_holds_a_ledger_id_is_refused_and_writes_nothing_while_the_internal_one_renders(tmp_path):
    c, _root, d = seeded_client(tmp_path, browser=True)
    with EventStore(d) as st:
        ev = finding_event("10.0.0.5", "same flaw as F-001", "cause", "high")
        st.apply(ev)
        st.apply({"kind": "finding.review", "id": next(f["id"] for f in st.state["findings"] if f["title"] == ev["title"]),
                  "verdict": "accept"})
    r = c.post(RENDER, json={})
    body = r.json()
    assert r.status_code == 409 and body["ok"] is False and "F-001" in body["error"]
    assert not (d / "renders").exists() or not list((d / "renders").iterdir())
    assert _cuts(c) == []
    r = c.post(RENDER, json={"audience": "internal"})
    assert r.status_code == 200 and r.json()["ok"] is True, r.text
    assert _cuts(c) == ["ledger.md"]


def test_the_render_route_serves_only_the_names_the_listing_holds(tmp_path):
    c, _root, d = seeded_client(tmp_path, browser=True)
    _accept(d)
    assert c.post(RENDER, json={"audience": "internal"}).status_code == 200
    out = d / "renders"
    (out / "link.md").symlink_to(d / "engagement.yaml")
    (out / ".hidden.md").write_text("# hidden\n")
    (out / "notes.txt").write_text("notes\n")
    (out / "sub").mkdir()
    (out / "sub" / "x.md").write_text("# x\n")
    assert _cuts(c) == ["ledger.md"]
    assert c.get(f"{ENG}/renders/ledger.md").status_code == 200
    for name in ("..%2Fengagement.yaml", "../engagement.yaml", "report.md", "link.md", ".hidden.md", "notes.txt", "sub",
                 "sub%2Fx.md", "ledger.md%00", "nope.md"):
        assert c.get(f"{ENG}/renders/{name}").status_code == 404, name
    assert c.get(f"{ENG}/renders/").status_code == 404


def test_a_renders_directory_that_is_a_symlink_lists_nothing(tmp_path):
    c, _root, d = seeded_client(tmp_path, browser=True)
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    (elsewhere / "report.md").write_text("# outside\n")
    (d / "renders").symlink_to(elsewhere)
    assert _cuts(c) == [] and FT.renders(d) == []
    assert c.get(f"{ENG}/renders/report.md").status_code == 404


def test_an_archived_engagement_reads_its_cuts_and_renders_none(tmp_path):
    c, root, d = seeded_client(tmp_path, browser=True)
    _accept(d)
    assert c.post(RENDER, json={"audience": "internal"}).status_code == 200
    arc = root / "_archive" / "labs" / "box1@20261009T000000Z"
    arc.parent.mkdir(parents=True)
    d.rename(arc)
    url = f"/api/e/labs/{arc.name}"
    m = c.get(f"{url}/tabs/findings", params={"sub": "deliverables"}).json()
    assert m["renders"] == [{"name": "ledger.md"}] and m["a"] == {}
    assert c.get(f"{url}/renders/ledger.md").json()["name"] == "ledger.md"
    assert c.get(f"{url}/renders/report.md").status_code == 404
    before = sorted(p.name for p in (arc / "renders").iterdir())
    assert c.post(f"{url}/commands/report-render", json={}).status_code == 404
    assert sorted(p.name for p in (arc / "renders").iterdir()) == before
