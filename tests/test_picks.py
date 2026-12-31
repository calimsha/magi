"""What the pages and the documents show of a lead the operator picked (`state/picks.py`), over one ledger that holds
a pick of every state (`fixtures/picked.py`)."""
import re
import shutil

import pytest
from fixtures.engyaml import amend_engagement
from fixtures.heartbeat import live_heartbeat, worker_status
from fixtures.ledger_seed import (
    CLIENTS,
    as_worker,
    attempt,
    deadend,
    finding_event,
    helper_session,
    host_lead,
    on_a_line,
    proof_checked,
    seed,
    spawn,
)
from fixtures.picked import (
    CLAIM,
    LEADS,
    QUESTION,
    SEEN,
    SLUG,
    STATES,
    UNPICKED,
    WILD,
    host_of,
    picked_ledger,
    row_of,
)
from fixtures.web import ENG as LAB
from fixtures.web import archived, seeded_client, signed_in

from magi.engagement.render import Selection, render
from magi.state import EventStore
from magi.state import not_tested as NT
from magi.state import picks as PK
from magi.state.views import viewed

ENG = f"/api/e/client/{SLUG}"


@pytest.fixture
def d(tmp_path):
    return picked_ledger(tmp_path)


def _picks(c) -> dict[str, dict]:
    """Every lead as its pane shows it, by its id; `shut`: why no scout may be sent to it now, '' when one may."""
    panes = (c.get(f"{ENG}/frags/lead", params={"id": f["id"]}).json() for g in c.get(f"{ENG}/tabs/findings", params={"sub": "leads"}).json()["groups"] for f in g["rows"])
    return {m["lead"]["id"]: {**m["lead"], "shut": m["a"]["lead-settle"]["why_not"] if m["a"] else None} for m in panes}


def _entry(text: str, host: str) -> str:
    """The entry of `host` in the debrief's "Not tested"."""
    after = text.split("\n-- Not tested --\n")[1]
    return re.split(r"\n(?=\S)", after.split(f"\n{host}\n")[1])[0]


def test_the_findings_page_says_how_each_picked_lead_stands_and_leaves_the_others_as_they_were(d):
    c = signed_in(d.parents[1])
    picks = _picks(c)
    [other] = [p for p in picks.values() if not p["state"]]
    got = {fid: (p["state"], p["where"], p["why"]) for fid, p in picks.items() if p is not other}
    why = {PK.CLEAR: "the page asks for a login", PK.CLIENT: QUESTION, PK.BACK: "name the account that asked",
           PK.RULED_OUT: "the page is a demo", PK.LEFT: "its scout ended with no finding, no dead end and no question for the client",
           PK.DUE: "", PK.HELD: "", PK.ASIDE: "", **{s: f"The export of {host_of(s)} answers anyone" for s in (PK.REVIEW, PK.HOLDS)}}
    assert got == {LEADS[s]: (s, host_of(s), why[s]) for s in STATES}
    may = {fid for fid, p in picks.items() if p["shut"] == ""}
    assert may == {LEADS[PK.ASIDE], LEADS[PK.LEFT], other["id"]} and "picked already" in picks[LEADS[PK.DUE]]["shut"]
    assert (other["where"], other["state"], other["row"]) == (UNPICKED, "", WILD)
    assert {p["state"]: p["group"] for p in picks.values() if p is not other} == {
        PK.DUE: "scout", PK.HELD: "scout", PK.REVIEW: "scout", PK.BACK: "scout", PK.CLIENT: "client", PK.HOLDS: "held",
        PK.ASIDE: "closed", PK.CLEAR: "closed", PK.RULED_OUT: "closed", PK.LEFT: "settle"}
    with EventStore(d) as s:
        for host in (UNPICKED, host_of(PK.LEFT)):
            s.apply({"kind": "scope.rule", "host": host, "action": "deny", "note": "it began to refuse us", "group": UNPICKED}, actor="coordinator")
    shut = {fid: p["shut"] for fid, p in _picks(c).items() if fid in may and p["shut"]}
    assert set(shut) == {LEADS[PK.LEFT], other["id"]} and all(shut.values())


def test_a_scout_at_work_reads_as_such_on_the_pages_and_among_the_workers(d):
    """The run view lists it with the row it works, which is of no target. A reviewer of the row settles no lead."""
    due, review = row_of(PK.DUE), row_of(PK.REVIEW)
    live_heartbeat(d, "running", running=(), workers=(f"scout:{due}", f"reviewer:{review}"),
                   worker_status={f"scout:{due}": worker_status()}, pid=1, host="h")
    c = signed_in(d.parents[1])
    picks = _picks(c)
    assert (picks[LEADS[PK.DUE]]["state"], picks[LEADS[PK.REVIEW]]["state"]) == (PK.RUNNING, PK.REVIEW)
    assert due in [w["row"] for w in c.get(f"{ENG}/tabs/console").json()["workers"]]
    assert c.get(f"{ENG}/targets/{due.replace('#', '%23')}").json()["x"]["pick"]["leads"][0]["state"] == PK.RUNNING


def test_the_targets_page_lists_a_picked_leads_host_as_no_target_with_its_scout_and_its_end(d):
    c = signed_in(d.parents[1])
    page = c.get(f"{ENG}/targets").json()
    assert (page["targets"], page["under"], page["tally"], page["picks"]) == (
        1, 0, {"targets": 1, "picked": len(STATES)}, dict.fromkeys(STATES, 1))
    targets, picked = page["groups"]
    assert [(r["id"], r["pick"]) for r in targets["rows"]] == [(WILD, None)]
    assert {r["id"]: (r["name"], [(p["id"], p["state"]) for p in r["pick"]["leads"]], r["pick"]["met"]) for r in picked["rows"]} == {
        row_of(s): (host_of(s), [(LEADS[s], s)], []) for s in STATES}
    [found] = c.get(f"{ENG}/targets", params={"q": host_of(PK.CLEAR)}).json()["groups"]
    assert [r["id"] for r in found["rows"]] == [row_of(PK.CLEAR)]
    seen, waits = (c.get(f"{ENG}/targets/{row_of(s).replace('#', '%23')}").json()["x"]["pick"] for s in (PK.CLEAR, PK.DUE))
    assert seen["scout"] == {"binding": "b", "said": "done"} and waits["scout"] is None
    assert (seen["leads"][0]["title"], seen["leads"][0]["why"]) == (CLAIM.format(host_of(PK.CLEAR)), "the page asks for a login")


def test_an_archived_engagement_still_says_how_each_pick_ended(d):
    root = d.parents[1]
    arc = archived(root, d)
    c, url = signed_in(root), f"/api/e/labs/{arc.name}"
    page = c.get(f"{url}/tabs/findings", params={"sub": "leads"}).json()
    assert {p["id"]: p["state"] for g in page["groups"] for p in g["rows"] if p["state"]} == {LEADS[s]: s for s in STATES}
    left = c.get(f"{url}/frags/lead", params={"id": LEADS[PK.LEFT]}).json()
    assert left["lead"]["title"] == CLAIM.format(host_of(PK.LEFT)) and left["a"] == {}


def test_the_debrief_names_each_picked_lead_with_its_end_and_counts_those_nobody_picked(d):
    with EventStore(d, readonly=True) as s:
        text = viewed(s, "debrief")
    said = re.findall(r"^    lead (F-\d+) on (\S+) (.+)$", text, re.MULTILINE)
    assert [(fid, host) for fid, host, _ in said] == [(LEADS[s], host_of(s)) for s in STATES]
    assert f"\n  {host_of(PK.CLEAR)}: {LEADS[PK.CLEAR]}\n" in text
    assert all("DE-2" in words and QUESTION in words for fid, _, words in said if fid == LEADS[PK.CLIENT])
    assert LEADS[PK.CLIENT] in [fid for fid, *_ in said]
    assert "LEADS NOT PICKED 1: " in text and f"[lead] {WILD}" not in text


def test_a_lead_that_waits_says_what_for_and_the_client_is_asked_what_he_alone_can_say(d):
    """A judgement that is nobody's in particular is put to nobody. Of two dead ends that keep a lead waiting the one that
    asks the client says how it stands."""
    clear = host_of(PK.CLEAR)
    waits = {PK.DEPTH: {"kind": "judgement", "of": "depth"}, PK.BLOCK: {"kind": "judgement", "of": "block"}, PK.DORMANT: {"kind": "judgement"},
             PK.SCOPE: {"kind": "scope", "host": "pay.example.net"}, PK.RIGHT: {"kind": "right", "host": clear, "at": "service"},
             PK.PORT: {"kind": "port", "host": clear, "port": 8443}}
    with EventStore(d) as s:
        for n, (state, host) in enumerate([*((state, PK.CLEAR) for state in waits), (PK.DEPTH, PK.LEFT), (PK.BLOCK, PK.CLIENT)]):
            si = row_of(host)
            helper_session(s, "scout", si, f"waits-{n}")
            as_worker(s, {"kind": "deadend.add", "objective": f"read the archive, {state}", "failure_signature": "a login page", "target": si,
                          "deadend_kind": "structural", "why": "a login", "unless": [f"what {state} gives is there"], "severity": "medium",
                          "awaits": [waits[state]], **({"facet": "the archive"} if host == PK.CLEAR else {"facets": [LEADS[host]]})}, f"worker:waits-{n}")
        debrief, report = viewed(s, "debrief"), render(s, Selection(audience="client"))[1].text
    c = signed_in(d.parents[1])
    picks = _picks(c)
    assert (picks[LEADS[PK.LEFT]]["state"], picks[LEADS[PK.CLIENT]]["state"]) == (PK.DEPTH, PK.CLIENT)
    met = {p["id"]: p for p in picks.values() if p["met"]}
    assert {p["title"]: p["state"] for p in met.values()} == {f"read the archive, {state}": state for state in waits}
    assert {(p["where"], p["group"], p["shut"]) for p in met.values()} == {(clear, "closed", None)}
    [[line]] = [g["rows"] for g in c.get(f"{ENG}/targets", params={"q": next(iter(met))}).json()["groups"]]
    assert (line["name"], [p["id"] for p in line["pick"]["leads"]], {p["id"] for p in line["pick"]["met"]}) == (clear, [LEADS[PK.CLEAR]], {*met})
    on = c.get(f"{ENG}/frags/host", params={"host": clear}).json()["host"]         # there it is the dead end it is
    assert [x["id"] for x in on["leads"]] == [LEADS[PK.CLEAR]] and met.keys() <= {x["id"] for x in on["dead_ends"]}
    assert on_a_line(debrief, f"lead {LEADS[PK.LEFT]} on {host_of(PK.LEFT)} waits", "roe.depth recon")
    for words in ("the scope", "an access", "a port"):
        assert on_a_line(debrief, f" on {clear} waits", words), words
    assert QUESTION in report and not any(f"what {state} gives" in report for state in waits)


NOT_WORKED, OPEN = "a lead, not worked", "a lead, left open"


@pytest.mark.parametrize(("state", "part", "words"), [
    (PK.DUE, "Left to a lead or a finding", NOT_WORKED), (PK.HELD, "Left to a lead or a finding", NOT_WORKED),
    (PK.ASIDE, "Left to a lead or a finding", NOT_WORKED), (PK.LEFT, "Left to a lead or a finding", OPEN),
    (PK.REVIEW, "Left to a lead or a finding", "a finding no review has judged"),
    (PK.BACK, "Left to a lead or a finding", "a finding its review sent back"),
    (PK.HOLDS, "Left to a lead or a finding", "a finding"), (PK.CLEAR, "Tried, nothing shown", "a lead, tried and no flaw shown"),
    (PK.CLIENT, "Left to a lead or a finding", "a lead, for the client to answer"),
    (PK.RULED_OUT, "Parked", "a lead, ruled out")])
def test_the_host_of_a_picked_lead_is_said_to_be_no_target_and_tested_for_nothing_else(d, state, part, words):
    with EventStore(d, readonly=True) as s:
        entry, summary = _entry(viewed(s, "debrief"), host_of(state)), render(s, Selection())[0].text
    assert f"  {part}:\n    {words} — " in entry and f"[{LEADS[state]}; on {row_of(state)}" in entry
    assert NT.NO_TARGET in entry
    assert (SEEN in entry) is (state == PK.CLEAR) and QUESTION not in entry
    assert "10 host(s) that are no target" in summary and "targets." not in summary


def test_a_host_a_scout_looked_at_is_not_counted_among_those_nobody_looked_at(d):
    """The ten picked and the one not: six were looked at."""
    with EventStore(d, readonly=True) as s:
        assert "\n  5 host(s) are in no group" in viewed(s, "debrief")


@pytest.mark.security
def test_r6_the_client_reads_the_questions_only_he_can_answer_with_no_internal_word(d):
    """R6: neither document names a lead's id, its row, its scout or what the scout said for the operator alone.
    A question that names a record of the ledger is left out and said to be."""
    with EventStore(d) as s:
        si = row_of(PK.LEFT)
        helper_session(s, "scout", si, "again")
        as_worker(s, {"kind": "deadend.add", "objective": "read the archive", "failure_signature": "a login page", "target": si,
                      "deadend_kind": "structural", "why": "a login", "facets": [LEADS[PK.LEFT]],
                      "unless": [f"is the page of {LEADS[PK.HOLDS]} public?"], "awaits": CLIENTS, "severity": "medium"}, "worker:again")
        summary, report = render(s, Selection(audience="client"))
        internal = render(s, Selection(audience="internal"))[0].text
    assert summary.refused == report.refused == ()
    said = f"| {host_of(PK.CLIENT)} | read the export with no session: {SEEN} | {QUESTION} |"
    assert said in report.text and f"{said[:-1]}| {LEADS[PK.CLIENT]}; on {row_of(PK.CLIENT)}; DE-2 |" in internal
    assert f"| {host_of(PK.LEFT)} | read the archive: a login page | _not printed" in report.text
    assert "2 question(s) about what was seen are for you to answer" in summary.text
    for text in (summary.text, report.text):
        assert not re.search(r"(?i)scout|#f-\d|\bF-\d|\bDE-\d|\brow\b|\breading\b|operator|the page asks for a login", text)


def test_a_second_draft_filed_under_an_accepted_finding_is_in_review_until_it_is_judged(d):
    """Two leads of one host share a flaw: the second's draft is an entry point of the first's finding."""
    host, got = host_of(PK.HOLDS), []
    with EventStore(d) as s:
        for n, site in enumerate(({"site": "/export"}, {})):
            s.apply({"kind": "lead.add", "scope_item": WILD, "host": host, "topic": "other", "claim": f"the export {n} answers anyone",
                     "saw": "a link in the front page", **site}, actor="operator")
            fid = s.state["findings"][-1]["id"]
            if n == 0:                                     # the second is worked with the first, on the host's open row
                s.apply({"kind": "lead.pick", "lead": fid}, actor="operator")
            si, draft = row_of(PK.HOLDS), f"findings/{host}#{fid.lower()}-x.md"
            helper_session(s, "scout", si, f"twin-{n}")
            proof = {"kind": "exec_marker", "ref": "job-1", "marker": f"twin-marker-{n}", "shows": "reached"}
            as_worker(s, {"kind": "finding.add", "title": f"export {n}", "severity": "medium", "draft": draft, "artifact": draft,
                          "root_cause": "open-export", "fix_site": "/export", "scope_item": si, "facet": fid, "proof": proof}, f"worker:twin-{n}")
            proof_checked(s, draft, proof)
            for judged in (False, True):
                if judged:
                    rid = s.state["findings"][-1 - n]["id"] + (".e1" if n else "")
                    s.apply({"kind": "finding.review", "id": rid, "draft": draft, "verdict": "accept", "note": "it shows"})
                got.append(next(p.state for h in PK.of(s.state) for p in h.leads if p.id == fid))
    assert got == [PK.REVIEW, PK.HOLDS] * 2


def test_an_end_that_was_undone_leaves_the_lead_unsettled_and_says_what_undid_it(d):
    """A rejected finding, an answered question or a reopening is no end: the lead may be picked again."""
    with EventStore(d) as s:
        found = next(f for f in s.state["findings"] if f.get("facets") == [[row_of(PK.REVIEW), LEADS[PK.REVIEW], f["id"]]])
        s.apply({"kind": "finding.review", "id": found["id"], "draft": found["draft"], "verdict": "reject", "note": "a demo page"})
        s.apply({"kind": "deadend.meet", "deadend": "DE-2", "condition": 1, "finding": LEADS[PK.DUE]}, actor="operator")
        s.apply({"kind": "facet.rule", "scope_item": row_of(PK.CLEAR),
                 "reopen": [{"id": LEADS[PK.CLEAR], "reason": "it was the wrong page"}]}, actor="operator")
    picks = _picks(signed_in(d.parents[1]))
    got = {s: (picks[LEADS[s]]["state"], picks[LEADS[s]]["why"]) for s in (PK.REVIEW, PK.CLIENT, PK.CLEAR)}
    assert got == {PK.REVIEW: (PK.LEFT, f"its review rejected finding {found['id']}: a demo page"),
                   PK.CLIENT: (PK.LEFT, f"DE-2 is open again: (1) {QUESTION} — met by {LEADS[PK.DUE]}"),
                   PK.CLEAR: (PK.LEFT, "it was reopened after DE-1")}
    assert all(picks[LEADS[s]]["shut"] == "" for s in got)


def test_a_finding_folded_into_another_leaves_its_pick_on_the_pages(d):
    """The lead's id went to its finding, which its review folded into an accepted one: the id is a row no more."""
    host = host_of(PK.HOLDS)
    with EventStore(d) as s:
        s.apply({"kind": "lead.add", "scope_item": WILD, "host": host, "topic": "other", "claim": "the export answers anyone",
                 "saw": "a link in the front page", "site": "/export"}, actor="operator")
        fid = s.state["findings"][-1]["id"]
        s.apply({"kind": "lead.pick", "lead": fid}, actor="operator")
        si, draft = row_of(PK.HOLDS), f"findings/{host}#{fid.lower()}-x.md"
        helper_session(s, "scout", si, "twin")
        proof = {"kind": "exec_marker", "ref": "job-1", "marker": "twin-marker", "shows": "reached"}
        as_worker(s, {"kind": "finding.add", "title": "export", "severity": "medium", "draft": draft, "artifact": draft, "facet": fid,
                      "root_cause": "open-export", "fix_site": "/export", "scope_item": si, "proof": proof}, "worker:twin")
        proof_checked(s, draft, proof)
        into = next(f["id"] for f in s.state["findings"] if f["review"] == "accept")
        s.apply({"kind": "finding.review", "id": fid, "draft": draft, "verdict": "accept", "note": "the same", "duplicate_of": into})
        assert fid not in [f["id"] for f in s.state["findings"]]
    c = signed_in(d.parents[1])
    pick = _picks(c)[fid]
    assert (pick["where"], pick["state"], pick["record"]) == (host, PK.HOLDS, into)
    said = c.post(f"{ENG}/commands/lead-settle", json={"lead": fid})
    assert f"lead {fid} on {host} holds: finding {into}" in said.text


def test_a_lead_picked_again_after_a_look_is_not_said_unlooked(d):
    """The first scout ended with none of the three ends. Its host stays out of those nobody looked at."""
    c = signed_in(d.parents[1])
    assert c.post(f"{ENG}/commands/lead-settle", json={"lead": LEADS[PK.LEFT]}).json()["ok"]
    assert _picks(c)[LEADS[PK.LEFT]]["state"] == PK.DUE
    with EventStore(d, readonly=True) as s:
        text = viewed(s, "debrief")
    assert OPEN in _entry(text, host_of(PK.LEFT)) and NOT_WORKED in _entry(text, host_of(PK.DUE))
    assert "\n  5 host(s) are in no group" in text


def test_every_question_of_a_scout_that_asked_two_is_the_clients_to_read(d):
    si, more = row_of(PK.CLIENT), "may the archive at /old stay open?"
    with EventStore(d) as s:
        helper_session(s, "scout", si, "asks")
        as_worker(s, {"kind": "deadend.add", "objective": "read the archive", "failure_signature": "a listing of names", "target": si,
                      "deadend_kind": "structural", "why": "names alone", "facets": [LEADS[PK.CLIENT]], "unless": [more],
                      "awaits": CLIENTS, "severity": "low"}, "worker:asks")
        report = render(s, Selection(audience="client"))[1].text
    assert f"{SEEN} | {QUESTION} |" in report and f"read the archive: a listing of names | {more} |" in report
    assert _picks(signed_in(d.parents[1]))[LEADS[PK.CLIENT]]["why"] == f"{QUESTION}; {more}"


@pytest.mark.parametrize("state", [PK.LEFT, PK.DUE, PK.HOLDS, PK.CLEAR])
def test_a_picked_lead_settled_on_another_host_is_a_lead_of_its_own_there_and_its_first_host_keeps_its_end(d, state):
    """Whatever came of it on the first host: a finding there has taken the lead's id and its title."""
    c, fid = signed_in(d.parents[1]), LEADS[state]
    before = _picks(c)
    said = c.post(f"{ENG}/commands/lead-settle", json={"lead": f"{fid}={UNPICKED}"}).json()
    [new] = _picks(c).keys() - before.keys()
    [own] = [fid for fid, p in before.items() if p["where"] == UNPICKED]            # the host's own open lead comes with it
    assert said["ok"] and all(x in said["message"] for x in (f"{fid} stays with {host_of(state)}", f"{new} is picked for {UNPICKED}", own))
    pick = _picks(c)[new]
    assert (pick["where"], pick["state"], pick["title"]) == (UNPICKED, PK.DUE, CLAIM.format(host_of(state)))
    assert pick["lead_by"]["saw"].startswith(f"on {host_of(state)}: a link to /reports") and _picks(c)[fid] == before[fid]


PROOF = {"kind": "exec_marker", "ref": "job-1", "marker": "invoice-7781", "shows": "reached"}


@pytest.mark.parametrize(("state", "group", "words"), [
    (PK.OPEN, "owed", OPEN), (PK.CLEAR, "closed", "a lead, tried and no flaw shown"),
    (PK.RULED_OUT, "closed", "a lead ruled out without a try"), (PK.DORMANT, "closed", "a lead, waiting for a condition"),
    (PK.UNPROVEN, "closed", "a lead, closed without a proof"), (PK.REVIEW, "scout", None), (PK.BACK, "scout", None),
    (PK.HOLDS, "held", None)])
def test_a_targets_lead_stands_alike_on_the_page_in_the_debrief_and_in_what_was_not_tested(tmp_path, state, group, words):
    """The debrief lists a lead while it owes its answer; one a finding proves is not in what was not tested."""
    c, _root, d = seeded_client(tmp_path, browser=True)
    si = "10.0.0.6"
    with EventStore(d) as s:
        seed(s, si)
        spawn(s, si, worker_id="worker:w1")
        lead = host_lead(s, si, "/export")
        found = finding_event(si, "open", "export", facet=lead, proof=PROOF)
        if state == PK.CLEAR:
            attempt(s, si, lead, "failed", exhausted=True)
        elif state == PK.RULED_OUT:
            s.apply({"kind": "facet.rule", "scope_item": si, "rule_out": [{"id": lead, "reason": "the page is a demo"}]}, actor="operator")
        elif state == PK.DORMANT:
            as_worker(s, deadend(si, facets=[lead], unless=[QUESTION], severity="medium"), "worker:w1")
        elif state != PK.OPEN:
            as_worker(s, found, "worker:w1")
        if state in PK.PROVEN:
            proof_checked(s, found["draft"], PROOF)
        if state in (PK.BACK, PK.HOLDS):
            s.apply({"kind": "finding.review", "id": s.state["findings"][-1]["id"], "draft": found["draft"], "note": "name the account",
                     "verdict": "accept" if state == PK.HOLDS else "revise"})
        text = viewed(s, "debrief")
    [listed] = c.get(f"{LAB}/tabs/findings", params={"sub": "leads"}).json()["groups"]
    assert (listed["key"], [(r["id"], r["state"]) for r in listed["rows"]]) == (group, [(lead, state)])
    assert (f"    {lead} [lead] {si} " in text) is (state == PK.OPEN)
    assert re.findall(rf"^    (.+?) — .*\[{lead}; on {si}", _entry(text, si), re.MULTILINE) == ([f"/export: {words}"] if words else [])


def test_the_pane_offers_to_settle_a_lead_exactly_where_the_command_takes_it(d):
    """The added leads are of a login-only host, an unlisted one, a barred one and no host."""
    hosts = {"sso.example.com": "login-only", "unlisted.example.com": "the inventory holds no", "barred.example.com": "a scope rule bars it"}
    amend_engagement(d, scope={"login_only": ["sso.example.com"], "in": [
        {"kind": "host", "value": h} for h in (*map(host_of, STATES), UNPICKED, "unlisted.example.com", "barred.example.com")]})
    with EventStore(d) as s:
        for host in ("sso.example.com", "barred.example.com"):
            s.apply({"kind": "inventory.upsert", "asset": host, "cls": "in", "evidence": "a scope.in entry", "live": True})
        for named in (*({"host": h} for h in hosts), {}):
            s.apply({"kind": "lead.add", "scope_item": WILD, "topic": "other", "claim": f"the export answers anyone {named}", "saw": "a link to /export",
                     **named}, actor="operator")
        s.apply({"kind": "scope.rule", "host": "barred.example.com", "action": "deny", "note": "it refuses us", "group": "x"}, actor="coordinator")
    shut, took = _picks(signed_in(d.parents[1])), {}
    for n, fid in enumerate(shut):
        at = d.parents[2] / f"try{n}" / "client" / d.name
        shutil.copytree(d, at)
        took[fid] = signed_in(at.parents[1]).post(f"{ENG}/commands/lead-settle", json={"lead": fid}).status_code == 200
    assert {fid: p["shut"] == "" for fid, p in shut.items()} == took
    assert {fid for fid, ok in took.items() if ok} == {LEADS[PK.ASIDE], LEADS[PK.LEFT], *(i for i, p in shut.items() if p["where"] == UNPICKED)}
    assert all(why in next(p["shut"] for p in shut.values() if p["where"] == host) for host, why in hosts.items())


def test_a_host_made_a_target_is_no_picked_leads_any_more(d):
    with EventStore(d) as s:
        s.apply({"kind": "setting.set", "key": "roe.depth", "value": "testing"}, actor="operator")
        s.apply({"kind": "coverage.set", "scope_item": host_of(PK.CLEAR), "origin": "inventory"}, actor="coordinator", grant=s.grant())
        entry = _entry(viewed(s, "debrief"), host_of(PK.CLEAR))
    c = signed_in(d.parents[1])
    row = c.get(f"{ENG}/targets/{row_of(PK.CLEAR).replace('#', '%23')}").json()["x"]
    assert row["pick"] is None and "no target: " not in entry
    [group] = c.get(f"{ENG}/targets", params={"q": host_of(PK.CLEAR)}).json()["groups"]
    assert [(x["id"], x["pick"]) for x in group["rows"]] == [(host_of(PK.CLEAR), None), (row_of(PK.CLEAR), None)]
