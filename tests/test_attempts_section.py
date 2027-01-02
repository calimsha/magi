"""What was tried, answered and said of a row's subjects (GLOSSARY: Facet, Attempt outcome, Spent facets, Attempt
ceiling): the `attempts` section the records fold into, and the facet's
state `facets.standing` reads from it against the facet's last reopen. Each test drives the records a session's tools,
the operator and the planner write, and reads the state and the replies they get."""
import random

import pytest
from fixtures.checklists import Coord, corpus, decl
from fixtures.checklists import scan as checklist_scan
from fixtures.content import CONTENT
from fixtures.ledger_seed import (
    REPO,
    as_worker,
    attempt,
    came_of,
    cut,
    cve_facet,
    finding_event,
    helper_session,
    knobs,
    lead_rows,
    refused,
    ret,
    row,
    seed,
    spawn,
)
from fixtures.pod import MemoryPod
from fixtures.worker import _context, helper_ctx, mcp_over, text_caller, worker_ctx

from magi.state import Refused
from magi.state import attempts as AT
from magi.state import facets as FC
from magi.state import goals as GL
from magi.state import lifecycle as LC
from magi.state import models as M
from magi.state import rows as RW
from magi.state.views import spawn as SV

SI = "h1"
EVIDENCE = {"evidence/scan.txt": "every TCP port scanned", "evidence/empty.txt": ""}
TCP = decl("tcp-scan", closes={"fact": "tcp-scan", "shape": "one-of", "values": ["all", "partial"]})
LEAD = {"kind": "lead.add", "claim": "the login form takes a quote into its query", "saw": "a 500 on a quote in user"}


def _handler(tmp_path):
    """Row h1's handler session (worker w1) over a pod holding `EVIDENCE`: its context and its tool calls."""
    ctx = worker_ctx(tmp_path, "handler")
    return ctx, text_caller(mcp_over(ctx, MemoryPod(EVIDENCE)))


def _state(s, fid: str) -> str:
    return FC.label_state(s.state, SI, fid)


def _hop_state(s, fid: str) -> str:
    """The state of facet `fid` read over the map, as the scan reads a step that a link closes."""
    with s.borrowed() as (st, mp):
        return FC.standing(st, SI, FC.get(row(s, SI), fid) or {}, mp)


def _ceiling_used(s) -> int:
    return AT.attempt_ceiling(s.state, row(s, SI)).used


@pytest.mark.security
def test_an_answer_closes_a_fact_facet_only_from_its_rows_handler_or_scout_in_shape_with_evidence_since_its_last_reopen(
        tmp_path):
    """R4: an answer closes a fact's facet only when its row's handler or scout gives it, in the declared shape, with
    an evidence file the pod holds, since the facet's last reopen."""
    ctx, call = _handler(tmp_path)
    s = ctx.store
    checklist_scan(Coord(s, corpus(tmp_path / "c", {"recon": [TCP]}, live=["recon"])))
    (f,) = FC.of(row(s, SI))
    fid = f["id"]
    said = call("record_answer", answers=[{"facet": fid, "value": "most of them", "evidence": "evidence/scan.txt"}])
    assert "it closes nothing" in said and "one of all, partial" in said and _state(s, fid) == FC.OPEN
    assert call("record_answer", answers=[{"facet": fid, "value": "all", "evidence": "evidence/empty.txt"}]).startswith(
        "REFUSED")
    assert _state(s, fid) == FC.OPEN
    spawn(seed(s, "h2"), "h2", worker_id="worker:w2")
    refused(s, {"kind": "facet.answer", "scope_item": SI, "facet": fid, "value": "all", "evidence": "evidence/scan.txt",
                "actor": "worker:w2"}, match="owns 'h2' but the event names 'h1'")
    assert _state(s, fid) == FC.OPEN
    answer = {"kind": "facet.answer", "scope_item": SI, "facet": fid, "value": "all", "evidence": "evidence/scan.txt"}
    helper_session(s, "scout", "h2", "far")
    for role in ("generator", "screen", "cve"):
        helper_session(s, role, SI, role)
    for worker, why in (("far", "a session of that row alone"), ("generator", "records only"),
                        ("screen", "records only"), ("cve", "records only")):
        with pytest.raises(Refused, match=why):
            as_worker(s, answer, f"worker:{worker}")
        assert _state(s, fid) == FC.OPEN
    said = call("record_answer", answers=[{"facet": fid, "value": "all", "evidence": "evidence/scan.txt"}])
    assert f"({fid}): answered" in said and _state(s, fid) == FC.CLOSED
    s.apply({"kind": "facet.rule", "scope_item": SI, "reopen": [{"id": fid, "reason": "the scan missed a range"}]},
            actor="operator")
    assert _state(s, fid) == FC.OPEN
    call("record_answer", answers=[{"facet": fid, "value": "partial", "evidence": "evidence/scan.txt"}])
    assert _state(s, fid) == FC.CLOSED and s.verify()
    s.apply({"kind": "facet.rule", "scope_item": SI, "reopen": [{"id": fid, "reason": "the scan missed UDP"}]},
            actor="operator")
    helper_session(s, "scout", SI)
    as_worker(s, {**answer, "value": "most of them"}, "worker:scout-1")
    assert _state(s, fid) == FC.OPEN
    as_worker(s, answer, "worker:scout-1")
    assert _state(s, fid) == FC.CLOSED and s.verify()


def test_the_step_of_a_type_of_business_object_is_closed_by_its_questions_or_by_the_empty_list(tmp_path):
    """By the shipped checklist: each type of business object the map names has a step of its own, answered apart."""
    ctx, call = _handler(tmp_path)
    s = ctx.store
    call("record_map", hosts=[{"host": SI, "ports": ["80/tcp:http"], "facts": [f"object:{x}=named|/{x}s" for x in ("order", "badge", "coupon")]}])
    checklist_scan(Coord(s, CONTENT))
    steps = {f["subject"]["key"]: f["id"] for f in FC.of(row(s, SI)) if f["decl"]["declared"] == "web-business-logic/object"}
    assert "order: named" in SV.stage_brief(*s.snapshot(), SI, facets=[steps["order"]])[0]
    call("record_lead", topic="operation", claim="an order lets another account of the role cancel it, or skips its approval",
         saw="evidence/scan.txt: the cancel form names the order alone")
    said = call("record_answer", answers=[{"facet": steps["coupon"], "value": ["x" * M.SAID_MAX] * 5, "evidence": "evidence/scan.txt"}])
    assert "it closes nothing" in said and "characters together" in said          # each brief prints the whole list
    names = ["rights", "steps: who may approve an order, and who may cancel it after" + ", or before" * 30]
    call("record_answer", answers=[{"facet": steps["order"], "value": names, "evidence": "evidence/scan.txt"},
                                   {"facet": steps["badge"], "value": [], "evidence": "evidence/scan.txt"}])
    assert {k: _state(s, i) for k, i in steps.items()} == {"order": FC.CLOSED, "badge": FC.CLOSED, "coupon": FC.OPEN}
    assert [FC.lead_topics(s.state, f) for f in s.state["findings"]] == [["operation"]] and s.verify()


@pytest.mark.security
def test_a_scout_settles_its_rows_recon_facets_alone_and_its_does_not_apply_waits_for_a_ruling(tmp_path):
    """A scout's answer needs a file its pod holds; its "does not apply" closes nothing until a ruling by the planner
    or the operator. A later phase's step is its handler's."""
    ctx = helper_ctx(tmp_path, "scout", SI)
    call, s = text_caller(mcp_over(ctx, MemoryPod(EVIDENCE))), ctx.store
    spawn(s, SI)
    s.apply({"kind": "map.upsert_host", "host": SI, "ports": [{"port": 22, "proto": "tcp", "service": "ssh"}]}, actor="coordinator")
    later = decl("shell", per="port", phase="foothold")
    checklist_scan(Coord(s, corpus(tmp_path / "c", {"recon": [TCP, decl("banner"), later]}, live=["recon"])))
    tcp, banner, shell = (f["id"] for f in FC.of(row(s, SI)))
    call("record_answer", answers=[{"facet": shell, "value": "stable", "evidence": "evidence/scan.txt"}],
         does_not_apply=[{"facet": shell, "why": "absent", "reason": "no shell was gained on the host"}])
    assert _state(s, shell) == FC.OPEN
    assert call("record_answer", answers=[{"facet": tcp, "value": "all", "evidence": "evidence/empty.txt"}]).startswith(
        "REFUSED")
    said = call("record_answer", answers=[{"facet": tcp, "value": "all", "evidence": "evidence/scan.txt"}],
                does_not_apply=[{"facet": banner, "why": "absent", "reason": "no port answers with a banner"}])
    assert f"({tcp}): answered" in said and _state(s, tcp) == FC.CLOSED
    assert f"({banner}): waits for a ruling" in said and _state(s, banner) == FC.WAITING
    assert any(x["what"] == "tcp-scan" and x["value"] == "all" for h in RW.hosts(s.map) for x in h["facts"])
    s.apply({"kind": "facet.rule", "scope_item": SI, "accept": [banner]}, actor="operator")
    assert _state(s, banner) == FC.RULED_OUT and s.verify()


@pytest.mark.security
def test_a_listed_cves_step_is_closed_by_a_try_on_any_row_of_its_host_and_by_none_of_another_hosts(tmp_path):
    """R4: the host's row holds a listed CVE's step, closed by a try on any row of that host, never of another. A lead
    row's attempt stays that row's and counts nothing on the host's row."""
    s, cve = worker_ctx(tmp_path, "handler").store, "CVE-2021-41773"
    fid = cve_facet(s, SI, cve)
    ret(s, SI)
    (lead,) = lead_rows(seed(s, "h2"), SI, "F-001")

    def handler(si: str, worker: str):
        spawn(s, si, worker_id=f"worker:{worker}")
        return text_caller(mcp_over(_context(worker, "handler", si, s)))
    handler("h2", "w2")
    for label in (cve, fid):
        attempt(s, "h2", label, "structural", actor="worker:w2")
    attempt(s, "h2", "read a file through the traversal", "achieved", actor="worker:w2", cve=cve, not_a_finding="a lab milestone")
    assert _state(s, fid) == FC.OPEN and FC.keeps(s.state, SI).ids == [fid]
    said = handler(lead, "w3")("record_attempt", facet=cve, outcome="structural", note="the module is off")
    assert "names no facet" not in said and _state(s, fid) == FC.CLOSED and FC.keeps(s.state, SI).ids == []
    assert [a["scope_item"] for a in s.state["attempts"] if a["scope_item"] != "h2"] == [lead]
    # the host's own handler is told so, and a step the operator ruled out takes nothing
    ret(s, lead)
    call = handler(SI, "w4")
    assert "was closed already" in call("record_attempt", facet=cve, outcome="failed", note="one more try")
    ruled = cve_facet(s, SI, "CVE-2021-42013")
    s.apply({"kind": "facet.rule", "scope_item": SI, "rule_out": [{"id": ruled, "reason": "the host runs the patched release"}]}, actor="operator")
    assert f"it closes nothing: {ruled} is ruled out" in call("record_attempt", facet="get execution", cve="CVE-2021-42013")
    assert s.verify()


def test_a_structural_outcome_closes_its_subject_and_spends_nothing_while_failed_ones_count_to_the_cap(tmp_path):
    ctx, call = _handler(tmp_path)
    s = ctx.store
    knobs(s, per_facet_attempt_cap=2)
    call("record_attempt", facet="relay the SMB auth", outcome="structural", note="signing is required")
    assert FC.label_state(s.state, SI, "relay the SMB auth") == FC.CLOSED and _ceiling_used(s) == 0
    assert "EXHAUSTED" not in call("record_attempt", facet="kerberoast", note="no SPN cracked")
    assert "EXHAUSTED" in call("record_attempt", facet="kerberoast", note="no SPN cracked again")
    assert FC.label_state(s.state, SI, "kerberoast") == FC.CLOSED and _ceiling_used(s) == 2 and s.verify()


@pytest.mark.parametrize(("given", "why"), [
    ({"scope_item": ""}, "give the row's name, or leave it out for your own target"),
    ({"cve": "CVE-\u0662\u0660\u0662\u0661-41773"}, "canonical form CVE-YYYY-NNNN, in the digits 0 to 9")])
def test_an_attempt_on_a_row_of_no_name_or_with_a_cve_id_in_other_digits_is_refused_saying_what_to_send(
        tmp_path, given, why):
    """Kept, the one would count against no ceiling and the other would equal no id a feed or a scanner writes."""
    ctx, call = _handler(tmp_path)
    said = call("record_attempt", facet="get execution", **given)
    assert said.startswith("REFUSED") and why in said and "attempts" not in ctx.store.state


@pytest.mark.parametrize(("label", "cves"), [
    ("CVE-2024-1234\uff15 on the portal", None), ("CVE-2024-1234\uff15", None), ("CVE-2024-12345\u0666", None),
    ("CVE-2024-1234 on the portal", ["CVE-2024-1234"]), ("cve_2024_12345 on the portal", ["CVE-2024-12345"])])
def test_a_label_names_a_cve_only_when_the_whole_run_of_digits_is_its_id(tmp_path, label, cves):
    """Digits that go on in another script make a longer id than its ASCII digits spell, not the shorter CVE."""
    s = worker_ctx(tmp_path, "handler").store
    attempt(s, SI, label, "failed")
    (row_,) = s.state["attempts"]
    assert row_.get("cves") == cves and row_["facet"] == label and s.verify()


def test_a_sessions_own_subjects_are_the_tries_that_name_no_step_by_id_or_by_a_name_that_compares_equal():
    labels = ("FT-1", "ft-1", "FT-2", "", " upload  Filter", "Upload filter", "upload-filter", "CVE-2021-41773", "cve 2021 41773",
              "CVE-2021-41773 on /cgi-bin", "straße", "STRASSE", "f-1", "F-1")
    for seed_ in range(200):
        rnd = random.Random(seed_)
        steps = [{k: v for k, v in {"id": rnd.choice(("FT-1", "FT-2", "F-1")), "name": rnd.choice((*labels, None))}.items() if v is not None}
                 for _ in range(rnd.randrange(4))]
        tries = [{"scope_item": rnd.choice((SI, "h2")), "facet": x} for x in rnd.sample(labels, 6)]
        assert AT.loose({"attempts": tries}, SI, iter(steps)) == [
            a for a in tries if a["scope_item"] == SI and not any(AT.names(a, f) for f in steps)]


def test_an_attempt_on_a_new_name_opens_no_facet_blocks_nothing_and_its_exhaustion_trips_the_gate_until_reopened(
        tmp_path):
    """Exhausted, the name is a spent subject of the row. The operator's reopen lets it take attempts again, its count
    kept."""
    ctx, call = _handler(tmp_path)
    s = ctx.store
    knobs(s, per_facet_attempt_cap=2)
    said = call("record_attempt", facet="crack the backup hash", note="rockyou did not crack it")
    assert "names no facet of h1" in said and FC.of(row(s, SI)) == [] and _ceiling_used(s) == 1
    assert FC.keeps(s.state, SI).ids == [] and not FC.spent(s.state, SI)
    call("record_attempt", facet="crack the backup hash", note="the rules did not crack it either")
    assert FC.spent(s.state, SI)
    assert "was closed already" in call("record_attempt", facet="crack the backup hash", note="one more wordlist")
    s.apply(LC.reopen_event(SI, "a new wordlist is in the pod", facets=True), actor="operator")
    assert not FC.spent(s.state, SI) and FC.label_state(s.state, SI, "crack the backup hash") == FC.OPEN
    assert _ceiling_used(s) == 3 and s.verify()


def test_a_reopened_facet_takes_only_an_achievement_recorded_since_and_a_goal_cites_that_one(tmp_path):
    s = worker_ctx(tmp_path, "handler").store
    gid = (s.apply({"kind": "goal.set", "goal_kind": "result", "text": "the root flag is read"}, actor="planner"),
           GL.goals(s.state)[-1]["id"])[1]
    fid = s.apply(LEAD | {"scope_item": SI}, actor="operator").split()[1]
    attempt(s, SI, fid, "achieved", goal=gid, not_a_finding="a flag read, the lab's milestone")
    assert _state(s, fid) == FC.CLOSED
    s.apply({"kind": "facet.rule", "scope_item": SI, "reopen": [{"id": fid, "reason": "the flag file was rotated"}]},
            actor="operator")
    assert _state(s, fid) == FC.OPEN
    met = {"kind": "goal.met", "id": gid, "results": [{"row": SI, "facet": fid}]}
    refused(s, {**met, "actor": "planner"}, match="is not achieved")
    again = s.state["last_seq"]
    attempt(s, SI, fid, "achieved", goal=gid, not_a_finding="the new flag read")
    assert _state(s, fid) == FC.CLOSED
    s.apply(met, actor="planner")
    assert (GL.declared(s.state, GL.find(s.state, gid) or {}) or {}).get("cites") == again and s.verify()


@pytest.mark.security
def test_r4_a_confirmed_link_closes_the_step_about_the_account_that_runs_commands_where_it_ends(tmp_path):
    """R4: a hop's step is closed only by a confirmed link that ends on its host where its account runs commands, whichever row
    recorded it, and not by the hop it was reopened on. A link that was taken back closes it no more."""
    ctx, call = _handler(tmp_path)
    s = ctx.store
    s.apply(came_of("", SI, answer="admin", accounts=["svc_mail"]))
    checklist_scan(Coord(s, corpus(tmp_path / "c", {"recon": [TCP, decl("hop", per="account", right="runs", phase="foothold",
                                                                        closes={"record": "chain-link"})]}, live=["recon"])))
    tcp, hop = (f["id"] for f in FC.of(row(s, SI)))
    s.apply({"kind": "scope.add", "section": "in", "entry_kind": "host", "value": "h2", "source": "operator"})
    spawn(seed(s, "h2"), "h2", worker_id="worker:w2")
    other = text_caller(mcp_over(_context("w2", "handler", "h2", s)))

    def links(tool, via: str, **end) -> str:
        said = tool("record_chainlink", via=via, end={"host": SI, "level": "runs", "account": "svc_mail", **end})
        assert said.startswith("chain hop"), said
        return _hop_state(s, hop)
    assert links(call, "a query", level="reads", service="443/tcp", account=None) == FC.OPEN
    assert links(call, "a console", level="administers", service="443/tcp") == FC.OPEN
    assert links(call, "a job", account="svc_web") == FC.OPEN and links(other, "a key", host="h2") == FC.OPEN
    assert links(other, "a reused password") == FC.CLOSED and _hop_state(s, tcp) == FC.OPEN
    assert call("record_chainlink", failed=len(s.state["attack_chain"])).endswith("[failed]") and _hop_state(s, hop) == FC.OPEN
    assert links(call, "a reused password") == FC.CLOSED
    s.apply({"kind": "facet.rule", "scope_item": SI, "reopen": [{"id": hop, "reason": "the password was never reused"}]},
            actor="operator")
    assert links(call, "a reused password") == FC.OPEN and links(call, "a mail filter") == FC.CLOSED and s.verify()


def test_a_finding_settles_only_the_facets_of_the_row_it_was_recorded_from(tmp_path):
    """R4: a finding settles only the facets of its own row that it names."""
    ctx = worker_ctx(tmp_path, "handler")
    s = ctx.store
    checklist_scan(Coord(s, corpus(tmp_path / "c", {"recon": [decl("login-sqli", closes="attempt")]},
                                   live=["recon"])))
    (f,) = FC.of(row(s, SI))
    fid = f["id"]
    lead = s.apply(LEAD | {"scope_item": SI}, actor="operator").split()[1]
    spawn(seed(s, "h2"), "h2", worker_id="worker:w2")
    as_worker(s, finding_event("h2", "login", "sqli-login", facet=fid), "worker:w2")
    as_worker(s, finding_event("h2", "api", "sqli-api", facet=lead), "worker:w2")
    assert [FC.label_state(s.state, SI, x) for x in (fid, lead)] == [FC.OPEN, FC.OPEN]
    as_worker(s, finding_event(SI, "form", "sqli-form", facet=fid), "worker:w1")
    as_worker(s, finding_event(SI, "query", "sqli-query", facet=lead), "worker:w1")
    assert [FC.label_state(s.state, SI, x) for x in (fid, lead)] == [FC.CLOSED, FC.CLOSED] and s.verify()
    # a surface's handler filing against its repository settles from its surface: the lead the repository row owes stays
    # open, the lead its surface owes closes
    knobs(s, max_concurrent_handlers=3)
    (track,) = cut(s, "sql-injection-sinks")
    spawn(s, track, worker_id="worker:w3")
    host_lead = s.apply(LEAD | {"scope_item": REPO}, actor="operator").split()[1]
    track_lead = s.apply(LEAD | {"scope_item": REPO, "for_class": "sql-injection-sinks",
                                 "claim": "the search form takes a quote into its query"}, actor="operator").split()[1]
    as_worker(s, finding_event(REPO, "host-lead", "sqli-host-lead", facet=host_lead, draft="findings/one.md"), "worker:w3")
    assert FC.label_state(s.state, REPO, host_lead) == FC.OPEN
    assert FC.label_state(s.state, track, track_lead) == FC.OPEN
    as_worker(s, finding_event(REPO, "track-lead", "sqli-track-lead", facet=track_lead, draft="findings/two.md"), "worker:w3")
    assert FC.label_state(s.state, REPO, host_lead) == FC.OPEN
    assert FC.label_state(s.state, track, track_lead) == FC.CLOSED and s.verify()


def test_a_finding_naming_a_facet_closes_it_its_rejection_reopens_it_and_a_merge_keeps_it_closed(tmp_path):
    s = worker_ctx(tmp_path, "handler").store
    one = s.apply(LEAD | {"scope_item": SI}, actor="operator").split()[1]
    two = s.apply(LEAD | {"scope_item": SI, "claim": "the API login takes a quote too"}, actor="operator").split()[1]
    as_worker(s, finding_event(SI, "login", "sqli-login", facet=one), "worker:w1")
    as_worker(s, finding_event(SI, "api", "sqli-api", facet=two), "worker:w1")
    assert (_state(s, one), _state(s, two)) == (FC.CLOSED, FC.CLOSED)
    s.apply({"kind": "finding.review", "id": "F-003", "verdict": "reject"})      # F-001 and F-002 are the leads
    assert (_state(s, one), _state(s, two)) == (FC.OPEN, FC.CLOSED)
    as_worker(s, finding_event(SI, "dump", "sqli-dump"), "worker:w1")
    s.apply({"kind": "finding.review", "id": "F-004", "verdict": "accept", "duplicate_of": "F-005"})
    assert _state(s, two) == FC.CLOSED and s.verify()


@pytest.mark.security
def test_r4_a_waiting_link_closes_no_facet_or_route_until_its_finding_is_accepted(tmp_path):
    ctx, call = _handler(tmp_path)
    s = ctx.store
    s.apply(came_of("", SI, answer="admin", accounts=["svc_mail"]))
    checklist_scan(Coord(s, corpus(tmp_path / "c", {"recon": [
        decl("hop", per="account", right="runs", phase="foothold", closes={"record": "chain-link"})]}, live=["recon"])))
    (f,) = FC.of(row(s, SI))
    s.apply(finding_event(SI, "reused-password", "reused-password"))
    said = call("record_chainlink", via="a reused password", finding="F-001", end={"host": SI, "level": "runs", "account": "svc_mail"})
    assert "waiting" in said and _hop_state(s, f["id"]) == FC.OPEN
    s.apply({"kind": "finding.review", "id": "F-001", "verdict": "accept"})
    assert _hop_state(s, f["id"]) == FC.CLOSED
    s.apply({"kind": "finding.review", "id": "F-001", "verdict": "reject"})
    assert _hop_state(s, f["id"]) == FC.OPEN and s.verify()
