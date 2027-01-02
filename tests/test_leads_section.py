"""Leads (GLOSSARY: Lead): a findings row in state `lead`, owed by the row `facets.owing` reads, so a track opened for
its class takes it with nothing moved. A close reads the leads its row owes; recorders have a cap."""
import pytest
from fixtures.ledger_seed import (
    REPO,
    as_worker,
    attempt,
    audited,
    cut,
    deadend,
    finding_event,
    knobs,
    lead_rows,
    mk,
    on_a_line,
    provided,
    refused,
    row,
    seed,
    spawn,
    surfaces,
)
from fixtures.pod import MemoryPod
from fixtures.projections import holds
from fixtures.worker import helper_ctx, mcp_over, text_caller, worker_ctx

from magi.mcp import leadcheck
from magi.mcp.budget import ToolBudget
from magi.state import facets as FC
from magi.state import findings as F
from magi.state import lifecycle as LC
from magi.state import models as M
from magi.state import wakes as W

HOST = "10.0.0.5"
CLAIM = {"claim": "the login form takes a quote into its query", "saw": "a 500 on a quote in the user field"}


def _lead(s, lid: str) -> dict:
    return next(f for f in s.state["findings"] if f["id"] == lid)


def _owed(s, si: str) -> list[str]:
    return [o["id"] for o in FC.owed(s.state, si)]


def test_a_handed_lead_is_a_findings_row_for_its_repository_and_surface_owed_by_that_surface_once_it_opens(tmp_path):
    """I2, R4: a lead for another surface of a repository is owed by the repository row until that surface opens, its
    findings row unchanged. A host takes no class."""
    st = mk(tmp_path)
    audited(st, REPO)
    [parser] = surfaces(st, REPO, "xml-parser")
    spawn(st, parser, worker_id="worker:w1")
    own = as_worker(st, {"kind": "lead.add", **CLAIM}, "worker:w1").split()[1]
    handed = as_worker(st, {"kind": "lead.add", "for_class": "auth-session", "claim": "the login takes any password",
                            "saw": "check_login returns before it compares the hash"}, "worker:w1").split()[1]
    assert [(f["id"], f["review"], f["scope_item"]) for f in F.leads(st.state)] == [
        (own, F.LEAD, parser), (handed, F.LEAD, f"{REPO}#auth-session")]
    assert (_owed(st, parser), _owed(st, REPO)) == ([own], [handed])
    before = _lead(st, handed)
    [session] = surfaces(st, REPO, "auth-session")
    assert (_owed(st, REPO), _owed(st, session)) == ([], [handed]) and _lead(st, handed) == before
    seed(st, HOST)
    spawn(st, HOST, worker_id="worker:w2")
    seq = st.state["last_seq"]
    refused(st, {"kind": "lead.add", "for_class": "auth-session", **CLAIM, "actor": "worker:w2"},
            match="is a host, which takes no class")
    assert st.state["last_seq"] == seq and st.verify()


def test_a_row_closes_covered_only_once_each_lead_it_owes_is_answered_or_ruled_out(tmp_path):
    """A row whose one lead is ruled out is not closed by the coordinator; an achieved attempt answers a lead."""
    s = worker_ctx(tmp_path, "handler").store
    ruled = s.apply({"kind": "lead.add", "scope_item": "h1", **CLAIM}, actor="operator").split()[1]
    close = {"kind": "coverage.close", "scope_item": "h1", "state": "covered", "verdict": "clean"}
    refused(s, close, match=f"lead {ruled}")
    s.apply({"kind": "facet.rule", "scope_item": "h1",
             "rule_out": [{"id": ruled, "reason": "the form was removed in the last deploy", "why": "absent"}]},
            actor="operator")
    assert _owed(s, "h1") == [] and _lead(s, ruled)["review"] == F.LEAD
    refused(s, close, match="ruled out")
    answered = s.apply({"kind": "lead.add", "scope_item": "h1", "claim": "the backup share is readable to guests",
                        "saw": "smbclient listed backup$"}, actor="operator").split()[1]
    refused(s, close, match=f"lead {answered}")
    attempt(s, "h1", answered, "achieved", not_a_finding="the share holds nothing of the client's")
    assert _owed(s, "h1") == []
    s.apply(close)
    assert LC.state(row(s, "h1")) == LC.COVERED and s.verify()


def test_a_lead_past_the_last_call_of_the_budget_is_recorded_and_one_past_the_sessions_cap_is_refused(tmp_path, monkeypatch):
    monkeypatch.setattr(M, "SESSION_LEADS_MAX", 2)
    ctx = helper_ctx(tmp_path, "scout", "h1")
    ctx.budget = ToolBudget(1)
    call = text_caller(mcp_over(ctx, MemoryPod()))
    assert not call("record_map", hosts=[{"host": "h1", "ports": ["80/tcp:http"]}]).startswith("REFUSED")
    assert "budget exhausted" in call("record_map", hosts=[{"host": "h1", "ports": ["81/tcp:http"]}])
    said = [call("record_lead", claim=f"the page of h1 at /{n} lists its backups", saw="a listing of dump files",
                 topic="other") for n in range(3)]
    assert [s.startswith("REFUSED") for s in said] == [False, False, True] and "has recorded 2 leads" in said[2]
    assert len(F.leads(ctx.store.state)) == 2


def test_a_recorder_records_at_most_its_cap_of_leads_each_of_a_known_topic_and_a_lead_no_row_owes_is_kept(tmp_path,
                                                                                                        monkeypatch):
    """The session's cap counts every row it records for; the planner's is per host, and a lead on a host with no row is
    kept, owed by none (O4)."""
    monkeypatch.setattr(M, "SESSION_LEADS_MAX", 2)
    monkeypatch.setattr(M, "PLANNER_LEADS_MAX", 1)
    ctx = worker_ctx(tmp_path, "handler")
    s = seed(ctx.store, "h2")
    call = text_caller(mcp_over(ctx, MemoryPod()))
    for topic in (None, "sql"):         # a host's lead names one of the table, which the refusal lists
        assert "one of object-id, role" in call("record_lead", **CLAIM, topic=topic)
    assert call("record_lead", **CLAIM, topic="query", name="x" * (M.RECORD_NAME_MAX + 1)).startswith("REFUSED")
    said = call("record_lead", **CLAIM, topic="query", name="quote in the search")
    assert "owed by h1" in said and F.lead_name(F.leads(s.state)[0]) == "Quote in the search"
    call("record_lead", claim="the backup share is readable to guests", saw="smbclient listed backup$", topic="service")
    assert "2 leads" in call("record_lead", claim="the API takes a quote as well", topic="query", apart=["F-001"],
                                          saw="a 500 on a quote in the API's user field")
    first = F.leads(s.state)[0]["id"]
    planner = {"kind": "lead.add", "claim": "the same query builder backs h2's search", "saw": f"read in {first}",
               "source": first}
    s.apply({**planner, "scope_item": "h2"}, actor="planner")
    refused(s, {**planner, "scope_item": "h2", "claim": "h2's login form shares it too", "actor": "planner"},
            match="the planner has recorded 1 leads for h2")
    lid = s.apply({**planner, "scope_item": "h9"}, actor="planner").split()[1]
    assert FC.owing(s.state, _lead(s, lid)) is None and len(F.leads(s.state)) == 4 and s.verify()


def test_the_author_of_a_lead_reads_the_open_ones_of_its_topic_before_it_is_recorded_and_decides(tmp_path):
    """The host's leads, whichever of its rows works them, and no answered one, no other host's and none of `other`."""
    ctx = worker_ctx(tmp_path, "handler")
    s = seed(ctx.store, "h2")
    knobs(s, max_concurrent_handlers=8)
    asked = [s.apply({"kind": "lead.add", "scope_item": si, "topic": topic, "claim": claim, "saw": "read by the operator"},
                     actor="operator").split()[1]
             for si, topic, claim in (("h1", "query", "the export joins its filter into the query"),
                                      ("h2", "query", "h2's search takes a quote"), ("h1", "service", "the share is open to guests"),
                                      ("h1", "query", "the old form takes a quote"),
                                      *(("h1", "query", f"report {n} takes a quote\nin its sort key") for n in range(5)))]
    _first, _far, _service, answered, *reports = asked
    attempt(s, "h1", answered, "achieved", not_a_finding="the form is gone")
    [at_work] = lead_rows(s, "h1", reports[-1])
    spawn(s, at_work, worker_id="worker:w9")
    call, had = text_caller(mcp_over(ctx, MemoryPod())), len(s.state["findings"])
    said = call("record_lead", **CLAIM, topic="query")
    assert not said.startswith("REFUSED") and "apart" in said and len(s.state["findings"]) == had
    shown = [x for x in asked if x in said]
    assert shown == reports and said.index(reports[-1]) < said.index(reports[0]) and "1 older" in said
    assert on_a_line(said, reports[-1], at_work, "at work", "in its sort key") and on_a_line(said, reports[0], "your row")
    assert "recorded" in call("record_lead", **CLAIM, topic="other") and len(s.state["findings"]) == had + 1
    said = call("record_lead", **CLAIM, topic="query", apart=[reports[-1]])
    assert "owed by h1" in said and len(s.state["findings"]) == had + 2 and s.verify()


def test_the_open_leads_of_a_host_are_shown_to_the_author_who_names_an_address_it_holds_until_that_is_a_row(tmp_path):
    net, host, second = "10.0.0.0/24", "10.0.0.7", "10.9.0.7"
    s = seed(mk(tmp_path), net, host)
    s.apply({"kind": "map.upsert_host", "host": host, "addresses": [second]}, actor="coordinator")
    on_host, on_second = (s.apply({"kind": "lead.add", **at, "topic": "query", "claim": f"{at} takes a quote", "saw": "a 500 on a quote"},
                                  actor="operator").split()[1] for at in ({"scope_item": host}, {"scope_item": net, "host": second}))

    def alike(si: str, **ev: str) -> list[str]:
        return [f["id"] for f in leadcheck.alike(s, si, {"topic": "query", **ev})]
    assert alike(host) == alike(net, host=second) == alike(net, host=host) == [on_second, on_host]
    assert alike(net, host="10.0.0.8") == []
    seed(s, second)
    assert alike(host) == [on_host] and alike(second) == [on_second]


def test_on_a_repository_the_subject_of_a_lead_is_its_class_or_the_file_of_its_site(tmp_path):
    s = mk(tmp_path)
    parser, session = cut(s, "xml-parser", "auth-session")
    spawn(s, parser, worker_id="worker:w1")
    spawn(s, session, worker_id="worker:w2")
    ids = [as_worker(s, {"kind": "lead.add", **x, "saw": "app/a.py:3 says so"}, by).split()[1] for by, x in (
        ("worker:w2", {"claim": "a session outlives its logout", "site": "app/auth.py:logout"}),
        ("worker:w1", {"claim": "the parser takes an entity", "site": "app/xml.py:load"}),
        ("worker:w1", {"claim": "a claim at no place of the code"}))]

    def alike(si: str, **ev: str) -> list[str]:
        return [f["id"] for f in leadcheck.alike(s, si, ev)]
    assert alike(parser, for_class="auth-session") == [ids[0]] and alike(parser, site="app/auth.py:login") == [ids[0]]
    assert alike(session, site="APP/xml.py:dump") == [ids[1]]
    assert alike(parser) == alike(parser, for_class="injection") == alike(parser, site="app/auth.py:logout") == []


def test_a_long_claim_and_a_long_question_are_recorded_whole_and_only_a_list_of_leads_cuts_them(tmp_path):
    ctx = worker_ctx(tmp_path, "handler")
    s, call = ctx.store, text_caller(mcp_over(ctx, MemoryPod()))
    said = "the search of the shop takes a quote" + ", and so does the next form of it" * 25
    assert F.SAW_SHOWN < len(said) < M.SAID_MAX
    assert call("record_lead", claim="x" * (M.SAID_MAX + 1), saw=said, topic="query").startswith("REFUSED")
    call("record_lead", claim=said, saw=said, topic="query")
    [lead] = F.leads(s.state)
    owed = FC.lead_facet(lead)
    assert owed["claim"] == said and owed["basis"][0] == said
    listed = F.fmt_lead(lead)
    assert said not in listed and said[:F.CLAIM_SHOWN - 1] + "…" in listed and said[:F.SAW_SHOWN - 1] + "…" in listed
    as_worker(s, {"kind": "handler.ask", "scope_item": "h1", "question": said}, "worker:w1")
    [read] = W.records(s.log.events(kinds=("handler.ask",)), *s.snapshot())
    assert said in read.text and s.verify()


SAID = {"kind": "message", "thread": "planner", "id": "a1b2c3d4", "chars": 40}


def _based(*basis: str) -> dict:
    """The planner's lead on `HOST` that rests on `basis`, as its `lead` directive builds it."""
    return {"kind": "lead.add", "scope_item": HOST, "claim": "the backup share is readable to guests",
            "saw": f"read by the planner in {', '.join(basis)}", "source": basis[0], "basis": list(basis[1:]),
            "actor": "planner"}


def test_a_lead_based_on_an_operators_message_is_owed_by_its_row_and_an_id_no_message_holds_is_refused(tmp_path):
    """A message's id is a basis only once the ledger records the message; the same write may record both."""
    s = seed(mk(tmp_path), HOST)
    s.apply({"kind": "scope.add", "section": "in", "entry_kind": "host", "value": HOST, "source": "engagement.yaml"})
    refused(s, _based(SAID["id"]), match=f"{SAID['id']} names no .*message of the operator's")
    s.apply_many([{**SAID, "actor": "operator"}, _based(SAID["id"])])
    [lead] = F.leads(s.state)
    assert (lead["scope_item"], lead["lead_by"]["row"], lead["lead_by"]["source"]) == (HOST, HOST, SAID["id"])
    assert _owed(s, HOST) == [lead["id"]]
    s.apply(_based(HOST, SAID["id"]))
    seq = s.state["last_seq"]
    for basis in (("feedc0de",), (SAID["id"], "feedc0de")):
        refused(s, _based(*basis), match="^feedc0de names no ")
    assert s.state["last_seq"] == seq and len(_owed(s, HOST)) == 2 and s.verify()
    s.apply({**SAID, "actor": "operator"})          # an id recorded twice is one message
    holds(s)


@pytest.mark.parametrize(("basis", "of"), [
    ("F-001", "10.0.0.6"), ("F-002", "10.0.0.6"), ("DE-1", "10.0.0.6"), ("evidence/provided/svc.password", "provided"),
    ("10.0.0.6", "10.0.0.6"), ("10.0.0.6#auth", "10.0.0.6#auth"), ("FT-1", HOST)],
    ids=["finding", "lead", "dead-end", "credential", "row", "track", "facet"])
def test_a_planners_lead_rests_on_each_record_the_table_names_and_is_recorded_as_of_its_row(tmp_path, basis, of):
    """The lead is as of the basis record's row, or its own row where the record has none."""
    s = seed(mk(tmp_path), HOST, "10.0.0.6")
    provided(s, "svc", on=HOST)
    s.apply({"kind": "scope.add", "section": "in", "entry_kind": "host", "value": "10.0.0.6",
             "source": "engagement.yaml"})
    s.apply(finding_event("10.0.0.6", "share", "open-share"))
    s.apply({"kind": "lead.add", "scope_item": "10.0.0.6", **CLAIM}, actor="operator")
    s.apply(deadend("10.0.0.6"))
    s.apply({"kind": "facet.open", "scope_item": "10.0.0.6", "declared": "smb/shares", "subject": {"per": "row"},
             "title": "the shares guests read", "phase": "recon", "do": "list the shares", "skill": "smb",
             "digest": "a" * 8})
    lid = s.apply(_based(basis)).split()[1]
    assert (_lead(s, lid)["lead_by"]["row"], _owed(s, HOST)) == (of, [lid])


def test_a_findings_instance_is_a_basis_wherever_the_lead_names_it(tmp_path):
    """First or later among the records the lead names."""
    s = seed(mk(tmp_path), HOST)
    s.apply_many([finding_event(HOST, name, "open-share") for name in ("share", "backup")])
    [instance] = [i["id"] for i in s.instances.held("F-001")]
    for basis in ((instance,), ("F-001", instance)):
        s.apply(_based(*basis))
    assert len(_owed(s, HOST)) == 2 and s.verify()
