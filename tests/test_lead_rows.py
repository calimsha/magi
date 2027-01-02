"""A host's leads are each worked on a row of its own (GLOSSARY: Lead row): the pass opens it beside the host row's
sessions, and the host reads covered once every one of its rows is closed."""
import asyncio
from collections import Counter
from collections.abc import Callable
from pathlib import Path

import pytest
from fixtures.coordinator import (
    CFG,
    CLEAN,
    DELIV,
    SI,
    FakeRuntime,
    coordinator,
    handback,
    handler_script,
    lab,
    on_row,
    result_reads,
    run_to_end,
    ticked,
)
from fixtures.engyaml import amend_engagement, new_engagement
from fixtures.kill import kills
from fixtures.ledger_seed import (
    as_worker,
    attempt_event,
    audited,
    came_of,
    cve_fact,
    deadend,
    finding_event,
    host_lead,
    instanced,
    knobs,
    lead_rows,
    looked,
    mk,
    on_one_host,
    private,
    product_facet,
    refused_spawn,
    ret,
    row,
    seed,
    spawn,
    surfaces,
)
from fixtures.wait import eventually
from fixtures.worker import context_of, mcp_over, text_caller

from magi.coordinator import checklists as CHK
from magi.coordinator.loop import Coordinator
from magi.state import EventStore
from magi.state import attempts as AT
from magi.state import environment as EN
from magi.state import facets as FC
from magi.state import lifecycle as LC
from magi.state import tracks as TR
from magi.state.allocation import rank
from magi.state.refusal import Refused
from magi.state.views import planner as PV
from magi.state.views import viewed
from magi.state.views.spawn import spawn_brief

LOGIN, SEARCH, OTHER = "/login?user", "/search?q", "10.0.0.6"
PROOF = {"kind": "evidence_file", "ref": "evidence/sqli.txt", "marker": "uid=0(root)"}
NOTHING = "the reply holds nothing of another user"


def _lead_of(si: str) -> str | None:
    slug = TR.split(si)[1]
    return slug and TR.lead_id(slug)


def _signal(at: str) -> dict:
    """The lead a session records at `at`; only the login's names a topic."""
    return {"kind": "lead.add", "claim": f"the input at {at} is a way in", "saw": f"an odd reply at {at}", "site": at,
            **({"topic": "login"} if at == LOGIN else {})}


def _works(d: Path, *sites: str) -> tuple[Callable, list[dict]]:
    """A script: a host row's session records the leads of `sites` not yet held and plans a next stage;
    with none left, or on a lead's row, a session closes its row clean."""
    def works(call: dict) -> dict:
        si = call["scope_item"]
        with EventStore(d, readonly=True) as s:
            held = {f.get("fix_site") for f in s.state["findings"]}
        if _lead_of(si) or not (left := [at for at in sites if at not in held]):
            return _settled(si)
        return handback("mapped", emit=[_signal(at) for at in left], next_objective="read the admin panel",
                        next_stop_condition="it is read")
    return handler_script(works)


def _settled(si: str) -> dict:
    """The hand-back that closes row `si` clean, its lead shown to be nothing."""
    fid = _lead_of(si)
    return handback("looked", coverage_verdict="clean",
                    emit=[attempt_event(si, fid, "achieved", not_a_finding=NOTHING)] if fid else [])


def _shown(s: EventStore, si: str) -> tuple[str, str]:
    """The state and the verdict the target `si` reads."""
    return next((LC.state(r), r["verdict"]) for r in TR.units(s.state) if r["scope_item"] == si)


def _passes(d: Path, script: Callable, n: int = 1) -> FakeRuntime:
    """`n` passes of a coordinator on `d`, each started session run to its end."""
    rt = FakeRuntime(script)
    c = coordinator(d, rt, DELIV)

    async def passes() -> None:                     # in one loop, as a run has
        for _ in range(n):
            await ticked(c)
    asyncio.run(passes())
    c.close()
    return rt


def test_a_run_works_each_lead_on_its_own_row_and_covers_the_host_once_all_are_closed_through_a_kill_at_any_write(tmp_path):
    """A lead's session has its topic's skill and pages, or those of the host's first stage where it names none.
    A run killed after any write ends the same, with no lead given a second row."""
    d = lab(tmp_path / "live", budgets={"max_concurrent_handlers": 8})
    leads = [f"{SI}#f-001", f"{SI}#f-002"]

    def ended(at: Path) -> None:
        with private(at) as s:
            assert [r["scope_item"] for r in s.state["coverage"]] == [SI, *leads]
            assert Counter(x for e in s.log.events(kinds=("coverage.tracks",)) for x in e["tracks"]) == {
                "f-001": 1, "f-002": 1}
            assert [r["scope_item"] for r in TR.units(s.state)] == [SI] and _shown(s, SI) == ("covered", "clean")
            assert s.verify()
    script, calls = _works(d, LOGIN, SEARCH)
    live = kills(d, tmp_path, lambda: run_to_end(d, script))
    ended(d)
    assert [(x["scope_item"], x["objective"].splitlines()[:2]) for x in calls if _lead_of(x["scope_item"])] == [
        (si, [f"Pursue lead {_lead_of(si)} on {SI}: the input at {at} is a way in", f"Site: {at}"])
        for si, at in zip(leads, (LOGIN, SEARCH), strict=True)]
    assert [(x["skill"], list(x["skill_refs"])) for x in calls if _lead_of(x["scope_item"])] == [
        ("web-auth", ["web-auth/bypass"]), ("web-recon", ["discovery-fingerprinting"])]
    with private(d) as s:
        closed = [e["scope_item"] for e in s.log.events(kinds=("coverage.close",))]
    assert sorted(closed) == [SI, *leads]
    for k in live:
        assert run_to_end(k.dir, _works(k.dir, LOGIN, SEARCH)[0]) == "done", k.after
        ended(k.dir)


async def under_way(c: Coordinator, rt: FakeRuntime, si: str) -> None:
    """Passes of `c` until a session of row `si` runs, which its runtime holds in flight."""
    for _ in range(20):
        if si not in c.running:
            await c.tick()
            await asyncio.sleep(0.02)
    await eventually(lambda: any(x["scope_item"] == si for x in rt.calls))


@pytest.mark.parametrize("first", ["the host's session", "the lead's session"])
def test_a_lead_recorded_while_the_host_rows_session_runs_is_worked_in_the_next_pass_and_both_may_prove_it(tmp_path, first):
    """The first of the two proofs takes the lead's id, the other is an entry point of that finding. Caught: no lead row
    opened while the host row's stage lasted, with a slot free."""
    d = lab(tmp_path)
    seed(d, SI).close()
    lead = f"{SI}#f-001"
    rt = FakeRuntime(handler_script(CLEAN)[0])
    rt.block = {SI: asyncio.Event(), lead: asyncio.Event()}
    c = coordinator(d, rt, DELIV)

    def of(si: str) -> str:
        return next(h["worker_id"] for h in c.store.state["handlers"] if h["scope_item"] == si and h["status"] == "active")

    async def passes() -> None:
        await under_way(c, rt, SI)
        as_worker(c.store, _signal(LOGIN), of(SI))
        await c.tick()
        await eventually(lambda: [x["scope_item"] for x in rt.calls] == [SI, lead])
        for si, name in sorted(((SI, "union"), (lead, "quote")), reverse=first == "the lead's session"):
            said = as_worker(c.store, finding_event(si, name, f"sqli-{name}", fix_site=LOGIN, proof=PROOF), of(si))
            as_worker(c.store, attempt_event(si, "F-001", "achieved", finding=said.split()[1]), of(si))
        for held in rt.block.values():
            held.set()
        for _ in range(3):
            await ticked(c)
    asyncio.run(passes())
    c.close()
    with private(d) as s:
        assert [f["id"] for f in s.state["findings"]] == ["F-001"]
        assert [e["id"] for e in s.state["findings"][0]["entry_points"]] == ["F-001.e1"]
        assert [r["state"] for r in s.state["coverage"]] == ["covered", "covered"] and s.verify()
    assert [x["scope_item"] for x in rt.calls] == [SI, lead]


def test_a_repository_gains_its_surfaces_once_the_stage_its_handler_runs_has_ended(tmp_path):
    """A row with surfaces takes no work of its own, so a surface landed while its handler runs waits for that stage."""
    repo = "/workspace/app"
    d = amend_engagement(new_engagement(tmp_path / "e", "e", "client", mode="auto", cfg=CFG), checklists=[], tracks=False,
                         scope={"in": [{"kind": "repo", "value": repo}]})
    seed(d, repo).close()
    rt = FakeRuntime(handler_script(handback("read the map"), CLEAN)[0])
    rt.block = {repo: asyncio.Event()}
    c = coordinator(d, rt, DELIV)

    async def passes() -> None:
        await under_way(c, rt, repo)
        amend_engagement(d, tracks=True)
        c.store.apply({"kind": "coverage.scouted", "scope_item": repo, "proposed": {"path-handling": "path sinks: 2"}})
        await c.tick()
        assert not TR.track_rows(c.store.state, repo)
        rt.block[repo].set()
        await ticked(c)
        await ticked(c)
        assert [r["track"] for r in TR.track_rows(c.store.state, repo)] == ["path-handling"]
    asyncio.run(passes())
    c.close()


def test_a_host_reads_in_progress_while_a_row_of_its_leads_is_open_even_one_opened_after_its_own_row_closed(tmp_path):
    d = lab(tmp_path)
    with seed(d, SI) as s:
        s.apply({"kind": "coverage.close", "scope_item": SI, "verdict": "clean"})
        assert _shown(s, SI) == ("covered", "clean")
        host_lead(s, SI, LOGIN)
        [lead] = lead_rows(s, SI, "F-001")
        assert _shown(s, SI) == ("in_progress", "not_reached") and row(s, SI)["state"] == "covered"
        assert TR.tally(TR.with_rollup(s.state))["in_progress"] == 1 and len(TR.units(s.state)) == 1
        s.apply(attempt_event(lead, "F-001", "achieved", not_a_finding=NOTHING))
        s.apply({"kind": "coverage.close", "scope_item": lead, "verdict": "clean"})
        assert _shown(s, SI) == ("covered", "clean") and s.verify()


def test_a_lead_its_session_proved_before_it_handed_back_gets_no_row(tmp_path):
    """Caught: a row opened for a claim that is a finding already."""
    d = lab(tmp_path)
    seed(d, SI).close()
    proved = finding_event(SI, "sqli", "sql-injection", fix_site=LOGIN, proof=PROOF)
    script, _calls = handler_script(handback("proved it", emit=[_signal(LOGIN), _signal(SEARCH), proved]), CLEAN)
    _passes(d, script, 2)
    with private(d) as s:
        assert [(f["id"], f["review"]) for f in s.state["findings"]] == [("F-001", "pending"), ("F-002", "lead")]
        assert [r["scope_item"] for r in s.state["coverage"]] == [SI, f"{SI}#f-002"]


def test_a_lead_row_no_session_worked_whose_lead_another_row_proved_closes_with_no_session(tmp_path):
    """Proved by the host row's session, or folded into its finding as a duplicate."""
    d = lab(tmp_path)
    with seed(d, SI) as s:
        for at in (LOGIN, SEARCH, "/export?id"):
            host_lead(s, SI, at)
        [proved, open_, folded] = lead_rows(s, SI, "F-001", "F-002", "F-003")
        spawn(s, SI, worker_id="worker:h1")
        s.apply(finding_event(SI, "sqli", "sql-injection", fix_site=LOGIN, proof=PROOF))
        s.apply(finding_event(SI, "export", "sql-export", fix_site="/export?id", proof=PROOF))
        ret(s, SI)
        s.apply({"kind": "finding.review", "id": "F-003", "verdict": "accept", "duplicate_of": "F-001"})
        assert [f["id"] for f in s.state["findings"]] == ["F-001", "F-002"]
    rt = _passes(d, _works(d)[0])
    with private(d) as s:
        for si, lead in ((proved, "F-001"), (folded, "F-003")):
            done = row(s, si)
            assert (done["state"], done["verdict"]) == ("covered", "clean") and lead in done["note"]
        assert "F-001" in viewed(s, "spawn-brief", folded)
    worked = {x["scope_item"] for x in rt.calls}
    assert open_ in worked and not worked & {proved, folded}


def test_a_lead_folded_back_into_the_finding_its_draft_was_detached_from_is_still_known_by_its_id(tmp_path):
    """The lead's row, the planner's view and the brief still name the finding, and the id is given to no other."""
    with seed(lab(tmp_path), SI) as s:
        s.apply(finding_event(SI, "sqli", "sql-injection", fix_site=LOGIN, proof=PROOF))
        s.apply(finding_event(SI, "search", "sql-injection", fix_site=SEARCH, proof=PROOF))
        s.apply({"kind": "finding.review", "id": "F-001.1", "verdict": "detach"})
        lead = host_lead(s, SI, "/export?id", name="export by number")
        [si] = lead_rows(s, SI, lead)
        assert PV.lead_rows(s.state, SI)[-1].endswith(f"{lead} 'Export by number' at /export?id")
        assert f"{lead} (row, operator) 'Export by number'" in PV.open_facets(s.state, s.map, planner=True)
        s.apply(finding_event(SI, "search", "sql-export", fix_site="/export?id", proof=PROOF))
        assert [f["id"] for f in s.state["findings"]] == ["F-001", lead]
        s.apply({"kind": "finding.review", "id": lead, "verdict": "accept", "duplicate_of": "F-001"})
        assert [f["id"] for f in s.state["findings"]] == ["F-001"]
        assert FC.lead_of(s.state, row(s, si))["id"] == "F-001"
        assert f"{si} [untouched] F-001" in PV.lead_rows(s.state, SI)[-1] and "F-001" in viewed(s, "spawn-brief", si)
        assert host_lead(s, SI, "/import?id") != lead and s.verify()


def test_a_leads_row_closes_on_a_finding_of_another_flaw_that_is_joined_to_the_lead_and_on_no_other(tmp_path):
    """Joined as the finding's facet or by the lead's achieved attempt; the unjoined row's next stage is its
    lead again."""
    d = lab(tmp_path, budgets={"max_concurrent_handlers": 8})
    with seed(d, SI) as s:
        named, tried, neither = rows = lead_rows(s, SI, *(host_lead(s, SI, f"/form{n}", topic="login") for n in range(3)))
        s.apply({"kind": "coverage.close", "scope_item": SI, "verdict": "clean"})
    found = {si: finding_event(si, f"flaw{n}", f"flaw-{n}") for n, si in enumerate(rows)}
    found[named]["facet"] = _lead_of(named)

    def works(call: dict) -> dict:
        si = call["scope_item"]
        with EventStore(d, readonly=True) as s:
            ids = {f.get("root_cause"): f["id"] for f in s.state["findings"]}
        if (mine := ids.get(found[si]["root_cause"])) is None:
            return handback("a flaw", coverage_verdict=None if si == tried else "clean", emit=[found[si]],
                            **({"next_objective": "say what proves the lead", "next_stop_condition": "said"} if si == tried else {}))
        return handback("joined", coverage_verdict="clean", emit=[attempt_event(si, _lead_of(si), "achieved", finding=mine)])
    rt = _passes(d, handler_script(works)[0], 6)
    with private(d) as s:
        assert {si: row(s, si)["state"] for si in rows} == dict.fromkeys(rows, "covered")
        assert [f["id"] for f in s.state["findings"]] == [f"F-00{n}" for n in range(1, 7)] and s.verify()
    again = [(x["objective"].split(" on ")[0], x["skill"], list(x["skill_refs"])) for x in rt.calls if x["scope_item"] == neither]
    assert again == [(f"Pursue lead {_lead_of(neither)}", "web-auth", ["web-auth/bypass"])] * 2
    assert len([x for x in rt.calls if x["scope_item"] == named]) == 1


def test_a_lead_made_from_a_finding_starts_with_that_findings_skill_beside_its_own_topics(tmp_path):
    """Caught: the session that asks what a flaw opens has no page of that flaw's skill."""
    d = lab(tmp_path, budgets={"max_concurrent_handlers": 8, "max_handlers_per_host": 8})
    with seed(d, SI) as s:
        fetch, page, claim = (host_lead(s, SI, f"/{t}?v", topic=t) for t in ("address", "template", "query"))
        lead_rows(s, SI, fetch, page, claim)
        s.apply(finding_event(SI, "fetch", "server-fetches", fix_site="/address?v", proof=PROOF))
        s.apply(finding_event(f"{SI}#{page.lower()}", "eval", "evaluates", fix_site="/other"))
        assert [f["id"] for f in s.state["findings"] if f["review"] == "pending"] == [fetch, "F-004"]
        asked = [s.apply({"kind": "lead.add", "claim": f"what else is there, question {n}", "saw": "read in the ledger",
                          "scope_item": SI, "topic": topic, "source": source, "basis": basis}, actor="planner").split()[1]
                 for n, (topic, source, basis) in enumerate((("service", fetch, []), ("other", "FT-1", ["F-004"]),
                                                             ("service", claim, [])))]
    rt = _passes(d, handler_script(lambda call: _settled(call["scope_item"]))[0], 2)
    with private(d) as s:
        assert "  topic: address" in viewed(s, "spawn-brief", f"{SI}#{fetch.lower()}").splitlines()
    given = {_lead_of(x["scope_item"]): (x["skill"], list(x["skill_refs"])) for x in rt.calls}
    skill, refs = given[asked[0]]
    assert skill == "internal-methodology" and {"web-injection-ssrf", "web-injection-ssrf/schemes-escalation"} <= {*refs}
    assert given[asked[1]] == ("web-injection-ssti", ["web-injection-ssti/detection-oracle"])
    assert given[asked[2]] == ("internal-methodology", ["internal-methodology/recon"])


@pytest.mark.parametrize("type_", ["flag-hunt/lab", "pentest/lab"])
def test_a_lead_on_a_service_or_a_login_opens_on_the_page_of_the_open_port_its_site_names_else_on_its_topics(tmp_path, type_):
    """Caught: the login of a database worked from the web's login page, and a service from no page."""
    d = lab(tmp_path, type_=type_, budgets={"max_concurrent_handlers": 12, "max_handlers_per_host": 12})
    recon, bypass = ("internal-methodology", ["internal-methodology/recon"]), ("web-auth", ["web-auth/bypass"])
    database = ("internal-methodology", ["internal-methodology/databases-mysql-postgres"])
    asked = [("login", f"{SI}:3306", database), ("login", f"{SI}:80", bypass), ("login", "/login?next=3306", bypass),
             ("service", "3306/tcp", database), ("service", "jenkins:8080", ("cicd-methodology", ["cicd-methodology/jenkins"])),
             ("service", f"{SI}:9100", ("internal-methodology", ["internal-methodology/printers"])),
             ("service", f"{SI}:5222", recon), ("service", f"{SI}:6379", recon), ("service", f"{SI}:33060", recon),
             ("service", None, recon), ("role", f"{SI}:5432", ("web-authz", ["web-authz/access-control"]))]
    with seed(d, SI) as s:
        s.apply({"kind": "map.upsert_host", "host": SI, "ports": [
            "80/tcp:http:nginx", "3306/tcp:mysql:MySQL:8.0.32", "5222/tcp:xmpp-client", "5432/tcp:postgresql", "515/tcp:printer",
            "9100/tcp:jetdirect", "8080/tcp:http:Jenkins httpd:2.440", {"port": 6379, "service": "redis", "state": "closed"}]})
        ids = [s.apply({"kind": "lead.add", "scope_item": SI, "topic": topic, "claim": f"the service lets question {n} in",
                        "saw": "an answer it gives to anyone", **({"site": site} if site else {})}, actor="operator").split()[1]
               for n, (topic, site, _) in enumerate(asked)]
        lead_rows(s, SI, *ids)
    rt = _passes(d, handler_script(lambda call: _settled(call["scope_item"]))[0], 2)
    given = {_lead_of(x["scope_item"]): (x["skill"], list(x["skill_refs"])) for x in rt.calls}
    assert [(topic, site, given[i]) for i, (topic, site, _) in zip(ids, asked, strict=True)] == asked


def test_a_lead_a_session_aside_proved_leaves_its_row_nothing_to_begin_and_it_closes(tmp_path):
    """Caught: the row stayed in progress, with no first stage to begin and nothing to end it."""
    d = lab(tmp_path)
    with seed(d, SI) as s:
        host_lead(s, SI, LOGIN)
        [lead] = lead_rows(s, SI, "F-001")
        spawn(s, lead, worker_id="worker:w1", stage="aside", producer="owed", objective="record what was read")
        as_worker(s, finding_event(lead, "sqli", "sql-injection", fix_site=SEARCH), "worker:w1")
        as_worker(s, attempt_event(lead, "F-001", "achieved", finding="F-002"), "worker:w1")
        ret(s, lead)
    rt = _passes(d, _works(d)[0])
    with private(d) as s:
        done = row(s, lead)
        assert (done["state"], done["verdict"]) == ("covered", "clean") and "F-001" in done["note"]
    assert lead not in {x["scope_item"] for x in rt.calls}


def test_the_first_pass_starts_a_hosts_row_and_its_leads_rows_whatever_types_its_map_names_with_no_result(tmp_path):
    """Caught: a stage or a wait ahead of the host row's first stage, or of a lead's."""
    d = lab(tmp_path, mode="supervised", type_="client", budgets={"max_handlers_per_host": 3, "max_concurrent_handlers": 3})
    with seed(d, SI) as s:
        s.apply({"kind": "map.upsert_host", "host": SI, "ports": ["80/tcp:http"], "facts": [EN.fact("invoice", EN.NAMED)]})
        leads = lead_rows(s, SI, *(host_lead(s, SI, at) for at in (LOGIN, SEARCH)))
        assert all("invoice: named" in spawn_brief(*s.snapshot(), si) for si in (SI, *leads))
    rt = FakeRuntime(_works(d)[0])
    c = coordinator(d, rt, DELIV)
    asyncio.run(ticked(c))
    c.close()
    assert {(x["scope_item"], x["set_aside"]) for x in rt.calls} == {(si, None) for si in (SI, *leads)}
    with private(d) as s:
        assert [e["producer"] for e in s.log.events(0, ("handler.spawn",)) if e["scope_item"] == SI] == ["first"]


RULING = {"id": "F-001", "why": "absent", "reason": "the form was removed in the last deploy"}


@pytest.mark.security
@pytest.mark.parametrize("ruled", ["before its first session", "after a session", "after a verdict the open lead kept",
                                   "under its session, which then states a verdict"])
def test_r4_a_row_whose_lead_is_ruled_out_closes_as_unfinished_work_never_clean_and_no_operator_is_asked(tmp_path, ruled):
    """R4: no session of the lead's row starts after the ruling; the row closes `exhausted_transient` whatever
    its session stated, and the host takes that verdict."""
    d = lab(tmp_path)
    with seed(d, SI) as s:
        spawn(s, SI, worker_id="worker:h1")
        host_lead(s, SI, LOGIN, "worker:h1")
        ret(s, SI)
        [lead] = lead_rows(s, SI, "F-001")
        ruling = {"kind": "facet.rule", "scope_item": lead, "rule_out": [RULING]}
        if ruled != "before its first session":
            spawn(s, lead, worker_id="worker:w1")
        if ruled.startswith("under"):
            s.apply(ruling, actor="planner")
        if ruled != "before its first session":
            ret(s, lead, **({"coverage_verdict": "clean", "work_calls": 3} if "verdict" in ruled else {}))
        if not ruled.startswith("under"):
            s.apply(ruling, actor="planner")
    script, calls = _works(d)
    assert run_to_end(d, script, wait_for_operator=False) == "done"
    assert {x["scope_item"] for x in calls} == {SI}
    with private(d) as s:
        assert {r["scope_item"]: r["verdict"] for r in s.state["coverage"]} == {SI: "clean", lead: "exhausted_transient"}
        assert _shown(s, SI) == ("covered", "exhausted_transient") and s.verify()


@pytest.mark.security
def test_r4_a_hosts_own_row_whose_steps_are_all_ruled_out_stays_open_until_the_operator_closes_it(tmp_path):
    """R4: the session's `clean` is not carried on the ruling: the unattended run pauses until the operator's
    `/close`."""
    d = amend_engagement(lab(tmp_path), checklists=["internal-methodology"])

    def rules_then_clean(call: dict) -> dict:
        with EventStore(d) as s:
            if step := [f["id"] for f in row(s, SI)["facets"] if f.get("state") != FC.RULED_OUT]:
                s.apply({"kind": "facet.rule", "scope_item": SI, "rule_out": [
                    {"id": fid, "why": "absent", "reason": "the host is no cloud's"} for fid in step]}, actor="planner")
        return CLEAN
    assert run_to_end(d, handler_script(rules_then_clean)[0], wait_for_operator=False) == "paused"
    with private(d) as s:
        assert _shown(s, SI) == ("in_progress", "not_reached")
    on_row(d, "close", verdict="clean", reason="no cloud there")
    with private(d) as s:
        assert _shown(s, SI) == ("covered", "clean") and s.verify()


def test_a_lead_row_at_its_attempt_ceiling_waits_for_the_operator_while_its_host_row_and_the_other_leads_go_on(tmp_path):
    """Each row counts its own attempts."""
    d = lab(tmp_path, budgets={"max_concurrent_handlers": 8}, limits={"per_target_attempt_cap": 2, "per_facet_attempt_cap": 2})
    with seed(d, SI) as s:
        for at in (LOGIN, SEARCH):
            host_lead(s, SI, at)
        spent, other = f"{SI}#f-001", f"{SI}#f-002"

    def works(call: dict) -> dict:
        si = call["scope_item"]
        if si != spent:
            return _settled(si)
        return handback("no way yet", next_objective="try it again", next_stop_condition="it is in", emit=[
            attempt_event(si, f"way {n} {call['worker_id']}", "failed") for n in range(2)])
    run_to_end(d, handler_script(works)[0], wait_for_operator=False)
    with private(d) as s:
        assert {r["scope_item"]: LC.done(r) for r in s.state["coverage"]} == {SI: True, spent: False, other: True}
        assert LC.row_held(s.state, row(s, spent)) is not None and AT.used(s.state, SI) == 0


def test_a_steer_of_a_host_reaches_the_session_of_each_of_its_rows_once_and_one_of_a_leads_row_that_row_alone(tmp_path):
    d = lab(tmp_path)
    with seed(d, SI) as s:
        host_lead(s, SI, LOGIN)
        [lead] = lead_rows(s, SI, "F-001")
        spawn(s, SI, worker_id="worker:h1")
        spawn(s, lead, worker_id="worker:w1")
    c = coordinator(d, FakeRuntime(handler_script(CLEAN)[0]))
    reads = {si: result_reads(c, si) for si in (SI, lead)}
    on_row(d, "steer", SI, text="leave the login form alone at noon")
    on_row(d, "steer", lead, text="try the form with a quote")
    assert len(c.store.log.events(kinds=("steer",))) == 2
    host, own = reads[SI]() or "", reads[lead]() or ""
    assert host.count("leave the login form alone") == own.count("leave the login form alone") == 1
    assert "try the form with a quote" in own and "try the form with a quote" not in host
    assert not any("leave the login form alone" in (read() or "") for read in reads.values())
    c.close()


def test_a_lead_names_a_class_on_a_repository_alone(tmp_path):
    """`for_class` is refused to any session of a host; a surface's session may name another surface of its
    repository."""
    d = lab(tmp_path)
    s = seed(d, SI)
    audited(s)
    [surface] = surfaces(s, "git.example/acme/app", "xml-parser")
    host_lead(s, SI, LOGIN)
    [lead] = lead_rows(s, SI, "F-001")
    knobs(s, max_concurrent_handlers=8)
    claim = {"claim": "the search takes a quote into its query", "saw": "a 500 on a quote in q", "site": SEARCH}
    for wid, si in (("w1", SI), ("w2", lead), ("w3", surface)):
        spawn(s, si, worker_id=f"worker:{wid}")
    tools = {si: text_caller(mcp_over(context_of(d, "handler", wid, store=s, scope_item=si)))
             for wid, si in (("w1", SI), ("w2", lead), ("w3", surface))}
    for si in (SI, lead):
        for word in ("auth-session", "f-001"):
            said = tools[si]("record_lead", for_class=word, topic="query", **claim)
            assert said.startswith("REFUSED") and "omit `for_class`" in said, said
    said = tools[surface]("record_lead", for_class="auth-session", claim=claim["claim"], saw="app/auth.py:12 compares nothing")
    assert not said.startswith("REFUSED"), said
    assert s.state["findings"][-1]["scope_item"] == "git.example/acme/app#auth-session"


def test_two_scope_rows_of_one_host_run_together_up_to_the_hosts_ceiling(tmp_path):
    """An address and a web application on it are one host."""
    s = mk(tmp_path)
    first, second = on_one_host(s)
    host_lead(s, first, LOGIN)
    [lead] = lead_rows(s, first, "F-001")
    knobs(s, max_concurrent_handlers=8, max_handlers_per_host=2)
    spawn(s, first)
    spawn(s, second)
    refused_spawn(s, lead, match="host at max_handlers_per_host=2")
    assert not [x for x in rank(s.state, {}, {})[0] if x["scope_item"] == lead]
    ret(s, second)
    spawn(s, lead)
    assert s.verify()


def _reopened(d: Path) -> list[tuple[str, str]]:
    """(row, reason) of each reopening that a coordinator's reactions and checklist scan record on `d`."""
    with private(d) as s:
        head = s.state["last_seq"]
    c = coordinator(d, FakeRuntime(handler_script(CLEAN)[0]), DELIV)
    c.react()
    CHK.scan(c)
    c.close()
    with private(d) as s:
        return [(e["scope_item"], e["reason"]) for e in s.log.events(head, ("coverage.revisit",))]


def test_what_reopens_a_lead_row_and_what_reopens_its_host_row(tmp_path):
    """A login new to it reopens the host row alone; a met condition reopens the row its dead end is on."""
    d = amend_engagement(lab(tmp_path), checklists=["internal-methodology"])
    with seed(d, SI, OTHER) as s:
        host_lead(s, SI, LOGIN)
        [lead] = lead_rows(s, SI, "F-001")
        spawn(s, lead, worker_id="worker:w1")
        as_worker(s, deadend(lead, unless=["a signing key"], facet="F-001", severity="high"), "worker:w1")
        ret(s, lead)
        s.apply({"kind": "coverage.close", "scope_item": lead, "verdict": "exhausted_transient"})
        s.apply({"kind": "coverage.close", "scope_item": SI, "verdict": "clean"})
        s.apply({"kind": "map.upsert_host", "host": SI, "ports": ["80/tcp:http"]})
        s.apply({"kind": "cred.set", "cred": "loot/late.pw", "type": "password", "found_on": OTHER})
        s.apply(came_of("loot/late.pw", SI))
    assert _reopened(d) == [(SI, "account")]
    with private(d) as s:
        s.apply(finding_event(OTHER, "key", "key-disclosure"))
        s.apply({"kind": "deadend.meet", "deadend": "DE-1", "condition": 1, "finding": "F-002"},
                actor="planner")
        assert row(s, lead)["state"] == "covered"
    assert _reopened(d) == [(lead, "condition")]
    with private(d) as s:
        assert FC.owing(s.state, s.state["findings"][0]) == lead and [x["id"] for x in FC.owed(s.state, lead)] == ["F-001"]


def test_a_cve_proved_on_one_host_reopens_once_the_closed_hosts_that_run_its_product(tmp_path):
    """A row the operator set aside is never reopened, and one whose map no longer holds the product is once it does
    again."""
    cve, runs, aside, left = "CVE-2021-41773", "apache 2.4.49", "10.0.0.7", "10.0.0.8"
    hosts = (SI, OTHER, aside, left)
    d, web = lab(tmp_path, hosts=hosts), {"port": 80, "service": "http", "product": "apache", "version": "2.4.49"}

    def port(s, si: str, state: str) -> None:
        s.apply({"kind": "map.upsert_host", "host": si, "ports": [{**web, "state": state}]}, actor="coordinator")
    with seed(d, *hosts) as s:
        for si in hosts:
            port(s, si, "open")
            fid = product_facet(s, si, runs)
            looked(s, si, [fid], cve_fact(si, cve))
        for si in (OTHER, aside, left):
            s.apply({"kind": "coverage.set", "scope_item": si, "state": "covered", "verdict": "clean"})
        port(s, left, "closed")
        s.apply({"kind": "coverage.set", "scope_item": aside, "state": "deferred", "note": "out of hours"}, actor="operator")
    assert _reopened(d) == []
    with private(d) as s:
        s.apply(attempt_event(SI, cve, "achieved", not_a_finding="a lab milestone"))
    assert _reopened(d) == [(OTHER, "cve")]
    with private(d) as s:
        port(s, left, "open")
    assert _reopened(d) == [(left, "cve")]
    with private(d) as s:
        s.apply({"kind": "coverage.set", "scope_item": OTHER, "state": "covered", "verdict": "clean"})
        s.apply(attempt_event(SI, cve, "achieved", not_a_finding="a lab milestone, again"))
    assert _reopened(d) == []


def test_a_lead_recorded_on_a_range_is_owed_by_the_row_of_the_host_it_names_or_of_the_one_that_holds_its_address(tmp_path):
    net, host, second, late = "10.0.0.0/24", "10.0.0.7", "10.9.0.7", "10.0.0.8"
    with mk(tmp_path) as s:
        seed(s, net, host)
        s.apply({"kind": "map.upsert_host", "host": host, "addresses": [second]}, actor="coordinator")

        def lead(site: str, about: str) -> str:
            return s.apply({"kind": "lead.add", "scope_item": net, "host": about, "claim": f"{site} is a way in", "saw": "an odd reply",
                            "site": site}, actor="operator").split()[1]
        named, held, later = lead("/login", host), lead("/admin", second), lead("/api", late)
        owes = lambda: {f["id"]: FC.owing(s.state, f) for f in s.state["findings"]}
        assert owes() == {named: host, held: host, later: net}
        assert [x["id"] for x in FC.owed(s.state, host)] == [named, held] and [x["id"] for x in FC.owed(s.state, net)] == [later]
        with pytest.raises(Refused, match=f"{named} already records"):
            lead("/login", second)
        other = lead("/login", late)                # another host of the range, at a place of the same name
        seed(s, late)
        [own] = lead_rows(s, host, held)
        seed(s, second)
        assert owes() == {named: host, held: own, later: late, other: late} and [x["id"] for x in FC.owed(s.state, own)] == [held] and s.verify()


def test_a_flaw_of_a_machine_is_one_finding_on_each_of_its_addresses_once_a_record_joins_them(tmp_path):
    first, second = "10.0.0.7", "10.9.0.7"
    with mk(tmp_path) as s:
        seed(s, first, second)
        s.apply(finding_event(first, "before", "shared-key"))
        s.apply(finding_event(second, "apart", "shared-key"))
        s.apply({"kind": "map.upsert_host", "host": first, "addresses": [second]}, actor="coordinator")
        s.apply(finding_event(first, "export", "sqli-export"))
        s.apply(finding_event(second, "again", "sqli-export"))
        assert {k: len(f.get("instances") or ()) for k, f in instanced(s).items()} == {"F-001": 0, "F-002": 0, "F-003": 1} and s.verify()
