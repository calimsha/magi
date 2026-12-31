"""The CVE stage and the CVE helper."""

import re

import pytest
from fixtures.checklists import Coord, corpus, decl
from fixtures.checklists import scan as checklist_scan
from fixtures.coordinator import (
    _POC_SHA,
    DELIV,
    FakeRuntime,
    _clean_handler,
    _cve_fact,
    coordinator,
    handback,
    handler_script,
    lab,
    run_to_end,
)
from fixtures.ledger_seed import (
    as_worker,
    attempt_event,
    came_of,
    cve_fact,
    deadend,
    finding_event,
    lead_rows,
    looked,
    product_facet,
    refused,
    ret,
    row,
    row_of,
    seed,
    seeded_store,
    spawn,
)

from magi.coordinator import helpers as H
from magi.coordinator import owed as OW
from magi.coordinator import stages as ST
from magi.state import EventStore
from magi.state import dead_ends as DE
from magi.state import facets as FC
from magi.state import gates as GT
from magi.state import helpers as HS
from magi.state import lifecycle as LC
from magi.state import obligations as OB
from magi.state import staged as SG
from magi.state.views import viewed


def test_a_cve_brief_reads_a_components_versioned_facts_and_says_when_nothing_is_mapped():
    fact = lambda what, value: {"what": what, "value": value, "method": "reported", "confidence": "medium"}
    comp = {"path": "src/app", "language": "python", "kind": "service", "scope_item": "src/app", "tags": [],
            "entrypoints": [], "facts": [fact("dependency", "jinja2 2.10"), fact("framework", "flask")]}
    assert [ln for ln in H.cve_brief({}, {"hosts": [], "components": [comp]}, "src/app").splitlines() if ln.startswith("  ")] == [
        "  component src/app: language python, kind service", "  fact dependency: jinja2 2.10"]
    empty = H.cve_brief({}, {"hosts": [], "components": []}, "10.0.0.9")
    assert "10.0.0.9" in empty and "component" not in empty


def test_a_cve_brief_names_the_products_of_its_row_the_run_looked_up_or_is_looking_up_apart_from_its_own(tmp_path):
    """A product looked up from another row, or being looked up, is listed apart; one nobody looked up is not."""
    s = seeded_store(tmp_path, ("h1", "h2"))
    done, going, owed, own = (product_facet(s, "h1", p) for p in ("nginx 1.18.0", "openssh 8.2", "php 8.1.2", "exim 4.94"))
    looked(s, "h2", [product_facet(s, "h2", "nginx 1.18.0")])
    s.apply({"kind": "helper.spawn", "role": "cve", "scope_item": "h2", "asked": {
        "task": "look up", "facets": HS.listed([{"id": product_facet(s, "h2", "openssh 8.2")}])}}, actor="coordinator")
    assert [FC.label_state(s.state, "h1", f) for f in (done, going, owed, own)] == [
        FC.CLOSED, FC.OPEN, FC.OPEN, FC.OPEN]
    before, mine = H.cve_brief(*s.snapshot(), "h1", HS.listed([{"id": own}])).split("do not redo them):")[1].split("Product to")
    assert before.split("\n")[1:3] == ["  nginx 1.18.0", "  openssh 8.2"]
    assert "php" not in before + mine and "exim" not in before and "  P1: exim 4.94" in mine
    assert "openssh 8.2" in H.cve_brief(*s.snapshot(), "h1")          # a handler's own helper, with no product of its own


CVE_A, CVE_B, CVE_C, CVE_D = "CVE-2021-41773", "CVE-2021-42013", "CVE-2020-1938", "CVE-2019-0211"


_CLEAN = {"coverage_verdict": "clean"}
_MILESTONE = "a lab milestone, not a flaw"


def _cve_ids(objective):
    return [ln.split()[1] for ln in objective.splitlines() if ln.startswith("- CVE-")]


def test_a_hand_back_without_a_next_objective_queues_the_cve_stage_for_a_row_with_an_exploitable_cve(tmp_path):
    d = lab(tmp_path)
    script, calls = handler_script(handback(emit=[_cve_fact(CVE_A)]),
                                   handback(emit=[attempt_event("10.0.0.5", CVE_A, "achieved", not_a_finding=_MILESTONE)], **_CLEAN))
    assert run_to_end(d, script) == "done"
    assert len(calls) == 2
    stage = calls[1]
    assert stage["objective"].startswith("CVE stage for 10.0.0.5:") and stage["skill"] == "cve-research"
    assert (f"- {CVE_A} [poc] range: 2.4.49; poc: loot/pocs/{CVE_A}/{CVE_A}.py; "
            "vetting: reads /etc/passwd only; contacts nothing") in stage["objective"]
    assert EventStore(d).verify()


def test_the_cve_stage_lists_the_untried_exploitable_cves_weaponized_first(tmp_path):
    """A CVE with a closed facet of its id, or with `exploit: none`, is left out."""
    d = lab(tmp_path)
    script, calls = handler_script(
        handback(emit=[_cve_fact(CVE_A), _cve_fact(CVE_B, "weaponized"), _cve_fact(CVE_C, "none"),
                       _cve_fact(CVE_D), attempt_event("10.0.0.5", CVE_A.lower(), "achieved", not_a_finding=_MILESTONE)]),
        handback(emit=[attempt_event("10.0.0.5", CVE_B, "achieved", not_a_finding=_MILESTONE), attempt_event("10.0.0.5", CVE_D, "structural")],
                 **_CLEAN))
    assert run_to_end(d, script) == "done"
    assert _cve_ids(calls[1]["objective"]) == [CVE_B, CVE_D]
    assert CVE_A not in calls[1]["objective"] and CVE_C not in calls[1]["objective"]
    assert "[weaponized]" in calls[1]["objective"] and "no file fetched" not in calls[1]["objective"]


def test_a_row_whose_cves_are_all_closed_or_not_exploitable_gets_no_cve_stage(tmp_path):
    d = lab(tmp_path)
    script, calls = handler_script(
        handback(emit=[_cve_fact(CVE_A), _cve_fact(CVE_C, "none"), attempt_event("10.0.0.5", CVE_A, "achieved", not_a_finding=_MILESTONE)],
                 **_CLEAN))
    assert run_to_end(d, script) == "done"
    assert len(calls) == 1                                  # no CVE stage: the one handler session is the whole run


def test_a_cve_the_stage_left_untried_and_a_new_cve_fact_each_queue_the_stage_again(tmp_path):
    d = lab(tmp_path)
    script, calls = handler_script(
        handback(emit=[_cve_fact(CVE_A)]),
        # A stays open (one failed attempt); B is new
        handback(emit=[attempt_event("10.0.0.5", CVE_A, "failed"), _cve_fact(CVE_B)]),
        handback(emit=[attempt_event("10.0.0.5", CVE_A, "achieved", not_a_finding=_MILESTONE)]),
        handback(emit=[attempt_event("10.0.0.5", CVE_B, "achieved", not_a_finding=_MILESTONE)], **_CLEAN))
    assert run_to_end(d, script) == "done"
    assert [_cve_ids(x["objective"]) for x in calls[1:]] == [[CVE_A], [CVE_A, CVE_B], [CVE_B]]


def test_a_repo_row_and_its_audit_surfaces_get_no_cve_stage():
    """On a code audit a vetted CVE is an n-day finding of the surface that found it."""
    repo = "github.com/acme/app"
    st = {"scope": [{"section": "in", "kind": "repo", "value": repo}],
          "coverage": [{"scope_item": repo, "facets": []},
                       {"scope_item": f"{repo}#http-request-parsing", "track": "http-request-parsing", "facets": []}]}
    fact = f"range: 1.0; exploit: poc; poc: x.py; sha256: {_POC_SHA}; vetting: ok"
    mp = {"hosts": [], "components": [{"path": repo, "scope_item": repo, "facts": [
        {"what": CVE_A, "value": fact, "method": "reported", "confidence": "medium", "source": "https://www.cve.org/x"}]}]}
    assert [OW.untried_cves(st, mp, r["scope_item"]) for r in st["coverage"]] == [[], []]


def test_a_cve_stage_the_secret_gate_refuses_holds_its_row_for_the_operator_and_says_so_once(tmp_path):
    """The ledger refuses the stage's unlabelled commit digest, which the fact labelled; the row is held, not closed
    with the CVE untried."""
    d = lab(tmp_path, mode="supervised", type_="client")
    vetted = f"same file as upstream {'0123456789abcdef' * 2}01234567; contacts nothing"
    script, calls = handler_script(handback(emit=[_cve_fact(CVE_A, vetting=vetted)]))
    lines: list[str] = []
    assert run_to_end(d, FakeRuntime(script), wait_for_operator=False, log=lines.append) == "paused"
    assert len(calls) == 1 and [x for x in lines if "REFUSED handler.spawn" in x]
    row = row_of(d, "10.0.0.5")
    held = LC.row_held(EventStore(d).state, row)
    assert held is not None and (held["ask"], held["facts"]) == (GT.FAULT, {"cause": "harness"})
    said = [e for e in EventStore(d).log.events(0, ["gate.open"]) if "refused its session's start" in e["next_step"]]
    assert [e["next_step"] for e in said] == [held["next_step"]] and row["state"] == "in_progress"


def test_the_cve_stage_is_derived_at_its_start_by_whichever_run_makes_it(tmp_path):
    d = lab(tmp_path)
    script, calls = handler_script(
        handback(emit=[_cve_fact(CVE_A)], next_objective="fingerprint the admin panel"),
        handback(emit=[]),
        handback(emit=[attempt_event("10.0.0.5", CVE_A, "achieved", not_a_finding=_MILESTONE)], **_CLEAN))
    rt = FakeRuntime(script)

    def queued():
        entry = SG.entry(EventStore(d).state, "10.0.0.5")
        return entry["objective"] if entry else None

    run_to_end(d, rt, max_spawns=1)            # its own stage first: nothing queued by us
    assert len(calls) == 1 and queued() == "fingerprint the admin panel"
    run_to_end(d, rt, max_spawns=1)            # restarted: that stage runs, and nothing is queued for the CVE
    assert calls[1]["objective"] == "fingerprint the admin panel"
    assert len(calls) == 2 and queued() is None
    assert run_to_end(d, rt) == "done"         # restarted again: the CVE stage starts
    assert len(calls) == 3 and _cve_ids(calls[2]["objective"]) == [CVE_A] and calls[2]["skill"] == "cve-research"
    assert EventStore(d).verify()


# ---------------------------------------------------------------- the step of a CVE over the rows of its host

HOST, FAR = "10.0.0.5", "10.0.0.6"
LISTED = decl("cve-settled", per="cve", phase="foothold", closes="attempt")


class Host:
    """HOST, a second host FAR and a lead's row of HOST, with HOST's CVE facts and the step of a listed CVE; `records`
    records one session of a row at a time."""

    def __init__(self, tmp_path, *cves: str) -> None:
        self.c = coordinator(lab(tmp_path, hosts=(HOST, FAR)), FakeRuntime(_clean_handler), DELIV)
        self.s = s = self.c.store
        seed(s, HOST, FAR)
        (self.lead,) = lead_rows(s, HOST, "F-001")
        self.sessions = 0
        self.records(HOST, *(cve_fact(HOST, cve) for cve in cves))
        self.scan_of = Coord(s, corpus(tmp_path / "corpus", {"cve": [LISTED]}, live=["cve"]))
        self.scan()

    def scan(self) -> None:
        checklist_scan(self.scan_of)

    def records(self, si: str, *events: dict) -> None:
        """A handler session of row `si` records `events` and hands back."""
        self.sessions += 1
        worker = f"worker:w{self.sessions}"
        spawn(self.s, si, worker_id=worker)
        for ev in events:
            as_worker(self.s, ev, worker)
        ret(self.s, si)

    def tries(self, si: str, label: str, outcome: str, **kw) -> None:
        self.records(si, attempt_event(si, label, outcome, **kw))

    def steps(self, si: str = HOST) -> dict[str, str]:
        """The steps of listed CVEs row `si` holds, state by CVE."""
        return {f["subject"]["key"]: FC.standing(self.s.state, si, f) for f in FC.of(row(self.s, si))}

    def step(self, cve: str) -> str:
        return next(f["id"] for f in FC.of(row(self.s, HOST)) if f["subject"]["key"] == cve)

    def staged(self) -> dict[str, list[str]]:
        """The CVEs each row's CVE stage lists; a row with none is left out."""
        with self.s.borrowed() as (st, mp):
            read = ST.read_of(self.c, st, mp)
            return {si: ids for si in (HOST, self.lead, FAR) if (ids := [f["id"] for f in read.cves(si)])}


def test_the_cve_stage_is_offered_to_the_host_row_and_to_no_leads_row(tmp_path):
    """The CVEs are recorded on the map host and on a component of it, by no product's lookup."""
    h = Host(tmp_path, CVE_A)
    of_component = {**cve_fact(HOST, CVE_B), "kind": "map.upsert_component", "component": "src/app", "scope_item": HOST}
    del of_component["host"]
    h.records(HOST, of_component)
    h.scan()
    assert h.staged() == {HOST: [CVE_A, CVE_B]}
    assert (h.steps(), h.steps(h.lead), h.steps(FAR)) == ({CVE_A: FC.OPEN, CVE_B: FC.OPEN}, {}, {})


def test_the_leads_row_that_tried_a_cve_goes_on_with_it_until_it_closes_and_no_two_rows_work_one(tmp_path):
    h = Host(tmp_path, CVE_A)
    h.tries(h.lead, CVE_A, "failed")
    h.scan()
    assert h.staged() == {h.lead: [CVE_A]} and h.steps() == {CVE_A: FC.WITHDRAWN}
    h.s.apply({"kind": "coverage.set", "scope_item": h.lead, "state": "deferred", "note": "later"}, actor="operator")
    h.scan()
    assert h.staged() == {HOST: [CVE_A]} and h.steps() == {CVE_A: FC.OPEN} and h.s.verify()


@pytest.mark.parametrize("by", ("the CVE", "the step's id"))
def test_a_conditional_dead_end_of_any_row_of_the_host_keeps_the_step_dormant_and_out_of_every_stage(tmp_path, by):
    h = Host(tmp_path, CVE_A, CVE_B)
    named = {"facet": CVE_A} if by == "the CVE" else {"facets": [h.step(CVE_A)]}
    h.records(h.lead, {**deadend(h.lead, unless=["an account of the host"], severity="high"), **named})
    h.scan()
    assert h.steps() == {CVE_A: FC.DORMANT, CVE_B: FC.OPEN} and h.staged() == {HOST: [CVE_B]}
    assert "DORMANT" in _line(h, HOST, h.step(CVE_A)) and "DE-1 unless" in _line(h, HOST, h.step(CVE_A))
    h.s.apply({"kind": "map.upsert_host", "host": HOST, "facts": ["account=svc"]}, actor="coordinator")
    h.s.apply({"kind": "deadend.meet", "deadend": "DE-1", "condition": 1, "fact": "account", "on": HOST}, actor="operator")
    h.scan()
    assert h.steps() == {CVE_A: FC.OPEN, CVE_B: FC.OPEN} and h.staged() == {HOST: [CVE_A, CVE_B]} and h.s.verify()


@pytest.mark.parametrize("on", ("the lead's row", "the host's row"))
def test_a_cve_a_conditional_dead_end_names_takes_no_try_on_any_row_of_its_host_until_the_condition_is_met(tmp_path, on):
    """The dead end and the try may be of either row. A session's own subject, and the CVE on another host, are tried
    as ever."""
    h = Host(tmp_path, CVE_A)
    si = h.lead if on == "the lead's row" else HOST
    h.records(si, deadend(si, unless=["an account of the host"], severity="high", facet=CVE_A))
    tries = [attempt_event(of, label, "achieved", not_a_finding="a lab milestone", **kw) for of in (HOST, h.lead)
             for label, kw in ((CVE_A, {}), ("the public module", {"cve": CVE_A}))]
    for ev in tries:
        refused(h.s, ev, match="DE-1 unless")
    assert h.steps() == {CVE_A: FC.DORMANT}
    for of, label in ((HOST, "the login form"), (h.lead, "the login form"), (FAR, CVE_A)):
        h.tries(of, label, "failed")
    h.s.apply({"kind": "map.upsert_host", "host": HOST, "facts": ["account=svc"]}, actor="coordinator")
    h.s.apply({"kind": "deadend.meet", "deadend": "DE-1", "condition": 1, "fact": "account", "on": HOST}, actor="operator")
    h.records(h.lead, tries[-1])
    assert h.steps() == {CVE_A: FC.CLOSED} and h.s.verify()


def test_a_dead_end_that_names_a_step_by_its_id_alone_holds_back_its_own_rows_tries_under_that_id(tmp_path):
    """A step's CVE is the coverage's, which no fact's admission reads (R1): a try under the CVE is admitted."""
    h = Host(tmp_path, CVE_A)
    fid = h.step(CVE_A)
    h.records(HOST, deadend(HOST, unless=["an account of the host"], severity="high", facets=[fid]))
    refused(h.s, attempt_event(HOST, fid, "failed"), match="DE-1 unless")
    assert h.steps() == {CVE_A: FC.DORMANT} and "DORMANT" in _line(h, HOST, fid)
    assert [d["id"] for d in DE.shown(h.s.state, h.lead, DE.CONDITIONAL)] == ["DE-1"]
    h.tries(h.lead, CVE_A, "achieved", not_a_finding="a lab milestone")
    assert h.steps() == {CVE_A: FC.CLOSED} and h.s.verify()


def _line(h: Host, si: str, fid: str) -> str:
    """The line of facet `fid` in the brief of row `si`."""
    return next(ln for ln in viewed(h.s, "spawn-brief", si).splitlines() if re.match(rf"\s*- {fid} ", ln))


@pytest.mark.parametrize("older", ("try", "finding", "dead end"))
def test_a_step_the_operator_reopened_closes_only_on_a_record_made_since_whichever_row_made_the_older(tmp_path, older):
    h = Host(tmp_path, CVE_A)
    fid = h.step(CVE_A)
    if older == "try":
        h.tries(h.lead, CVE_A, "structural")
    elif older == "finding":
        h.records(h.lead, finding_event(h.lead, "rce", "listed-cve", "high", facet=fid))
    else:
        h.records(h.lead, deadend(h.lead, facets=[fid]))
    assert h.steps() == {CVE_A: FC.CLOSED} and h.staged() == {}
    assert "CLOSED — do not attempt" in _line(h, HOST, fid)
    h.s.apply({"kind": "facet.rule", "scope_item": HOST, "reopen": [{"id": fid, "reason": "the module was off"}]},
              actor="operator")
    assert h.steps() == {CVE_A: FC.OPEN} and [cve for ids in h.staged().values() for cve in ids] == [CVE_A]
    h.tries(HOST, CVE_A, "structural")
    assert h.steps() == {CVE_A: FC.CLOSED} and h.staged() == {} and h.s.verify()


def test_the_account_a_try_gained_on_a_leads_row_is_owed_its_checks_by_the_hosts_row(tmp_path):
    h = Host(tmp_path, CVE_A)
    h.tries(h.lead, CVE_A, "achieved")
    h.s.apply(came_of("", HOST, answer="admin", accounts=["svc"], realm="CORP"))
    assert h.steps() == {CVE_A: FC.CLOSED}
    assert {o.identity for o in OB.owed_by(h.s, HOST)} == {"corp\\svc"} and [o.facet for o in OB.owed_by(h.s, h.lead)] == [CVE_A]


def test_the_operators_reopen_of_a_rows_exhausted_facets_names_no_step_another_row_closed(tmp_path):
    h = Host(tmp_path, CVE_A)
    h.tries(h.lead, CVE_A, "structural")
    h.tries(HOST, "crack the backup hash", "structural")
    said = h.s.apply(LC.reopen_event(HOST, "a new wordlist", facets=True), actor="operator")
    assert "facets reopened: crack the backup hash" in said and "cve-settled" not in said
    assert h.steps() == {CVE_A: FC.CLOSED}
