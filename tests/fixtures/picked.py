"""An engagement that only looks (`roe.depth: recon`) over a client's wildcard, with a picked lead in each state a pick
may stand in. Each lead's host is named after its state; one lead that nobody picked is about `UNPICKED`. The records
are those a run's census, the operator and the scouts make."""
from pathlib import Path

from fixtures.engyaml import amend_engagement, new_engagement
from fixtures.ledger_seed import CLIENTS, as_worker, helper_session, proof_checked, seed

from magi.state import EventStore
from magi.state import gates as GT
from magi.state import lifecycle as LC
from magi.state import picks as PK

SLUG, WILD, UNPICKED = "acme-app-v2", "*.example.com", "other.example.com"
QUESTION = "is the export at /reports meant to be public?"
SEEN = "302 to /login with no session"
CLAIM = "the export page of {} answers anyone"
STATES = (PK.DUE, PK.HELD, PK.ASIDE, PK.REVIEW, PK.BACK, PK.HOLDS, PK.CLEAR, PK.CLIENT, PK.RULED_OUT, PK.LEFT)
LEADS = {state: f"F-{n:03d}" for n, state in enumerate(STATES, 1)}        # each state's lead, by its id


def host_of(state: str) -> str:
    return f"{state}.example.com"


def row_of(state: str) -> str:
    return f"{host_of(state)}#{LEADS[state].lower()}"


def _ended(s: EventStore, state: str) -> None:
    """The scout of `state`'s lead ran, recorded what gives that state and is over."""
    si, fid, worker = row_of(state), LEADS[state], f"worker:{state}"
    helper_session(s, "scout", si, state)
    dead = {"kind": "deadend.add", "objective": "read the export with no session", "failure_signature": SEEN, "target": si,
            "deadend_kind": "structural", "why": "the page asks for a login", "facets": [fid]}
    draft = f"findings/{si}-export.md"
    proof = {"kind": "exec_marker", "ref": "job-1", "marker": f"invoice-{state}", "shows": "reached"}
    if state == PK.CLEAR:
        as_worker(s, dead, worker)
    elif state == PK.CLIENT:
        as_worker(s, {**dead, "unless": [QUESTION], "awaits": CLIENTS, "severity": "medium"}, worker)
    elif state != PK.LEFT:
        as_worker(s, {"kind": "finding.add", "title": f"The export of {host_of(state)} answers anyone", "severity": "medium",
                      "draft": draft, "artifact": draft, "root_cause": "missing-authz-export", "scope_item": si, "facet": fid,
                      "proof": proof}, worker)
        proof_checked(s, draft, proof)
    s.runs.upsert_session(worker_id=state, role="scout", binding="b", session_id="scout-sess", status="done", scope_item=si)
    s.apply({"kind": "coverage.close", "scope_item": si, "state": LC.DEFERRED if state == PK.LEFT else LC.COVERED,
             "verdict": "clean" if state == PK.CLEAR else "exhausted_transient"}, actor="coordinator")
    if state in (PK.BACK, PK.HOLDS):
        s.apply({"kind": "finding.review", "id": s.state["findings"][-1]["id"], "draft": draft,
                 "verdict": "accept" if state == PK.HOLDS else "revise", "note": "name the account that asked"})


def picked_ledger(root: Path) -> Path:
    """`root/client/<SLUG>`, its picks in every state of `STATES`."""
    d = new_engagement(root / "client" / SLUG, SLUG, "client", "supervised")
    amend_engagement(d, checklists=[], scope={"in": [{"kind": "domain", "value": WILD}]}, roe={"depth": "recon"})
    with EventStore(d) as s:
        s.apply({"kind": "setting.set", "key": "roe.depth", "value": "recon"}, actor="operator")
        s.apply({"kind": "scope.add", "section": "in", "entry_kind": "domain", "value": WILD, "source": "engagement.yaml"})
        seed(s, WILD)
        hosts = [*map(host_of, STATES), UNPICKED]
        for host in hosts:
            s.apply({"kind": "inventory.upsert", "asset": host, "cls": "in", "evidence": "a scope.in entry", "live": True})
        for host in hosts:
            s.apply({"kind": "lead.add", "scope_item": WILD, "host": host, "topic": "other", "claim": CLAIM.format(host),
                     "saw": f"a link to /reports in the front page of {host}"}, actor="operator")
        for state in STATES:
            s.apply({"kind": "lead.pick", "lead": LEADS[state]}, actor="operator")
        s.apply(GT.hold_gate(row_of(PK.HELD)), actor="operator")
        s.apply(LC.by_operator(LC.defer_event(row_of(PK.ASIDE), "not this one")), actor="operator")
        s.apply({"kind": "facet.rule", "scope_item": row_of(PK.RULED_OUT),
                 "rule_out": [{"id": LEADS[PK.RULED_OUT], "reason": "the page is a demo"}]}, actor="operator")
        for state in (PK.REVIEW, PK.BACK, PK.HOLDS, PK.CLEAR, PK.CLIENT, PK.LEFT):
            _ended(s, state)
    return d
