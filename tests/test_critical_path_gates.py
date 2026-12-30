"""A gated step on a high or critical vulnerability path (ADR-0039): an unattended denial of a kind left to the
operator becomes a wait, and `gate_request(finding=…)` names only such a lead or finding of its own row."""
import itertools
from typing import get_args

import pytest
from fixtures.content import real_skills
from fixtures.coordinator import (
    SI,
    open_gates,
)
from fixtures.engyaml import engagement
from fixtures.gate_rig import GateRig
from fixtures.ledger_seed import seeded_store, spawn
from fixtures.pod import scripted_exec
from fixtures.profiles import shipped, variant
from fixtures.worker import caller, mcp_over, refused_text, tool_text

from magi.coordinator import policy as P
from magi.mcp.worker import WorkerContext
from magi.state import EventStore
from magi.state.models import GateKind
from magi.state.modes import AUTO_APPROVABLE, MODES, NO_CONTACT, Mode

OTHER = "10.0.0.6"
STEP = "write one marker row into the search table through the injectable sort parameter, then read it back"
PROFILES = shipped()


def _lead(st: EventStore, si: str, severity: str | None, root_cause: str) -> str:
    """A lead the operator imported onto row `si` for flaw `root_cause`, `severity` None for unrated; its id."""
    st.apply({"kind": "finding.lead", "title": f"{root_cause} lead", "scope_item": si, "root_cause": root_cause,
              "lead_from": "labs/v1 F-007", **({"severity": severity} if severity else {})}, actor="operator")
    return st.state["findings"][-1]["id"]


def _caller(st: EventStore, si: str = SI, worker: str = "w1"):
    return caller(mcp_over(WorkerContext(worker, "handler", si, st, scripted_exec(), real_skills())))


# ---------------------------------------------------------------- what the gate pass decides


def _left_to_the_operator(mode: Mode, profile: dict, kind: str, approve, fixtures: str) -> bool:
    """Whether an unattended run denies a gate of `kind` only because nobody answers it: the profile blocks or omits
    the kind (a destructive `auto_log` blocks) and `approve` does not name it."""
    if not MODES[mode].unattended or kind in ("out-of-scope", "budget", "operator", "account-exclusive", "checkpoint"):
        return False
    if kind == "state-change-own":
        if fixtures == "own" and profile.get("state-change") != "deny":
            return False
        kind = "state-change"
    entry = profile.get(kind, "block")
    return entry in ("block", "auto_log" if kind == "destructive" else "block") and not (
        kind in approve and kind in AUTO_APPROVABLE)


@pytest.mark.parametrize("fixtures", ["off", "own"])
@pytest.mark.parametrize("approve", [(), AUTO_APPROVABLE])
def test_the_rule_turns_only_an_unattended_denial_of_a_kind_left_to_the_operator_into_a_wait(approve, fixtures):
    """Never an approval where the gate naming no finding is not approved; a medium finding changes nothing."""
    st = {"findings": [{"id": "F-001", "scope_item": SI, "severity": "critical", "review": "pending"},
                       {"id": "F-002", "scope_item": SI, "severity": "medium", "review": "pending"}]}
    base = PROFILES["lab"]
    kinds = get_args(GateKind)
    variants = {f"lab-all-{p}": variant(base, gate_policy=dict.fromkeys(kinds, p))
                for p in ("auto_log", "block", "deny")}
    profiles = {**PROFILES, **variants, "lab-unset": variant(base, gate_policy={})}
    changed = 0
    for (name, prof), mode, kind in itertools.product(profiles.items(), MODES, kinds):
        eng = engagement(prof.name, mode, roe={"auto_approve": list(approve), "fixtures": fixtures})
        gate = {"handler": SI, "kind": kind, "next_step": "x", "status": "pending"}
        plain = P.open_gate_policy(prof.owner, prof.work.contact, eng, gate, st=st)
        critical = P.open_gate_policy(prof.owner, prof.work.contact, eng, {**gate, "facts": {"finding": "F-001"}}, st=st)
        medium = P.open_gate_policy(prof.owner, prof.work.contact, eng, {**gate, "facts": {"finding": "F-002"}}, st=st)
        policy = {**prof.owner.gate_policy, **(NO_CONTACT if prof.work.contact == "none" else {})}
        kept = _left_to_the_operator(mode, dict(policy), kind, approve, fixtures)
        assert medium == plain, (name, mode, kind)
        assert critical == ("block" if kept else plain), (name, mode, kind)
        assert critical == plain or (plain, critical) == ("deny", "block"), (name, mode, kind)
        changed += critical != plain
    assert changed > 0


# ---------------------------------------------------------------- the worker's request


def test_gate_request_names_only_a_high_or_critical_lead_or_finding_of_its_own_row_and_records_nothing_else(tmp_path):
    """`finding` becomes the gate's fact; a refused one records nothing."""
    st = seeded_store(tmp_path, (SI, OTHER), type_="client", mode="auto")
    spawn(st, SI, worker_id="worker:w1")
    call = _caller(st)
    mine, theirs, medium = (_lead(st, SI, "high", "sqli-search-sort"), _lead(st, OTHER, "critical", "rce-upload"),
                            _lead(st, SI, "medium", "xss-profile"))
    held = len(st.log.events())
    for fid, why in ((theirs, f"is {OTHER}'s"), ("F-999", "names no lead or finding"), (medium, "rated medium")):
        text = refused_text(call("gate_request", kind="state-change", next_step=f"a step for {fid}", finding=fid))
        assert why in text and "nothing recorded" in text, text
    assert open_gates(st, None) == [] and len(st.log.events()) == held
    tool_text(call("gate_request", kind="state-change", next_step=STEP, finding=mine))
    [g] = open_gates(st, None)
    assert (g["handler"], g["kind"], g["next_step"], g["status"], g["facts"]) == (
        SI, "state-change", STEP, "pending", {"finding": mine})


KEY = "evidence/found/key.txt"
ASK_USE = {"kind": "cred-use", "cred": KEY, "next_step": "log in as svc: the key opens the build host"}


@pytest.mark.parametrize("asks", ["naming no finding", "naming a high finding", "naming it after the guard's own gate"])
def test_an_unattended_request_for_a_credentials_use_waits_on_a_high_path_and_is_denied_without_one(tmp_path, asks):
    """Also when the guard's bare gate was pending first and the request completed it; the operator's approval is the
    credential's."""
    rig = GateRig(tmp_path, "auto", type_="client")
    try:
        path = _lead(rig.store, SI, "high", "key-leak")
        call, use = rig.tools(), f"ssh -i {KEY} svc@{SI} id"
        assert not call("record_cred", cred=KEY, type="ssh-key", username="svc", found_on=SI).startswith("REFUSED")
        if asks == "naming it after the guard's own gate":
            assert not rig.runs(call, use) and rig.gates()[0]["facts"] == {"cred": KEY}
        finding = {} if asks == "naming no finding" else {"finding": path}
        assert call("gate_request", **ASK_USE, **finding).startswith("parked: gate recorded")
        rig.passes()
        [g] = rig.gates()
        assert g["facts"] == {"cred": KEY, "reason": ASK_USE["next_step"], **finding}
        assert g["status"] == ("pending" if finding else "denied")
        if finding:
            rig.operator("approve")
        assert rig.runs(call, use) is bool(finding)
    finally:
        rig.close()
