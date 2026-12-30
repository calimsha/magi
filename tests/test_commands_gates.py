"""The registry's gate decisions: a tool approval installs through the host agent and records the outcome, and a
decision names one gate, as a request decided at that gate's opening, which lapses once the opening moved."""
import threading
from pathlib import Path

import pytest
from fixtures import commands as FX
from fixtures import ledger_model as LM
from fixtures.agent import FakeAgent, no_agent_installer
from fixtures.audit import audit_lines
from fixtures.commands import SURFACES, _apply, _cmd, _effects, _invoke, operator_ctx, run_with
from fixtures.coordinator import (
    admitted,
    tool_gate,
    tool_request,
)
from fixtures.engyaml import new_engagement
from fixtures.ledger_seed import journal_of, last_seq, notes_of, seed
from fixtures.paths import BURST, R9, opening, seeded_root
from fixtures.web import command, seed_engagement, signed_in

from magi.commands import REGISTRY
from magi.coordinator import gate_kinds as GK
from magi.pods import provisioning as PV
from magi.runtime.maintenance import AgentError
from magi.state import EventStore
from magi.state import gate_ask as GA
from magi.state import requests as RQ

fakes = FX.fakes  # the shared fixture of fixtures.commands, named here for pytest


# ---------------------------------------------------------------- tool gates: magi-web relays the install
_INSTALLED = {"tool": "grpcurl", "code": 0, "tail": "Done: 1 installed, 0 skipped, 0 failed.\n", "seconds": 12.3,
              "timed_out": False}
_APPROVE = ("/approve 10.0.0.6 only grpcurl", ["approve", "10.0.0.6", "only grpcurl"],
            {"target": "10.0.0.6", "note": "only grpcurl"})


def _read(d: Path, field):
    """`field(state)` on a fresh read of the ledger of `d`."""
    s = EventStore(d)
    try:
        return field(s.state)
    finally:
        s.close()


def _tool_gate_row(d: Path) -> dict:
    return _read(d, lambda st: next(g for g in st["gates"]["open"] if g["handler"] == "10.0.0.6"))


def _relay_via(fakes, client):
    """`client` (a fake host agent) installed as magi-web's agent client."""
    from magi.web import context as web_context
    fakes.setattr(web_context, "AgentClient", client)
    return client


def _outcome(d: Path, installer):
    """The note and resume `relay_install` answers for 10.0.0.6's tool gate with `installer` as the host agent."""
    from magi.coordinator import gate_kinds as GK
    return GK.relay_install(False, _tool_gate_row(d), installer, d)


def _approve_in_background(root: Path, agent: FakeAgent, **sent):
    """Approves 10.0.0.6 from magi-web on a thread and waits until `agent` holds the install; returns the
    thread and the list the response lands in."""
    first: list[dict] = []
    t = threading.Thread(target=lambda: first.append(_cmd(signed_in(root), "approve", target="10.0.0.6",
                                                          **sent)))
    t.start()
    for _ in range(500):
        if agent.calls:
            break
        threading.Event().wait(0.01)
    return t, first


def _requests(d: Path) -> list[RQ.Row]:
    """The requests of the ledger of `d`, oldest first, as their table holds them."""
    with EventStore(d, readonly=True) as s:
        return [r for e in s.log.events(0, ["request"]) if (r := s.projected(RQ.REQUESTS).get(e["seq"])) is not None]


def test_approving_a_tool_gate_from_magi_web_installs_it_through_the_host_agent_then_records_the_outcome(tmp_path, fakes):
    """magi-web installs first, then asks for the decision with its outcome; the host CLI asks for the
    decision alone, and a host `magi run` that acts on it asks the agent itself."""
    for surface in SURFACES:
        root, d = seed_engagement(tmp_path / surface, env=fakes)
        step = tool_gate(d, si="10.0.0.6")
        opened = last_seq(d)
        want = _outcome(d, FakeAgent(install=_INSTALLED))
        assert want.installed and "grpcurl" in want.note
        agent = _relay_via(fakes, FakeAgent(install=_INSTALLED))
        after = last_seq(d)
        ok, msg = _invoke(surface, root, d, "approve", *_APPROVE)
        assert ok, (surface, msg)
        events = _effects(root, d, after)["events"]
        asked = {"kind": "gate.decide", "scope_item": "10.0.0.6", "status": "approved", "next_step": step,
                 "note": "only grpcurl", "choice": "install", **({} if surface == "cli" else {"outcome": want.resume})}
        assert [e["kind"] for e in events] == ["request"], (surface, events)
        assert (events[0]["events"], events[0]["on"]) == ([asked], opened), (surface, events)
        if surface != "cli":                        # the install is done: the admit step writes the approval as asked
            admitted(d)
            events = _effects(root, d, after)["events"]
            assert {k: v for k, v in events[1].items() if v is not None} == {**asked, "actor": "operator"}, surface
            assert (events[2]["outcome"], events[2]["of"]) == ("applied", "request"), surface
        assert agent.calls == ([] if surface == "cli" else [("install_tool", "grpcurl")]), surface
        if surface != "cli":
            assert want.note in msg
        assert [a["outcome"] for a in audit_lines(root, "cmd.approve")] == ["ok"], surface


@pytest.mark.parametrize(("answer", "token"), [
    (AgentError("[Errno 111] Connection refused"), "host agent unavailable: [Errno 111] Connection refused"),
    (AgentError("an install is running", 409), "host agent refused: an install is running"),
    ("no-token", "MAGI_AGENT_TOKEN"),
    ({"tool": "grpcurl", "code": 1, "tail": "provision-tools: sha256 mismatch\n   FAILED\n", "seconds": 3.2,
      "timed_out": False}, "sha256 mismatch"),
    ({"tool": "grpcurl", "code": None, "tail": "curl: (28) Operation timed out\n", "seconds": 1800.4, "timed_out": True},
     "Operation timed out"),
], ids=["unreachable", "refused", "no-token", "non-zero", "timeout"])
def test_a_relayed_install_that_fails_is_recorded_on_the_gate_and_answered_as_incomplete(
        tmp_path, fakes, answer, token):
    """The failure is the decision's outcome and resumes the worker without the tool; the audit line
    records the approval."""
    root, d = seed_engagement(tmp_path)
    tool_gate(d, si="10.0.0.6")
    installer = no_agent_installer(tmp_path) if answer == "no-token" else FakeAgent(install=answer)
    want = _outcome(d, installer)
    assert token in want.note and token in want.resume and not want.installed
    _relay_via(fakes, installer)
    ok, msg = _invoke("api", root, d, "approve", *_APPROVE)
    admitted(d)
    g = _tool_gate_row(d)
    assert not ok and g["status"] == "approved" and g["outcome"] == want.resume, (msg, g)
    assert want.resume in notes_of(d) and want.note in msg and journal_of(d) == []
    assert [a["outcome"] for a in audit_lines(root, "cmd.approve")] == ["ok"]


def test_a_tool_gate_being_approved_refuses_another_decision_until_its_install_ends(tmp_path, fakes):
    """A double submit or a deny during the install is refused: never a second install or a racing decision."""
    root, d = seed_engagement(tmp_path)
    tool_gate(d, si="10.0.0.6")
    hold = threading.Event()
    agent = _relay_via(fakes, FakeAgent(install=_INSTALLED, hold=hold))
    t, first = _approve_in_background(root, agent)
    try:
        assert agent.calls == [("install_tool", "grpcurl")]
        c = signed_in(root)
        for slug in ("approve", "deny"):
            r = command(c, slug, target="10.0.0.6")
            assert r.status_code == 409, r.json()
        assert _tool_gate_row(d)["status"] == "pending"
    finally:
        hold.set()
        t.join(10)
    assert first and first[0]["ok"], first
    admitted(d)
    g = _tool_gate_row(d)
    want = _outcome(d, FakeAgent(install=_INSTALLED))
    assert agent.calls == [("install_tool", "grpcurl")] and (g["status"], g["outcome"]) == ("approved", want.resume)


def test_a_tool_approval_whose_note_the_secret_gate_refuses_is_refused_before_anything_installs(tmp_path, fakes):
    """The decision is recorded after the install, so what the secret gate would refuse in it is refused first."""
    root = tmp_path / "engagements"
    d = new_engagement(root / "clients" / "acme", "acme", "client")
    s = EventStore(d)
    assert s.secret_gated()
    s.close()
    tool_gate(d, si="10.0.0.6")
    agent = _relay_via(fakes, FakeAgent(install=_INSTALLED))
    key = "AKIA" + "IOSFODNN7EXAMPLE"
    r = signed_in(root).post("/api/e/clients/acme/commands/approve", json={"target": "10.0.0.6", "note": f"key {key}"})
    assert r.status_code == 409 and "gate.decide.note" in r.json()["error"], r.json()
    assert agent.calls == [] and _tool_gate_row(d)["status"] == "pending"


def test_magi_web_hands_the_host_agent_only_a_manifest_id(tmp_path, fakes):
    """A gate naming an id outside the manifest, which `tool_request` never opens, is approved without a call."""
    root, d = seed_engagement(tmp_path)
    ev = tool_request("grpcurl", "scan it", si="10.0.0.6")
    step = ev["next_step"].replace("grpcurl", "nikto")
    assert PV.requested(step) == "nikto"
    EventStore(d).apply({**ev, "facts": {"tool": "nikto"}, "next_step": step})
    agent = _relay_via(fakes, FakeAgent(install=_INSTALLED))
    want = _outcome(d, FakeAgent(install=_INSTALLED))
    assert "nikto" in want.note and not want.installed
    ok, msg = _invoke("api", root, d, "approve", *_APPROVE)
    admitted(d)
    g = _tool_gate_row(d)
    assert not ok and agent.calls == [] and g["status"] == "approved"
    assert g["outcome"] == want.resume and want.note in msg


@pytest.mark.parametrize("meanwhile", ["denied", "closed", "asked-again"])
def test_a_tool_approval_whose_gate_moved_during_its_install_lapses_and_its_record_keeps_the_install(
        tmp_path, fakes, meanwhile):
    """The request is decided at the opening it picked: once that no longer leaves the gate pending it lapses
    `superseded`, its record keeps the install's outcome, and nothing of it reaches the gate."""
    root, d = seed_engagement(tmp_path)
    step = tool_gate(d, si="10.0.0.6")
    opened = last_seq(d)
    want = _outcome(d, FakeAgent(install=_INSTALLED))
    hold = threading.Event()
    agent = _relay_via(fakes, FakeAgent(install=_INSTALLED, hold=hold))
    gate = {"row": "10.0.0.6", "step": step}
    model = LM.Log()
    model.record("worker", [{"kind": "gate.open", **gate}])
    t, first = _approve_in_background(root, agent)
    try:
        _apply({"kind": "gate.decide", "scope_item": "10.0.0.6", "status": "denied", "next_step": step})(d)
        model.record("operator", [{"kind": "request", "events": [{"kind": "gate.decide", **gate}]}])
        assert model.settle() == "applied"
        with EventStore(d) as s:
            if meanwhile != "denied":
                s.apply({"kind": "gate.close", "scope_item": "10.0.0.6", "next_step": step})
                assert model.decide([{"kind": "gate.close", **gate}], model.head.at) == []
            if meanwhile == "asked-again":
                s.apply(tool_request(si="10.0.0.6"))
                model.record("worker", [{"kind": "gate.open", **gate}])
    finally:
        hold.set()
        t.join(10)
    model.record("operator", [{"kind": "request", "on": 1, "events": [{"kind": "gate.decide", **gate}]}])
    assert model.settle() == "lapsed"
    admitted(d)
    [r] = _requests(d)
    assert (r.on, r.state, r.why) == (opened, "lapsed", "superseded"), r
    assert [e.get("outcome") for e in r.events if e["kind"] == "gate.decide"] == [want.resume]
    assert first[0]["ok"] and want.note in first[0]["message"] and "recorded" in first[0]["message"], first
    with EventStore(d, readonly=True) as s:
        assert [e["status"] for e in s.log.events(0, ["gate.decide"])] == ["denied"]
        assert [(g["status"], g.get("outcome")) for g in s.state["gates"]["open"] if g["handler"] == "10.0.0.6"] == {
            "denied": [("denied", None)], "closed": [], "asked-again": [("pending", None)]}[meanwhile]
    assert journal_of(d, "operator") == []


def test_magi_web_relays_a_packages_request_to_the_pod_of_its_own_engagement(tmp_path, fakes):
    """The agent gets the engagement's directory as the host sees it."""
    root, d = seed_engagement(tmp_path)
    tool_gate(d, si="10.0.0.6", packages=("flex", "gperf"))
    apt = {"packages": ["flex", "gperf"], "code": 0, "tail": "Setting up gperf (3.1-1) ...\n", "seconds": 21.5,
           "timed_out": False, "unqueued": ""}
    want = _outcome(d, FakeAgent(install=apt))
    agent = _relay_via(fakes, FakeAgent(install=apt))
    ok, msg = _invoke("api", root, d, "approve", *_APPROVE)
    admitted(d)
    g = _tool_gate_row(d)
    assert ok and agent.calls == [("install_packages", str(d), ["flex", "gperf"])], msg
    assert want.installed and g["status"] == "approved" and g["outcome"] == want.resume


# ---------------------------------------------------------------- a decision names one gate

# the first of two gates pending on one target (a question follows it), built by the shared gate asker
_FIRST = {"scope": GA.gate(GK.SCOPE, "10.0.0.6", "fetch the API schema from api.other.example", host="api.other.example"),
          "tool": GA.gate(GK.TOOL, "10.0.0.6", "install grpcurl to call the gRPC reflection API", tool="grpcurl")}
_QUESTION = GK.question_gate("10.0.0.6", "which test account may I log in with?")


def _two_gates(d: Path, first: str) -> tuple[str, str]:
    """Row 10.0.0.6 with `first` (scope or tool) then a question pending, beside the seed's gate on 10.0.0.5;
    their steps."""
    s = seed(d, "10.0.0.6")
    try:
        for ev in (_FIRST[first], _QUESTION):
            s.apply(ev)
    finally:
        s.close()
    return _FIRST[first]["next_step"], _QUESTION["next_step"]


def _statuses(d: Path, si: str) -> dict[str, str]:
    """The status of each open gate of `si`, by its step."""
    return _read(d, lambda st: {g["next_step"]: g["status"] for g in st["gates"]["open"] if g["handler"] == si})


@pytest.mark.security
@pytest.mark.parametrize("first", sorted(_FIRST))
@pytest.mark.parametrize("slug", ["approve", "deny"])
def test_a_decision_names_exactly_one_gate_and_is_decided_at_that_gates_opening(tmp_path, fakes, slug, first):
    """With two gates pending, a decision without a step is refused; with the question's step it decides that
    gate alone, at its opening. A console line cannot carry a step with spaces."""
    status = "approved" if slug == "approve" else "denied"
    note = "go ahead" if slug == "approve" else None        # a question's approval is its answer: it carries text
    decided = {}
    for surface in SURFACES:
        root, d = seed_engagement(tmp_path / surface)
        fakes.setenv("MAGI_ENGAGEMENTS_ROOT", str(root))
        one, question = _two_gates(d, first)
        agent = _relay_via(fakes, FakeAgent(install=_INSTALLED))
        before = _effects(root, d, 0)
        ok, msg = _invoke(surface, root, d, slug, f"/{slug} 10.0.0.6", [slug, "10.0.0.6"], {"target": "10.0.0.6"})
        assert not ok and one in msg and question in msg, (surface, msg)
        assert _effects(root, d, 0) == before and agent.calls == [], surface
        if surface == "console":
            continue
        opened = last_seq(d)                            # the question's opening: the last gate.open
        ok, msg = _invoke(surface, root, d, slug, "", [slug, "10.0.0.6", *([note] if note else []), "--step", question],
                          {"target": "10.0.0.6", "step": question, **({"note": note} if note else {})})
        assert ok, (surface, msg)
        admitted(d)
        assert _statuses(d, "10.0.0.6") == {one: "pending", question: status} and agent.calls == [], surface
        [r] = _requests(d)
        assert r.on == opened and r.state == "applied", (surface, r)
        assert r.events == [{"kind": "gate.decide", "scope_item": "10.0.0.6", "status": status, "next_step": question,
                             **({"note": note} if note else {}),
                             "choice": "answer" if slug == "approve" else "no-answer"}], (surface, r)
        decided[surface] = (msg, _effects(root, d, opened))
    assert decided["cli"] == decided["api"], decided


def test_the_end_of_a_standing_approval_applies_from_the_command_when_no_run_is_live(tmp_path, fakes):
    """With no run live `/deny --opening` applies at once, so the denial binds from its write."""
    d = seeded_root(tmp_path / "engagements")
    at = opening(d, R9, BURST)
    with EventStore(d) as s:
        said = run_with(REGISTRY["deny"], operator_ctx(d, s), target=R9, opening=at, note="too noisy")
        assert said.endswith(": applied"), said
        assert [e["status"] for e in s.log.events(kinds=("gate.decide",), scope_item=R9)] == ["approved", "denied"]
