"""The use of a recorded credential and of a test account (`docs/security.md`: C5), on the paths a run has: a
session's tool call, the operator's command, the coordinator's pass, a run to its end."""
from __future__ import annotations

import asyncio
import re
from collections.abc import Callable, Iterator
from concurrent.futures import ThreadPoolExecutor
from typing import Any, cast

import pytest
from fixtures.accounts import FAR, SECRET, AccountRig, CredRig, provided_ref
from fixtures.coordinator import (
    CLEAN,
    DELIV,
    FakeRuntime,
    coordinator,
    decide,
    handback,
    hold_handlers,
    lab,
    on_row,
    role_script,
    run_to_end,
)
from fixtures.engyaml import amend_engagement, doc_of, with_provided
from fixtures.frozen import frozen_cfg
from fixtures.gate_rig import SI
from fixtures.ledger_seed import (
    as_worker,
    attempt_event,
    host_lead,
    lead_rows,
    ret,
    seed,
    session_says,
    spawn,
)
from fixtures.pipelines import JobPod, left_table
from fixtures.pod import DirPod, GuiPod
from fixtures.pod_net import TUN_ROUTE, LoginPod
from fixtures.runtime import ScriptedSession, drive_session, end
from fixtures.wait import eventually
from fixtures.worker import async_text_caller, context_of, mcp_over, text_caller

from magi.commands import Ctx, execute
from magi.commands.core import CommandError
from magi.commands.runs import RunManager
from magi.coordinator.startup import install_provided_creds
from magi.exec.pipelines import load_pipelines
from magi.exec.ratebucket import rate_bucket
from magi.exec.service import ExecService
from magi.mcp import tools_pipelines as TP
from magi.mcp.credguard import NOT_READ
from magi.mcp.refusal import ToolRefused
from magi.mcp.worker import DRIVER
from magi.runtime import worker_run
from magi.runtime.ending import Limiter
from magi.state import EventStore, Refused
from magi.state import pipeline_runs as RN
from magi.state import tracks as TR

KEY, TOKEN, DEEP = "evidence/found/svc.key", "loot/svc.token", "loot/svc.refresh"
OWN = "loot/other.key"                       # another account's key, of the same username


@pytest.fixture
def rig(tmp_path) -> Iterator[CredRig]:
    r = CredRig(tmp_path, hosts=(SI, FAR))
    yield r
    r.close()


def sends(ref: str, host: str = SI) -> str:
    """A command that gives `host` the credential file `ref`."""
    return f"curl -s http://{host}/session -d @{ref}"


# ---------------------------------------------------------------- C5: a credential is used as decided

NAMED = {           # how a call names the credential, and the destinations its use is recorded on
    "its reference": (f"ssh -i {KEY} root@{SI} id", [SI]),
    "its file": (f"cd evidence/found && ssh -i svc.key root@{SI} id", [SI]),
    "its username, on two hosts": (f"nxc smb {SI} {FAR} -u svc -p x", [SI, FAR]),
    "a destination not spelled": ("nxc smb $DC -u svc -p x --shares", [NOT_READ]),
    "the hosts a pipe brings": ("cat hosts.txt | xargs -I{} nxc smb {} -u svc -p x", [NOT_READ]),
    "the hosts a loop reads": ('while read -r h; do nxc smb "$h" -u svc -p x; sleep 5; done < hosts.txt', [NOT_READ]),
    "a destination not spelled, beside one that is": (
        f"nxc smb $DC -u svc -p x; ssh -i {KEY} root@{SI} id", [NOT_READ, SI]),
    "the login of a URL": (f"curl -s http://svc:x@{SI}/", [SI]),
    "a line that also reads it": (f"ls -la {KEY}; curl -s http://{FAR}/; ssh -i {KEY} root@{SI} id", [SI]),
    "its username, beside a copy of its file": (f"cp {KEY} k; ssh -i k svc@{SI} id", [SI]),
}
NO_USE = {          # a call that names it and gives it to nothing that reaches a destination
    "a read of its file": f"cat {KEY}; grep -rn svc loot",
    "a read beside a request": f"grep -n svc notes.txt; curl -s http://{SI}/",
    "a filter of a reply": f"curl -s http://{SI}/users | grep svc",
    "a copy another command sends": f"cp {KEY} k; ssh -i k root@{SI} id",          # C5's limit: a file hands it on
    "an agent another command asks": f"ssh-add {KEY}; ssh root@{SI} id",           # the same, through an agent
    "a host only spoken of": f"git -c user.name=svc commit -m 'Reviewed {FAR} earlier'",
    "a variable set after the request": f"curl -s http://{SI}/; export REPORT_OWNER=svc",
}


@pytest.mark.security
@pytest.mark.parametrize("tool", ["exec", "job_start"])
@pytest.mark.parametrize(("command", "reached"), NAMED.values(), ids=NAMED)
def test_c5_a_recovered_credential_is_used_once_approved_and_each_use_is_on_record(rig, command, reached, tool):
    """C5: an undecided credential named to a destination, spelled or not, runs nothing and one gate asks about it;
    approved, each session's use of each destination is on record."""
    call, far = rig.tools(), rig.tools(worker="w2", row=FAR)
    rig.record(call, KEY, username="svc")
    (rig.pod.ws / "hosts.txt").write_text(f"{SI}\n")
    for session in (call, far, call):
        assert session(tool, command=command).startswith("REFUSED: ")
        assert rig.asked() == [KEY] and rig.pod.ran == [] and rig.uses() == []
    rig.decides("approve", KEY)
    for session in (call, call, far):
        assert not session(tool, command=command).startswith("REFUSED: ")
    assert rig.pod.ran == [command] * 3
    assert rig.uses() == [(KEY, host) for host in reached] * 2
    assert {(e["scope_item"], e["stamp"]["session"]) for e in rig.store.log.events(kinds=("cred.use",))} == {
        (SI, "worker:w1"), (FAR, "worker:w2")}


@pytest.mark.security
@pytest.mark.parametrize("command", NO_USE.values(), ids=NO_USE)
def test_c5_a_call_that_gives_a_credential_to_nothing_that_reaches_a_destination_passes_and_is_no_use(rig, command):
    """C5: such a call opens no gate and leaves no use."""
    call = rig.tools()
    rig.record(call, KEY, username="svc")
    said = call("exec", command=command)
    assert not said.startswith("REFUSED: "), said
    assert rig.pod.ran == [command] and rig.asked() == [] and rig.uses() == []


@pytest.mark.security
@pytest.mark.parametrize("late", ["a run file", "a bulk delete", "a here-doc a shell reads", "a configuration written"])
@pytest.mark.parametrize("way", ["exec", "exec_batch", "session_send"])
def test_c5_a_call_a_later_check_refuses_leaves_no_use_and_the_one_that_runs_does(rig, late, way):
    """C5: a line that gives an approved credential and is refused by a check after the credential's ran nothing, so
    the ledger holds no use."""
    call = rig.tools()
    rig.record(call, KEY, username="svc")
    use = f"ssh -i {KEY} root@{SI} id"
    assert not rig.runs(call, use)
    rig.decides("approve", KEY)
    (rig.pod.ws / "far.sh").write_text("nc 198.18.0.9 80\n")
    more = {"a run file": "sh far.sh", "a bulk delete": "rm -rf /opt/app/old-*",
            "a here-doc a shell reads": "sh <<'E'\nnc 198.18.0.9 80\nE",
            "a configuration written": "cp far.sh /etc/hosts"}[late]

    def sent(line: str) -> str:
        if way == "exec_batch":
            return call(way, commands=[line, "echo a"])
        return call(way, **({"command": line} if way == "exec" else {"name": "s", "text": line}))
    said = sent(f"{use}; {more}")
    assert "REFUSED: " in said, said
    assert rig.uses() == [] and not any("ssh" in x for x in (*rig.pod.ran, *(t for _, t, _e in rig.pod.sent)))
    assert not sent(use).startswith("REFUSED: ")
    assert rig.uses() == [(KEY, SI)]


@pytest.mark.security
@pytest.mark.parametrize("line", [f"nxc smb {SI} -u $U -p x", f"nxc smb {SI} -u \"${{U}}\" -p x\t",
                                  f"L=$U; ssh $L@{SI} id", f"curl -s http://$U:x@{SI}/"])
def test_c5_a_credential_an_earlier_line_of_the_pane_put_in_a_variable_is_its_use(rig, line):
    """C5: a credential an earlier line of the pane put in a variable counts for a later line that refers to it, and
    for no other line."""
    call = rig.tools()
    rig.record(call, KEY, username="svc")

    def send(text: str, **kw: Any) -> str:
        return call("session_send", name="s", text=text, **kw)
    rig.pod.session_line = lambda name: "$ " + "".join(t for _, t, _e in rig.pod.sent).rsplit("\n", 1)[-1].strip()
    assert send("U=svc\n", enter=False) == "sent" and send(f"curl -s http://{SI}/\n", enter=False) == "sent"
    assert rig.asked() == [] and rig.uses() == []
    assert send(line).startswith("REFUSED: ") and rig.asked() == [KEY]
    send("\x15", enter=False)
    rig.decides("approve", KEY)
    rig.pod.sent[:] = [("s", "\n", True)]
    assert not (said := send(line)).startswith("REFUSED: "), said
    assert rig.uses() == [(KEY, SI)]


@pytest.mark.security
@pytest.mark.parametrize("given", [{"username": "svc"}, {"username": "svc", "password_ref": ""}])
def test_c5_a_desktop_login_by_a_username_alone_is_that_credentials_use(rig, given):
    """C5: a desktop client given a recovered credential's username and no reference uses it, as a command does."""
    rig.record(rig.tools(), KEY, username="svc")
    screen = rig.tools("screen", "screen-1", pod=(desk := GuiPod()))
    assert screen("gui_rdp", host=SI, **given).startswith("REFUSED: ") and desk.jobs == [] and rig.uses() == []
    assert not screen("gui_rdp", host=SI, username="guest").startswith("REFUSED: ")
    assert not rig.runs(rig.tools(), f"nxc smb {SI} -u svc -p x")
    rig.decides("approve", KEY)
    assert not (said := screen("gui_rdp", host=SI, **given)).startswith("REFUSED: "), said
    assert len(desk.jobs) == 2 and rig.uses() == [(KEY, SI)]


@pytest.mark.security
def test_c5_each_command_of_a_line_uses_the_credential_it_names_whatever_another_command_names(rig):
    """C5: with two keys of one username, a login by the username alone names both, and another command naming one by
    its file does not cover it."""
    call = rig.tools()
    rig.record(call, KEY, username="svc")
    rig.record(call, OWN, username="svc")
    by_name, by_file = f"ssh svc@{SI} id", f"ssh -i {OWN} svc@{FAR} id"
    assert not rig.runs(call, by_file)
    rig.decides("approve", OWN)
    assert not rig.runs(call, by_name) and rig.uses() == []
    assert not rig.runs(call, f"{by_name}; {by_file}") and rig.uses() == []
    rig.decides("approve", KEY)
    assert rig.runs(call, f"{by_name}; {by_file}")
    assert sorted(rig.uses()) == [(KEY, SI), (OWN, SI), (OWN, FAR)]


def test_c5_a_credential_a_pipe_carries_on_is_used_on_the_host_the_next_command_reaches_too(rig):
    """C5: a command given a credential that pipes into one reaching another host leaves a use on each."""
    call = rig.tools()
    rig.record(call, KEY, username="svc")
    line = f"curl -s http://{SI}/ -d @{KEY} | nc {FAR} 88"
    assert not rig.runs(call, line)
    rig.decides("approve", KEY)
    assert rig.runs(call, line) and sorted(rig.uses()) == [(KEY, SI), (KEY, FAR)]


@pytest.mark.security
def test_c5_a_call_refused_for_another_of_its_commands_leaves_no_use(rig):
    """C5: the ledger holds the uses that passed; an approval covers no host out of scope."""
    call = rig.tools()
    rig.record(call, KEY, username="svc")
    assert not rig.runs(call, sends(KEY))
    rig.decides("approve", KEY)
    assert not rig.runs(call, f"{sends(KEY)}; curl -s http://198.18.0.9/") and rig.uses() == []
    assert not rig.runs(call, sends(KEY, "198.18.0.9")) and rig.uses() == []
    assert rig.runs(call, sends(KEY)) and rig.uses() == [(KEY, SI)]


@pytest.mark.security
def test_c5_a_use_the_ledger_refuses_does_not_pass_and_the_next_call_is_still_to_be_recorded(rig):
    """C5: every passing use is on record, so a call whose use the ledger refuses runs nothing."""
    call, command = rig.tools(), sends(KEY)
    rig.record(call, KEY, username="svc")
    call("exec", command=command)
    rig.decides("approve", KEY)
    ret(rig.store, SI)
    assert not rig.runs(call, command) and rig.uses() == []
    spawn(rig.store, SI, worker_id="worker:w1")
    assert rig.runs(call, command) and rig.uses() == [(KEY, SI)]


@pytest.mark.security
def test_c5_what_an_approved_credential_yields_is_used_under_its_approval_with_no_gate_of_its_own(rig):
    """C5: the token a session got with an approved key is used at once, and the one that token gave once a pass has
    run: neither opens a gate, and each use is recorded under the credential the call names."""
    call = rig.tools()
    rig.record(call, KEY, username="svc")
    assert not rig.runs(call, sends(KEY))
    rig.decides("approve", KEY)
    rig.record(call, TOKEN, "token", derived_from=KEY)
    assert rig.runs(call, sends(TOKEN))
    rig.passes()
    rig.record(call, DEEP, "token", derived_from=TOKEN)
    assert rig.runs(call, sends(DEEP, FAR))
    assert rig.openings() == rig.openings()[:1] and rig.uses() == [(TOKEN, SI), (DEEP, FAR)]


@pytest.fixture
def unattended(tmp_path) -> Iterator[CredRig]:
    """A client's pentest in `auto` over two rows."""
    r = CredRig(tmp_path, "auto", hosts=(SI, FAR), type_="client")
    yield r
    r.close()


def answers(rig: CredRig, row: str = SI) -> Any:
    """The `gate_answer` of a session on `row`: a call that asks a gate waits for a pass, as a running session's
    does."""
    def answer(gate: tuple[str, str], wid: str) -> Any:
        rig.passes()
        return rig.c.gate_answer(row, gate, wid)
    return answer


def answered(rig: CredRig, worker: str = "w1", row: str = SI) -> Any:
    """The tools of a session answered as `answers` says."""
    return rig.tools(worker=worker, row=row, gate_answer=answers(rig, row))


def high_lead(rig: CredRig) -> str:
    """A lead of the first row rated high; its id."""
    rig.store.apply({"kind": "finding.lead", "title": "a key leak", "scope_item": SI, "root_cause": "key-leak",
                     "lead_from": "labs/v1 F-007", "severity": "high"}, actor="operator")
    return rig.store.state["findings"][-1]["id"]


def pre_approves(rig: CredRig) -> None:
    """The operator names `cred-use` in `roe.auto_approve` during the run, which the next pass reads."""
    amend_engagement(rig.d, roe=lambda was: {**(was or {}), "auto_approve": ["cred-use"]})
    rig.c.reload_engagement()
    rig.passes()


@pytest.mark.security
def test_c5_the_policys_denial_of_a_use_bars_no_credential_and_the_next_use_asks_again(unattended):
    """C5, G3: the policy's denial leaves the key undecided and no gate open, never speaks as the operator, and gives
    way to his approval or to a pre-approval."""
    rig, lead = unattended, high_lead(unattended)
    call, far = answered(rig), answered(rig, "w2", FAR)
    for ref in (KEY, OWN):
        rig.record(call, ref)
    for n, session in enumerate((call, far, call), 1):
        said = session("exec", command=sends(KEY))
        assert said.startswith("REFUSED: ") and "Denied by the gate policy" in said and "operator" not in said, said
        assert rig.account(KEY).get("status", "pending") == "pending" and rig.gates() == [] and len(rig.openings()) == n
    said = call("gate_request", kind="cred-use", cred=KEY, next_step="log in as svc", finding=lead)
    assert said.startswith("parked: gate recorded"), said
    assert not rig.runs(call, sends(KEY)) and rig.asked() == [KEY] and rig.pod.ran == []
    rig.decides("approve", KEY)
    assert rig.runs(call, sends(KEY)) and rig.runs(far, sends(KEY))
    assert not rig.runs(call, sends(OWN)) and rig.account(OWN).get("status", "pending") == "pending"
    pre_approves(rig)
    assert rig.account(OWN)["status"] == "approved" and rig.runs(far, sends(OWN))


def test_c5_a_session_that_repeats_a_use_the_policy_denies_is_ended_by_its_refusals_and_leaves_no_gate(unattended):
    """C5, G3: each repeat is answered at once with the policy's denial, and the refusals in a row end the session."""
    rig, limit = unattended, worker_run.REFUSAL_STREAK
    rig.record(rig.tools(), KEY)
    ctx = context_of(rig.d, "handler", "w1", store=rig.store, scope_item=SI, gate_answer=answers(rig))
    call, said = async_text_caller(mcp_over(ctx, rig.pod)), []

    async def repeats(session: ScriptedSession, _text: str) -> Any:
        for _ in range(limit):
            said.append(await call("exec", command=sends(KEY)))
        return await session.until_cancel()
    out, _, _ = drive_session(ctx, ScriptedSession(repeats, end("stopped")), refusal_streak=limit, turn_timeout=30)
    assert out.status == "retired" and out.limiter is Limiter.REFUSAL_STREAK
    assert len(said) == limit and all(s.startswith("REFUSED: ") and "Denied by the gate policy" in s for s in said), said
    assert len(rig.openings()) == limit and rig.gates() == [] and rig.pod.ran == []
    assert rig.account(KEY).get("status", "pending") == "pending"


@pytest.mark.parametrize("row", [SI, FAR], ids=["its own row", "another row"])
@pytest.mark.parametrize("denied", ["before the call", "between the call's read and its ask"])
def test_c5_a_denied_gate_nobody_was_told_answers_its_own_rows_next_use_and_another_row_asks_its_own(
        unattended, monkeypatch, denied, row):
    """C5, G3: a denial nobody was told answers its own row's next use and ends; another row asks a gate of its own
    and leaves it standing."""
    rig, own = unattended, answered(unattended)
    call = own if row == SI else answered(rig, "w2", FAR)
    rig.record(own, KEY)
    write, raced = rig.store.apply, []

    def untold() -> None:
        assert not rig.runs(rig.tools(gate_answer=lambda gate, wid: None), sends(KEY))
        rig.passes()
        assert [g["status"] for g in rig.gates("cred-use")] == ["denied"]

    def apply(ev: Any, *args: Any, **kw: Any) -> Any:
        if ev["kind"] == "gate.open" and not raced:
            raced.append(ev)
            untold()
        return write(ev, *args, **kw)
    if denied == "before the call":
        untold()
    else:
        monkeypatch.setattr(rig.store, "apply", apply)
    said = call("exec", command=sends(KEY))
    assert said.startswith("REFUSED: ") and bool(raced) is (denied != "before the call"), said
    assert "a cred-use gate is open for it" in said, said
    assert "Denied by the gate policy" in said and "parked: gate recorded" not in said, said
    asked = 1 if row == SI else 2
    assert [(g["handler"], g["status"]) for g in rig.gates("cred-use")] == ([] if row == SI else [(SI, "denied")])
    assert len(rig.openings()) == asked and rig.account(KEY).get("status", "pending") == "pending"
    if row != SI:
        assert "Denied by the gate policy" in own("exec", command=sends(KEY)) and len(rig.openings()) == asked
    assert "Denied by the gate policy" in call("exec", command=sends(KEY))
    assert len(rig.openings()) == asked + 1 and rig.gates() == [] and rig.pod.ran == []


@pytest.mark.security
def test_c5_the_operators_denial_of_a_use_bars_the_credential_and_every_token_derived_from_it(unattended):
    """C5, G3: his denial bars the key and its tokens, recorded before or after, in every row, and no pre-approval
    lifts it."""
    rig, lead = unattended, high_lead(unattended)
    call, far = answered(rig), answered(rig, "w2", FAR)
    rig.record(call, KEY)
    rig.record(call, TOKEN, "token", derived_from=KEY)
    call("gate_request", kind="cred-use", cred=KEY, next_step="log in as svc", finding=lead)
    rig.decides("deny", KEY)
    assert rig.account(KEY)["status"] == "denied" and [g["status"] for g in rig.gates("cred-use")] == ["denied"]
    rig.record(call, DEEP, "token", derived_from=TOKEN)
    openings = rig.openings()
    for later in (lambda: None, lambda: pre_approves(rig)):
        later()
        for session in (call, far):
            for ref in (KEY, TOKEN, DEEP):
                said = session("exec", command=sends(ref))
                assert said.startswith("REFUSED: ") and "the operator denied" in said, (ref, said)
    assert rig.openings() == openings and rig.pod.ran == [] and rig.uses() == []


@pytest.mark.parametrize("word", ["approve", "deny"])
def test_c5_a_decision_taken_between_a_calls_read_and_its_ask_stands_and_no_gate_asks_again(rig, monkeypatch, word):
    """C5, G3: another row's call asks, and the operator decides, before this call's gate is written: it opens
    nothing."""
    call, far = rig.tools(), rig.tools(worker="w2", row=FAR)
    rig.record(call, KEY, username="svc")
    write, between = rig.store.apply, []

    def apply(ev: Any, *args: Any, **kw: Any) -> Any:
        if ev["kind"] == "gate.open" and not between:
            between.append(ev)
            assert not rig.runs(far, sends(KEY))
            rig.decides(word, KEY)
        return write(ev, *args, **kw)
    monkeypatch.setattr(rig.store, "apply", apply)
    assert not rig.runs(call, sends(KEY)) and between and rig.pod.ran == []
    assert len(rig.openings()) == 1 and rig.account(KEY)["status"] == ("approved" if word == "approve" else "denied")
    for session in (call, far):
        assert rig.runs(session, sends(KEY)) is (word == "approve")
    assert len(rig.openings()) == 1


@pytest.mark.parametrize(("tool", "more"), [("gui_rdp", {"username": "root"}), ("gui_vnc", {})])
def test_c5_a_desktop_login_names_its_credential_by_an_argument_and_waits_for_the_same_decision(rig, tool, more):
    """C5: a desktop login given a password's file starts no client while its use is undecided or denied."""
    screen = GuiPod(tmp=str(rig.d))
    rig.record(rig.tools(), KEY, "password", username="svc")
    rig.record(rig.tools(), OWN, "password", username="adm")
    call = rig.tools("screen", "screen-1", pod=screen)
    for ref in (KEY, OWN):
        assert call(tool, host=SI, password_ref=ref, **more).startswith("REFUSED: ")
        assert not rig.runs(rig.tools(), sends(ref))             # its handler's call asks for the gate
    assert screen.jobs == []
    rig.decides("approve", KEY)
    rig.decides("deny", OWN)
    assert not call(tool, host=SI, password_ref=KEY, **more).startswith("REFUSED: ")
    assert call(tool, host=SI, password_ref=OWN, **more).startswith("REFUSED: ")
    assert len(screen.jobs) == 1 and rig.uses() == [(KEY, SI)]


@pytest.mark.security
@pytest.mark.parametrize(("mode", "back"), [("supervised", "logged in"), ("auto", "logged in"), ("ctf", "logged in"),
                                            ("ctf", "checked no more")])
def test_c5_an_account_that_did_not_log_in_at_the_runs_start_is_used_only_once_a_start_logs_it_in(tmp_path, mode, back):
    """C5: a provided account that failed to log in is used in no mode, ctf included, until a later start logs it in
    or no login check covers it."""
    d = with_provided(lab(tmp_path, mode=mode), {"username": "alice", "secret_file": "creds/alice", "sharing": "shared"},
                      secret=f"{SECRET}\n")
    amend_engagement(d, roe=lambda was: {**was, "login_check": {
        "url": f"http://{SI}/login", "username_field": "user", "password_field": "pass", "success": "^HTTP/[0-9.]+ 302"}})
    desk, pod = LoginPod({SI: TUN_ROUTE}, accounts={}, files=dict(DELIV)), DirPod(tmp_path)
    said: list[str] = []

    def works(call: dict) -> dict:
        with ThreadPoolExecutor(1) as thread, EventStore(d) as s:    # a tool call runs a loop of its own
            tool = text_caller(mcp_over(context_of(d, "handler", call["worker_id"], store=s), pod))
            said.append(thread.submit(tool, "exec", command=sends(provided_ref("alice"))).result())
        return CLEAN

    def recorded(*kinds: str) -> list[dict]:
        with EventStore(d) as s:
            return s.log.events(kinds=kinds)
    script, _ = role_script("handler", works)
    assert run_to_end(d, FakeRuntime(script), pod=desk, wait_for_operator=False) == "paused" and said == []
    decide(d, "coordinator", "approved")                             # the run goes on without the account
    assert run_to_end(d, FakeRuntime(script), pod=desk, wait_for_operator=False) == "done"
    assert len(said) == 1 and said[0].startswith("REFUSED: ") and pod.ran == []
    assert len(recorded("gate.open")) == 1 and recorded("cred.use") == []
    if back == "logged in":
        desk.accounts["alice"] = SECRET
    else:
        amend_engagement(d, roe=lambda was: {k: v for k, v in was.items() if k != "login_check"})
    on_row(d, "reopen")
    assert run_to_end(d, FakeRuntime(script), pod=desk, wait_for_operator=False) == "done"
    assert len(said) == 2 and not said[1].startswith("REFUSED: "), said
    assert pod.ran == [sends(provided_ref("alice"))] and [u["target"] for u in recorded("cred.use")] == [SI]


# ---------------------------------------------------------------- C5: one holder of an account

ALICE, BOB, CAROL = map(provided_ref, ("alice", "bob", "carol"))
SESSION, NEWER, OLD = "loot/alice.session", "loot/alice.api", "loot/carol.old"


def refused(said: str, *names: str) -> None:
    assert said.startswith("REFUSED: ") and all(n in said for n in names), said


@pytest.fixture
def host(tmp_path) -> Iterator[AccountRig]:
    """Two rows at work, over an exclusive account (alice) and a single-session one (carol) of both hosts."""
    r = AccountRig(tmp_path, {"alice": "exclusive", "carol": "single-session"})
    yield r
    r.close()


@pytest.mark.security
def test_c5_an_exclusive_account_and_all_its_sessions_are_its_holders_alone(host):
    """C5: an exclusive account is used only under a lease, and it, its sessions and their tokens are the holder's
    alone."""
    first, other = host.at(SI), host.at(FAR)
    ways = [sends(ALICE), f"cd evidence/provided && curl -s http://{SI}/session -d @alice.password",
            f"nxc smb {SI} -u ALICE -p x", "nxc smb $DC -u alice -p x"]
    for way in ways:
        refused(first("exec", command=way), "lease_account")
    assert ALICE in first("lease_account", cred=ALICE)
    host.record(first, SESSION, "token", derived_from=ALICE)
    host.record(first, NEWER, "token", derived_from=SESSION)
    host.passes()
    refused(other("lease_account", cred=ALICE), SI)
    refused(other("record_cred", cred="loot/mine.txt", type="password", username="alice", found_on=SI, test_account=True),
            ALICE)
    refused(other("record_cred", cred=SESSION, type="token", found_on=SI, derived_from=CAROL), ALICE)
    screen = GuiPod(tmp=str(host.d))
    refused(host.tools("screen", "screen-1", FAR, pod=screen)(
        "gui_rdp", host=SI, username="alice", password_ref=ALICE), SI)
    assert screen.jobs == []
    ways += [sends(SESSION), sends(NEWER)]
    for way in ways:
        refused(other("exec", command=way), SI)
    assert host.pod.ran == [] and host.uses() == []
    for way in ways:
        assert host.runs(first, way)
    assert {ref for ref, _ in host.uses()} == {ALICE, SESSION, NEWER} and host.gates() == []


def test_c5_a_shared_account_is_used_by_every_row_at_once_and_leased_by_none(tmp_path):
    """C5: concurrent logins of an account the operator marked shared are safe: each row uses it with no lease, and a
    lease of it is refused."""
    rig = AccountRig(tmp_path, {"alice": "shared"})
    try:
        first, other = rig.at(SI), rig.at(FAR)
        for call in (first, other, first):
            assert rig.runs(call, sends(ALICE))
        refused(first("lease_account", cred=ALICE))
        assert [ref for ref, _ in rig.uses()] == [ALICE] * 2 and rig.gates() == []
    finally:
        rig.close()


@pytest.mark.security
def test_c5_of_two_leases_of_one_account_taken_at_once_one_is_admitted(host, monkeypatch):
    """C5: a lease is judged in the write that records it."""
    first, other = host.at(SI), host.at(FAR)
    write, between = host.store.apply, []

    def apply(ev: Any, *args: Any, **kw: Any) -> Any:
        if ev["kind"] == "account.lease" and not between:
            between.append(ev["scope_item"])
            assert ALICE in other("lease_account", cred=ALICE)
        return write(ev, *args, **kw)
    monkeypatch.setattr(host.store, "apply", apply)
    refused(first("lease_account", cred=ALICE), FAR)
    assert between == [SI]
    assert [e["scope_item"] for e in host.store.log.events(kinds=("account.lease",))] == [FAR]
    assert host.runs(other, sends(ALICE)) and not host.runs(first, sends(ALICE))


@pytest.mark.security
def test_c5_a_single_session_account_has_one_login_turn_which_goes_back_once_a_session_is_recorded(host):
    """C5: a single-session password is one row's at a time; every row uses the session that row records."""
    first, other = host.at(SI), host.at(FAR)
    for call in (first, other):
        refused(call("exec", command=sends(CAROL)))
    assert not first("lease_account", cred=CAROL).startswith("REFUSED: ")
    refused(other("lease_account", cred=CAROL), SI)
    refused(other("exec", command=sends(CAROL)), SI)
    assert host.runs(first, sends(CAROL))
    host.passes()
    refused(other("lease_account", cred=CAROL), SI)      # no session recorded yet: the turn stays
    host.record(first, OLD, "token", derived_from=CAROL)
    assert host.runs(first, sends(OLD)) and host.runs(other, sends(OLD))
    host.passes()
    refused(first("exec", command=sends(CAROL)))
    assert not other("lease_account", cred=CAROL).startswith("REFUSED: ")
    assert host.runs(other, sends(CAROL)) and not host.runs(first, sends(CAROL))


@pytest.mark.security
def test_c5_an_account_made_exclusive_waits_for_the_work_that_ran_and_leaves_its_earlier_sessions_unused(host):
    """C5: an account approved as exclusive waits for the sessions and jobs running on its host; an earlier session is
    used again only once the holder records it."""
    first = host.at(SI)
    host.record(first, OLD, "token", derived_from=CAROL)
    ask = {"kind": "account-exclusive", "next_step": "a second login ends the first"}
    refused(first("gate_request", cred=ALICE, **ask))
    assert first("gate_request", cred=CAROL, **ask).startswith("parked: ")
    refused(host.at(FAR)("gate_request", cred=CAROL, **ask), SI)
    assert host.runs(first, sends(OLD)) and host.runs(host.at(FAR), sends(OLD))
    assert not host.at(FAR)("lease_account", cred=CAROL).startswith("REFUSED: ")
    host.operator("approve", SI)
    shared = {e["username"]: e["sharing"] for e in doc_of(host.d)["roe"]["provided_credentials"]}
    assert shared == {"alice": "exclusive", "carol": "exclusive"}

    def closed(row: str) -> None:
        call = host.at(row)
        for said in (call("lease_account", cred=CAROL), *(call("exec", command=sends(r)) for r in (CAROL, OLD))):
            refused(said)
    for row in (SI, FAR):
        closed(row)
    host.ends(SI)
    host.passes()
    closed(FAR)                                                  # its own session ran when the account was marked
    host.c.exec().work = {"w2": ["job j7"]}
    host.ends(FAR)
    host.passes()
    host.starts(SI)
    closed(SI)                                                   # a job of the ended session still runs
    host.c.exec().work.clear()
    host.passes()
    first, other = host.at(SI), host.starts(FAR)
    assert not first("lease_account", cred=CAROL).startswith("REFUSED: ")
    assert host.runs(first, sends(CAROL))
    host.record(first, NEWER, "token", derived_from=CAROL)
    assert host.runs(first, sends(NEWER))
    refused(first("exec", command=sends(OLD)))
    for way in (CAROL, OLD, NEWER):
        refused(other("exec", command=sends(way)), SI)
    host.record(other, OLD, "token", derived_from=CAROL)
    refused(first("exec", command=sends(OLD)))
    host.record(first, OLD, "token", derived_from=CAROL)
    assert host.runs(first, sends(OLD))
    refused(other("exec", command=sends(OLD)), SI)


MINE = "loot/qa1.pw"                         # a test account a session created


def approvals(rig: CredRig, ref: str) -> list[tuple[str, str | None, str | None]]:
    """(author, `account`, `status`) of each decision the ledger holds on credential `ref`, oldest first."""
    return [(e["actor"], e.get("account"), e.get("status")) for e in rig.store.log.events(kinds=("account.set",))
            if e["cred"] == ref and (e.get("account") or e.get("status"))]


@pytest.mark.security
def test_c5_a_test_account_recorded_as_an_approved_fixture_is_its_rows_from_the_next_pass(host):
    """C5: nobody is asked, and it is its creating row's alone until that row gives it to the others."""
    first, other = host.at(SI), host.at(FAR)
    user = host.registers(first, "qa1")
    host.asks_change(first, user)
    host.decides_change("approve", user)
    host.record(other, "loot/far.pw", "password", username="far", test_account=True, fixture=user)
    host.record(first, MINE, "password", username="qa1", test_account=True, fixture=user, suspected_on=[SI, FAR])
    before = written(host)
    assert approvals(host, MINE) == []
    for call in (first, other):
        refused(call("exec", command=sends(MINE)), "not approved yet")
    host.passes()
    assert approvals(host, MINE) == [("coordinator", "approved", "approved")] and approvals(host, "loot/far.pw") == []
    assert written(host)[len(before):] == [(kind, "coordinator") for kind in ("gate.open", *TURN_ROUND)]
    assert [g["handler"] for g in host.gates("account")] == ["loot/far.pw"]
    openings = host.openings()
    assert host.runs(first, sends(MINE)) and host.uses() == [(MINE, SI)]
    host.record(first, "loot/qa1.session", "token", derived_from=MINE)
    for ref in (MINE, "loot/qa1.session"):
        refused(other("exec", command=sends(ref)), SI)
    refused(other("lease_account", cred=MINE))
    refused(other("record_cred", cred=MINE, common=True))
    host.passes()
    assert host.openings() == openings
    assert not first("record_cred", cred=MINE, common=True).startswith("REFUSED: ")
    assert not other("lease_account", cred=MINE).startswith("REFUSED: ")
    assert host.runs(other, sends(MINE)) and not host.runs(first, sends(MINE))


@pytest.mark.security
def test_c5_a_test_account_no_fixtures_approval_carries_to_waits_for_its_account_gate(host):
    """C5: no fixture, another row's, a removed or unapproved one, or a second account of one fixture: each is asked
    about and used by nobody before."""
    first, other = host.at(SI), host.at(FAR)
    users = {why: host.registers(other if why == "far" else first, why)
             for why in ("first", "far", "gone", "asked", "unasked")}
    for why in ("first", "far", "gone", "asked"):
        host.asks_change(other if why == "far" else first, users[why])
    for why in ("first", "far", "gone"):
        host.decides_change("approve", users[why])
    assert not first("record_cleanup", id=users["gone"], status="resolved").startswith("REFUSED: ")
    host.record(first, MINE, "password", username="first", test_account=True, fixture=users["first"])
    others = {f"loot/{why}.pw": users.get(why) for why in ("far", "gone", "asked", "unasked", "none")}
    others["loot/second.pw"] = users["first"]
    for ref, fixture in others.items():
        given = {"fixture": fixture} if fixture else {}
        host.record(first, ref, "password", username=ref[5:-3], test_account=True, **given)
    host.passes()
    assert [g["handler"] for g in host.gates("account")] == list(others) and host.runs(first, sends(MINE))
    for ref in others:
        assert approvals(host, ref) == []
        for call in (first, other):
            refused(call("exec", command=sends(ref)), "not approved yet")
    openings = host.openings()
    for ref in others:
        host.operator("deny" if ref in ("loot/none.pw", "loot/second.pw") else "approve", ref)
    host.record(first, "loot/none.session", "token", derived_from="loot/none.pw")
    host.passes()
    for ref in (*others, "loot/none.session"):
        if ref in ("loot/none.pw", "loot/second.pw", "loot/none.session"):
            for call in (first, other):
                said = call("exec", command=sends(ref))
                refused(said, "a denied `account` gate bars")
                assert "the operator denied" not in said, said
        else:
            assert host.runs(first, sends(ref)) and not host.runs(other, sends(ref)), ref
    assert host.openings() == openings and host.gates("cred-use") == []


@pytest.mark.security
def test_c5_the_policys_approval_of_a_fixtures_change_carries_to_its_account_with_nobody_asked(tmp_path):
    """C5: under `roe.fixtures: own` the account of a fixture the policy approved is in use; one naming no fixture is
    denied."""
    rig = CredRig(tmp_path, "auto", hosts=(SI, FAR), type_="client", roe={"fixtures": "own"})
    try:
        call, far = answered(rig), answered(rig, "w2", FAR)
        user = rig.registers(call, "qa1")
        rig.asks_change(call, user)
        rig.passes()
        rig.record(call, MINE, "password", username="qa1", test_account=True, fixture=user)
        rig.record(call, "loot/qa2.pw", "password", username="qa2", test_account=True)
        rig.passes()
        assert approvals(rig, MINE) == [("coordinator", "approved", "approved")]
        assert rig.runs(call, sends(MINE)) and rig.uses() == [(MINE, SI)]
        refused(far("exec", command=sends(MINE)), SI)
        for session in (call, far):
            refused(session("exec", command=sends("loot/qa2.pw")), "a denied `account` gate bars")
        assert rig.gates("cred-use") == [] and "operator" not in {by for _, by in written(rig)}
    finally:
        rig.close()


@pytest.mark.security
@pytest.mark.parametrize("type_", ["client", "pentest/program"])
def test_c5_the_operators_word_on_accounts_nobody_can_delete_carries_to_the_first_and_the_policys_to_the_next(
        tmp_path, type_):
    """C5, G2: under `roe.fixtures: own` he is asked before the first undeletable account of a type is created, and
    not for the next one on the host."""
    rig = CredRig(tmp_path, "supervised", hosts=(SI, FAR), type_=type_, roe={"fixtures": "own"})
    try:
        call, far = rig.tools(), rig.tools(worker="w2", row=FAR)
        for name, asked in (("qa1", ["pending"]), ("qa2", ["approved"])):
            user, ref = rig.registers(call, name, stays="account"), f"loot/{name}.pw"
            rig.asks_change(call, user)
            rig.passes()
            assert [g["status"] for g in rig.gates("state-change-own") if g["facts"]["fixture"] == user] == asked
            if asked == ["pending"]:
                rig.decides_change("approve", user)
            rig.record(call, ref, "password", username=name, test_account=True, fixture=user)
            rig.passes()
            assert approvals(rig, ref) == [("coordinator", "approved", "approved")]
            assert rig.runs(call, sends(ref))
            refused(far("exec", command=sends(ref)), SI)
        assert [by for kind, by in written(rig) if kind == "gate.decide"].count("operator") == 1
        assert not [g for g in rig.gates() if g["status"] == "pending"]
    finally:
        rig.close()


@pytest.mark.security
@pytest.mark.parametrize("words", [("deny",), ("approve", "deny"), ("deny", "approve")], ids=" then ".join)
def test_c5_the_operators_last_word_on_a_fixture_is_its_accounts_whatever_the_policy_approves(tmp_path, words):
    """C5, G2: on a program's target the policy approves an account it is asked about, but the operator's last word on
    the fixture decides its account."""
    rig = CredRig(tmp_path, "supervised", hosts=(SI, FAR), type_="pentest/program")
    try:
        call = rig.tools()
        user = rig.registers(call, "qa1")
        for n, word in enumerate(words):
            call("gate_request", kind="state-change", fixture=user, next_step=f"change {n} of qa1")
            [gate] = [g for g in rig.gates("state-change-own") if g["status"] == "pending"]
            rig.operator(word, SI, step=gate["next_step"])
        rig.record(call, MINE, "password", username="qa1", test_account=True, fixture=user)
        if words[-1] == "deny":
            rig.record(call, "loot/qa2.pw", "password", username="qa2", test_account=True, fixture=user)
        for _ in range(2):
            rig.passes()
        if words[-1] == "approve":
            assert approvals(rig, MINE) == [("coordinator", "approved", "approved")] and rig.runs(call, sends(MINE))
            return
        for ref in (MINE, "loot/qa2.pw"):
            assert approvals(rig, ref) == [("coordinator", "denied", None)]
            refused(call("exec", command=sends(ref)), "a denied `account` gate bars")
        [at] = [e["seq"] for e in rig.store.log.events(kinds=("gate.open",)) if e["scope_item"] == MINE]
        assert rig.operator("approve", MINE, opening=at).endswith(": applied")
        assert rig.runs(call, sends(MINE)) and not rig.runs(call, sends("loot/qa2.pw"))
    finally:
        rig.close()


@pytest.mark.security
def test_g2_a_test_account_of_work_that_contacts_nothing_is_denied_where_the_owner_approves_one(tmp_path):
    """G2: a program's target approves an `account` gate, and OSINT on it denies one. A credential recorded there as a
    test account on its first record is denied by the policy and its use refused."""
    rig = CredRig(tmp_path, "supervised", type_="osint/program")
    try:
        call = rig.tools()
        rig.record(call, MINE, "password", username="qa1", test_account=True)
        rig.passes()
        assert approvals(rig, MINE) == [("coordinator", "denied", None)] and rig.gates() == []
        refused(call("exec", command=sends(MINE)), "a denied `account` gate bars")
        assert rig.pod.ran == [] and rig.uses() == []
    finally:
        rig.close()


@pytest.mark.security
def test_c5_through_a_run_a_hosts_row_and_its_leads_rows_are_separate_holders_of_the_hosts_accounts(tmp_path):
    """C5: the rows of one host lease separately, no session starts with an account and no lease outlives the run."""
    d = with_provided(lab(tmp_path, budgets={"max_concurrent_handlers": 8, "max_handlers_per_host": 3}),
                      *({"username": u, "secret_file": f"creds/{u}", "sharing": "exclusive"} for u in ("alice", "bob")))
    with seed(d, SI) as s:
        leads = lead_rows(s, SI, *(host_lead(s, SI, f"/form{n}") for n in (1, 2)))
    pod, cut = DirPod(tmp_path), []

    def tools(call: dict) -> Callable[..., str]:
        """A call of a tool of the session `call` opened, as it is served."""
        def one(tool: str, **given: Any) -> str:
            with EventStore(d) as s:
                return text_caller(mcp_over(context_of(d, "handler", call["worker_id"], store=s,
                                                       scope_item=call["scope_item"]), pod))(tool, **given)

        def at(tool: str, **given: Any) -> str:
            with ThreadPoolExecutor(1) as thread:
                return thread.submit(one, tool, **given).result()
        return at

    def works(call: dict) -> dict:
        tool, slug = tools(call), TR.split(call["scope_item"])[1]
        if not any(ref in tool("lease_account", cred=ref) and not tool("exec", command=sends(ref)).startswith("REFUSED: ")
                   for ref in (ALICE, BOB)):
            return handback("the cart needs a login", waiting_for="account", next_objective="log in and test the cart",
                            next_stop_condition="cart tested")
        if not cut:
            cut.append(call["scope_item"])
            return {"status": "retired", "retired": True}
        return handback("looked", coverage_verdict="clean", emit=[attempt_event(
            call["scope_item"], TR.lead_id(slug), "achieved", not_a_finding="the form is static")] if slug else [])
    rt = FakeRuntime(role_script("handler", works)[0])
    held = hold_handlers(rt)
    c = coordinator(d, rt)
    install_provided_creds(c)

    async def at_once() -> None:
        await c.tick()
        await eventually(lambda: len(rt.calls) == 3)
        assert not c.store.log.events(kinds=("account.lease",))
        by = {x["scope_item"]: tools(x) for x in rt.calls}
        assert set(by) == {SI, *leads}
        assert ALICE in by[SI]("lease_account", cred=ALICE)
        refused(by[leads[0]]("lease_account", cred=ALICE), SI)
        refused(by[leads[0]]("exec", command=sends(ALICE)), SI)
        assert BOB in by[leads[0]]("lease_account", cred=BOB)
        for at, ref in ((SI, ALICE), (leads[0], BOB)):
            assert not by[at]("exec", command=sends(ref)).startswith("REFUSED: ")
        for ref in (ALICE, BOB):
            refused(by[leads[1]]("lease_account", cred=ref))
        held.set()
        await c.effects.drain(None)
    asyncio.run(at_once())
    c.close()
    assert run_to_end(d, FakeRuntime(role_script("handler", works)[0])) == "done"
    holders, uses = dict[str, str](), dict[str, int]()
    with EventStore(d) as s:
        for e in s.log.events(kinds=("account.lease", "account.release", "cred.use")):
            ref, row = e["cred"], e["scope_item"]
            if e["kind"] == "account.lease":
                assert ref not in holders and row not in holders.values(), e
                holders[ref] = row
            else:
                assert holders[ref] == row, e
                if e["kind"] == "cred.use":
                    uses[row] = uses.get(row, 0) + 1
                else:
                    del holders[ref]
    assert holders == {} and set(uses) == {SI, *leads} and len(pod.ran) >= sum(uses.values())


# ---------------------------------------------------------------- C5: a pipeline started as an account

OF_BOB = "loot/bob.headers"
CRAWL, PROBE, COMPARE = "app-inputs-as", "app-react-as", "app-access"       # the pipelines a handler starts, each as an account


class StartRig(AccountRig):
    """An `AccountRig` with a web port per row, an exclusive (alice) and a shared account (bob) and a rate limit; its
    pod records jobs and runs none."""

    def __init__(self, tmp_path) -> None:
        self.jobs = JobPod()
        super().__init__(tmp_path, {"alice": "exclusive", "bob": "shared"}, pod=self.jobs, roe={"rate_limit_rps": 10})
        amend_engagement(self.d, budgets={"max_concurrent_handlers": 3})
        self.c.reload_engagement()
        for host in (SI, FAR):
            self.store.apply({"kind": "map.upsert_host", "host": host,
                              "ports": [{"port": 80, "state": "open", "service": "http"}]})
        self.before = dict(self.jobs.files)

    def runs_as(self, row: str, account: str, pipeline: str = CRAWL) -> str:
        return self.at(row)("pipeline_start", pipeline=pipeline, seed=row.partition("#")[0], account=account)

    def left(self) -> list[object]:
        """The files written, the jobs, the runs and the uses recorded, and the share of the rate still held."""
        bucket = rate_bucket(self.d, 10)
        part = None if bucket is None else bucket.hold()
        if part is not None:
            bucket.release(part)                                                # type: ignore[union-attr]
        return [*(set(self.jobs.files) - set(self.before)), *self.jobs.jobs, *self.uses(),
                *self.store.log.events(kinds=("pipeline.run",)), *(["the rate's share"] if bucket and not part else [])]


@pytest.fixture
def crawls(tmp_path) -> Iterator[StartRig]:
    r = StartRig(tmp_path)
    yield r
    r.close()


@pytest.mark.security
def test_c5_a_start_as_an_account_is_its_holders_alone_and_the_run_is_the_hosts(crawls):
    """C5: a start as an exclusive account's session is refused to all but the holder and leaves nothing behind."""
    crawls.ends(SI)
    [lead] = lead_rows(crawls.store, SI, host_lead(crawls.store, SI, "/orders"))
    crawls.sessions |= {lead: "w3"}
    crawls.starts(SI)
    holder = crawls.starts(lead)
    assert ALICE in holder("lease_account", cred=ALICE)
    crawls.record(holder, SESSION, "token", derived_from=ALICE)
    crawls.passes()
    for row in (SI, FAR):
        refused(crawls.runs_as(row, SESSION), f"its lease is held by {lead}")
        assert crawls.left() == []
    assert "Next: job_wait j1" in crawls.runs_as(lead, SESSION)
    assert crawls.uses() == [(SESSION, SI)]
    assert [e["scope_item"] for e in crawls.store.log.events(kinds=("cred.use",))] == [lead]
    run = RN.get(crawls.store.state, SI, CRAWL, account=SESSION)
    assert run is not None and (run.status, run.job, run.seed) == ("started", "j1", f"{SI}/32")


def given_for(rig: AccountRig, *targets: str) -> None:
    """The operator names `targets` in bob's entry, and nothing else tells the sessions that run."""
    amend_engagement(rig.d, roe=lambda was: {**was, "provided_credentials": [
        {**e, "targets": [*targets]} if e["username"] == "bob" else e for e in was["provided_credentials"]]})


@pytest.mark.security
def test_c5_a_provided_login_and_what_it_yields_are_used_on_its_targets_alone(crawls, tmp_path):
    """C5: whatever command, job, desktop login or pipeline gives it elsewhere, by its reference or its secret as typed, is
    refused with no gate and no use, whatever a worker records of where it is valid; its username alone is a use and passes. A target is a host by any name or address the ledger gives it, and a range is
    covered whole."""
    name, wide = "app.corp.test", "10.1.0.0/28"
    amend_engagement(crawls.d, scope=lambda was: {**was, "login_only": ["sso.example.net"], "in": [
        *was["in"], {"kind": "host", "value": name}, {"kind": "domain", "value": "lab.test"}, {"kind": "cidr", "value": wide}]})
    crawls.c.reload_engagement()
    crawls.store.apply({"kind": "map.upsert_host", "host": SI, "hostnames": [name]})
    call, pod = crawls.tools(pod=(shell := DirPod(tmp_path))), GuiPod(tmp=str(tmp_path))
    screen = crawls.tools("screen", "screen-1", FAR, pod=pod)

    def ran(*lines: str) -> list[tuple[str, str]]:
        """The uses recorded of `lines`, each of which reaches the pod."""
        was, before = len(crawls.uses()), len(shell.ran)
        said = [call("exec", command=way) for way in lines]
        assert shell.ran[before:] == [*lines], said
        return crawls.uses()[was:]
    crawls.record(call, OF_BOB, "token", derived_from=BOB)
    crawls.passes()
    assert ran(sends(OF_BOB, FAR)) == [(OF_BOB, FAR)]                       # no target: the whole scope

    given_for(crawls, name)
    as_worker(crawls.store, {"kind": "cred.set", "cred": BOB, "suspected_on": [FAR]}, "worker:w1")
    as_worker(crawls.store, session_says("opened", FAR, cred=BOB), "worker:w1")
    used, before = crawls.uses(), [*shell.ran]
    for way in (sends(BOB, FAR), sends(OF_BOB, FAR), f"curl -s -u bob:{SECRET} http://{name}/ http://{FAR}/",
                f"nxc smb 10.0.0.0/30 -u bob -p {SECRET}", f"P={SECRET}; curl -s http://bob:$P@{FAR}/"):
        for tool in ("exec", "job_start"):
            refused(call(tool, command=way), f"provided login for {name} alone", "hand-back")
    refused(screen("gui_rdp", host=FAR, username="bob", password_ref=BOB), name)
    refused(crawls.runs_as(FAR, OF_BOB), name)
    assert crawls.uses() == used and crawls.gates() == [] and (shell.ran, pod.jobs, crawls.jobs.jobs) == (before, [], [])
    assert ran(f"curl -s -u bob:bob http://{FAR}/", f"curl -s 'http://{FAR}/?role=bob'") == [(BOB, FAR)]     # a name is no login
    assert ran(sends(BOB, name), sends(OF_BOB), f"curl -s -u bob:{SECRET} https://{name}:8443/", "nxc smb $DC -u bob -p x",
               "curl -s -d user=bob https://sso.example.net/login") == [
                   (BOB, name), (OF_BOB, SI), (BOB, NOT_READ), (BOB, "sso.example.net")]

    given_for(crawls, "lab.test", wide)                       # the operator's change binds the next call
    assert len(ran(f"nxc smb 10.1.0.0/29 dc01.lab.test -u bob -p {SECRET}")) == 2
    for way in (f"nxc smb 10.1.0.0/27 -u bob -p{SECRET}", sends(BOB)):
        refused(call("exec", command=way), "lab.test", wide)

    key = {"name": "api", "type": "token", "secret_file": "creds/api", "targets": [wide]}        # it has no user name
    (crawls.d / "creds/api").write_text("tok-0042\n")
    amend_engagement(crawls.d, roe=lambda was: {**was, "provided_credentials": [*was["provided_credentials"], key]})
    crawls.c.reload_engagement()
    install_provided_creds(crawls.c)
    header = "curl -s -H 'X-Key: tok-0042' http://"
    refused(said := call("exec", command=f"{header}{FAR}/"), f"provided login for {wide} alone")
    assert ran(f"{header}10.1.0.1/", f"curl -s -H 'X-Key: tok-00421' http://{FAR}/") == []
    assert not any(x in f"{said}{crawls.store.log.events()}" for x in (SECRET, "tok-0042"))


@pytest.mark.security
@pytest.mark.parametrize("word", ["approve", "deny"])
def test_c5_a_start_as_a_recovered_token_runs_only_once_its_use_is_approved(crawls, word):
    """C5: the start asks the one gate a command naming the token would, and leaves nothing while it waits for the
    decision; denied, no start of any row goes on."""
    crawls.record(crawls.at(SI), TOKEN, "token")
    refused(crawls.runs_as(SI, TOKEN), "not approved yet")
    assert crawls.asked() == [TOKEN] and crawls.left() == []
    crawls.decides(word, TOKEN)
    for row in (SI, FAR):
        said = crawls.runs_as(row, TOKEN)
        if word == "deny":
            refused(said, "a hard block")
            assert crawls.left() == []
        elif row == SI:
            assert crawls.uses() == [(TOKEN, SI)] and len(crawls.jobs.jobs) == 1


@pytest.mark.security
@pytest.mark.parametrize(("ref", "type_"), [("ref:bob-session", "token"), (OWN, "ssh-key"), ("loot/never.recorded", None),
                                            ("sid=2f7c1b9e40d84c6ab1", None)])
def test_c5_a_start_takes_as_its_account_a_recorded_token_that_is_a_pod_file_and_repeats_no_other_word(crawls, ref, type_):
    """C5, C1: an id, a key or an unrecorded reference (perhaps a value typed in its place) is refused without its
    text."""
    if type_ is not None:
        crawls.record(crawls.at(SI), ref, type_, derived_from=BOB)
        crawls.passes()
    said = crawls.runs_as(SI, ref)
    refused(said, "`account` names no session the ledger records")
    assert ref not in said and crawls.left() == []


@pytest.mark.security
def test_c1_a_run_as_an_account_holds_the_path_of_its_session_file_and_nothing_of_what_the_file_holds(crawls):
    """C1: the tools are given the file. Its path is in the crawl's command and in each request of the probe's; no
    command, label, file the harness writes, result or record holds a word of its content."""
    login, value = "Authorization: Bearer ", "sess-of-bob-0042"
    crawls.jobs.files[f"/workspace/{OF_BOB}"] = f"{login}{value}\n"
    crawls.record(crawls.at(SI), OF_BOB, "token", derived_from=BOB)
    crawls.passes()
    page = f"{SI} http://{SI} GET /orders id=7 id link 200"
    left_table(crawls.store, CRAWL, FAR, OF_PAGES, page.replace(SI, FAR), account=OF_BOB)
    said = [crawls.runs_as(SI, OF_BOB)]
    rate_bucket(crawls.d, 10).release("j1")                                    # type: ignore[union-attr]
    said.append(crawls.runs_as(FAR, OF_BOB, PROBE))
    [(crawl, _, _, listed), (probe, _, _, asked)] = crawls.jobs.jobs
    assert f"-H /workspace/{OF_BOB} " in crawl and OF_BOB not in probe
    assert listed.endswith(f"as {OF_BOB}") and asked.endswith(f"as {OF_BOB}")
    [sent] = [text for path, text in crawls.jobs.files.items() if path.endswith("/requests.curl")]
    assert sent.count("url = ") == sent.count(f'header = "@/workspace/{OF_BOB}"') > 2
    written = {p: x for p, x in crawls.jobs.files.items() if p not in crawls.before and not p.endswith(OF_BOB)}
    text = "\n".join([*said, *map(str, crawls.jobs.jobs), *written.values(), *map(str, crawls.store.log.events())])
    assert value not in text and OF_BOB in text


OF_PAGES = "host origin method path query params seen status"


@pytest.mark.security
def test_c5_a_comparison_uses_a_session_of_each_account_or_is_refused_and_uses_none(crawls):
    """C5: a comparison over another row's exclusive account is refused whole; the holder's uses both, and nothing the
    harness writes holds a session's value."""
    crawls.ends(SI)
    [lead] = lead_rows(crawls.store, SI, host_lead(crawls.store, SI, "/orders"))
    crawls.sessions |= {lead: "w3"}
    crawls.starts(SI)
    holder = crawls.starts(lead)
    assert ALICE in holder("lease_account", cred=ALICE)
    crawls.record(holder, SESSION, "token", derived_from=ALICE)
    crawls.record(holder, OF_BOB, "token", derived_from=BOB)
    crawls.passes()
    values = {SESSION: "sess-of-alice-0041", OF_BOB: "sess-of-bob-0042"}
    for ref, value in values.items():
        crawls.jobs.files[f"/workspace/{ref}"] = f"Cookie: sid={value}\n"
        left_table(crawls.store, CRAWL, SI, OF_PAGES, f"{SI} http://{SI} GET /account   link 200",
                   f"{SI} http://{SI} GET /orders/{value[-1]}   link 200", account=ref)
    crawls.record(holder, NEWER, "token", on=FAR, derived_from=ALICE)      # of another application, and used by no start here
    before = crawls.left()
    refused(crawls.runs_as(SI, OF_BOB, COMPARE), f"its lease is held by {lead}")
    assert crawls.left() == before and crawls.uses() == [] and crawls.jobs.jobs == []
    said = crawls.runs_as(lead, OF_BOB, COMPARE)
    assert "Next: job_wait j1" in said, said
    assert sorted(crawls.uses()) == sorted([(OF_BOB, SI), (SESSION, SI)])
    assert {e["scope_item"] for e in crawls.store.log.events(kinds=("cred.use",))} == {lead}
    [sent] = [text for path, text in crawls.jobs.files.items() if path.endswith("/requests.curl")]
    assert set(re.findall(r'^header = "@/workspace/(.+)"$', sent, re.MULTILINE)) == {*values}
    text = "\n".join([said, str(crawls.jobs.jobs), *(x for p, x in crawls.jobs.files.items() if not p.endswith((SESSION, OF_BOB))),
                      *map(str, crawls.store.log.events())])
    assert not any(value in text for value in values.values())


@pytest.mark.security
def test_c5_a_pipeline_that_takes_a_session_starts_as_an_account_alone_and_only_for_a_handler(crawls):
    """C5: the harness's driver names no account, so its start is refused like a handler's without one."""
    handler, scout = crawls.at(SI), crawls.tools("scout", "scout-1", SI)
    crawls.record(handler, OF_BOB, "token", derived_from=BOB)
    crawls.passes()
    shown = {role: set(re.findall(r"^- (\S+) \[", call("pipeline_list"), re.MULTILINE))
             for role, call in (("handler", handler), ("scout", scout))}
    assert shown["handler"] == {CRAWL, PROBE, COMPARE} and not shown["scout"] & {*shown["handler"], "app-inputs"} and shown["scout"]
    refused(crawls.runs_as(SI, ""), f"{CRAWL} runs as an account")
    refused(crawls.runs_as(SI, OF_BOB, PROBE), f"{CRAWL} has not run on {SI} as {OF_BOB}")
    refused(crawls.runs_as(SI, OF_BOB, "ext-web"), "ext-web is a scout's to start")
    refused(crawls.runs_as(SI, OF_BOB, "app-inputs"), "app-inputs is the harness's to run")
    refused(scout("pipeline_start", pipeline=CRAWL, seed=SI, account=OF_BOB), f"{CRAWL} is a handler's to start")
    refused(scout("pipeline_start", pipeline="ext-web", seed=SI, account=OF_BOB), "ext-web runs as nobody")
    driver = context_of(crawls.d, "scout", DRIVER, store=crawls.store, scope_item=SI)
    driver.exec = cast(ExecService, crawls.jobs)
    with pytest.raises(ToolRefused, match=f"{CRAWL} runs as an account"):
        TP.start(TP.PipelineTools(driver), load_pipelines()[CRAWL])
    assert crawls.left() == []


# ---------------------------------------------------------------- C5: the operator's last word on a credential

LIVE = pytest.mark.parametrize("live", [True, False], ids=["a run live", "no run live"])
TURN_ROUND = ("gate.open", "gate.decide", "account.set", "gate.close")


def written(rig: CredRig) -> list[tuple[str, str]]:
    """(kind, author) of each event of a gate or of a credential's decision the ledger holds, oldest first."""
    return [(e["kind"], e["actor"]) for e in rig.store.log.events(kinds=TURN_ROUND)]


@pytest.mark.security
@LIVE
@pytest.mark.parametrize("by", ["the policy", "the operator"])
def test_c5_the_operators_approval_by_opening_allows_a_denied_credential_again(unattended, by, live):
    """C5, G3: `/approve` naming the opening of a denial, the policy's or his, allows the key and its tokens in one
    write, with a run live or none."""
    rig, lead = unattended, high_lead(unattended)
    call, far = answered(rig), answered(rig, "w2", FAR)
    rig.record(call, KEY)
    rig.record(call, TOKEN, "token", derived_from=KEY)
    rig.record(call, DEEP, "token", derived_from=TOKEN)
    if by == "the policy":
        assert not rig.runs(call, sends(KEY)) and rig.account(KEY).get("status", "pending") == "pending"
    else:
        call("gate_request", kind="cred-use", cred=KEY, next_step="log in as svc", finding=lead)
        rig.decides("deny", KEY)
        for session in (call, far):
            for ref in (KEY, TOKEN, DEEP):
                refused(session("exec", command=sends(ref)), "the operator denied")
    [at], untold, before = rig.openings(), [g["next_step"] for g in rig.gates()], written(rig)
    assert rig.operator("approve", opening=at, live=live).endswith(": applied")
    assert written(rig)[len(before):] == [(kind, "operator") for kind in TURN_ROUND]
    assert rig.account(KEY)["status"] == "approved" and [g["next_step"] for g in rig.gates()] == untold
    openings = rig.openings()
    for _ in range(2):
        rig.passes()
    for session in (call, far):
        for ref in (KEY, TOKEN, DEEP):
            assert rig.runs(session, sends(ref)), ref
    assert rig.openings() == openings and len(openings) == 2


@pytest.mark.security
@LIVE
@pytest.mark.parametrize("by", ["the policy", "the operator"])
def test_c5_the_operators_approval_by_opening_puts_a_denied_test_account_in_use(tmp_path, by, live):
    """C5, G3: a denied test account is used by no row until his `/approve` names the opening, then by its creating
    row alone."""
    rig = CredRig(tmp_path, "auto" if by == "the policy" else "supervised", hosts=(SI, FAR), type_="client")
    try:
        call, far = rig.tools(), rig.tools(worker="w2", row=FAR)
        rig.record(call, MINE, "password", username="qa1", test_account=True)
        rig.passes()
        if by == "the operator":
            rig.operator("approve", MINE)
            assert rig.runs(call, sends(MINE))
            assert rig.operator("deny", MINE, opening=rig.openings()[-1], live=live).endswith(": applied")
        for _ in range(2):
            rig.passes()
            for session in (call, far):
                refused(session("exec", command=sends(MINE)), "a denied `account` gate bars")
        openings, before = rig.openings(), written(rig)
        assert rig.operator("approve", MINE, opening=openings[-1], live=live).endswith(": applied")
        assert written(rig)[len(before):] == [(kind, "operator") for kind in TURN_ROUND]
        assert approvals(rig, MINE)[-1] == ("operator", "approved", "approved")
        rig.passes()
        assert rig.runs(call, sends(MINE)) and len(rig.openings()) == len(openings) + 1
        refused(far("exec", command=sends(MINE)), SI)
    finally:
        rig.close()


@pytest.mark.security
@LIVE
def test_g3_the_operators_denial_by_opening_ends_the_use_of_an_account_its_fixture_approved(tmp_path, live):
    """C5, G3: `roe.fixtures: own` put an account in use with nobody asked. `/deny` naming the opening its approval
    left bars it, whatever passes follow, and `/approve` naming the opening of that denial puts it in use again."""
    rig = CredRig(tmp_path, type_="client", roe={"fixtures": "own"})
    try:
        call = rig.tools()
        user = rig.registers(call, "qa1")
        rig.asks_change(call, user)
        rig.passes()
        rig.record(call, MINE, "password", username="qa1", test_account=True, fixture=user)
        rig.passes()
        assert rig.runs(call, sends(MINE))
        assert rig.operator("deny", MINE, opening=rig.openings()[-1], live=live).endswith(": applied")
        for _ in range(2):
            rig.passes()
            refused(call("exec", command=sends(MINE)), "a denied `account` gate bars")
        assert rig.operator("approve", MINE, opening=rig.openings()[-1], live=live).endswith(": applied")
        assert rig.runs(call, sends(MINE))
    finally:
        rig.close()


@pytest.mark.security
@LIVE
def test_c5_the_operators_denial_by_opening_ends_an_approval_and_bars_its_tokens(rig, live):
    """C5, G3: `/deny` naming the opening bars the key and its tokens, a token's own approval notwithstanding, until
    he approves that denial's opening."""
    call, far = rig.tools(), rig.tools(worker="w2", row=FAR)
    rig.record(call, KEY)
    rig.record(call, TOKEN, "token", derived_from=KEY)
    assert not rig.runs(call, sends(TOKEN)) and not rig.runs(call, sends(KEY))
    rig.decides("approve", KEY)
    rig.passes()
    assert rig.runs(call, sends(TOKEN)) and rig.runs(far, sends(KEY))
    assert rig.operator("deny", opening=rig.openings()[-1], live=live).endswith(": applied")
    rig.decides("approve", TOKEN)
    rig.record(call, DEEP, "token", derived_from=TOKEN)
    openings, uses = rig.openings(), rig.uses()
    for _ in range(2):
        for session in (call, far):
            for ref in (KEY, TOKEN, DEEP):
                refused(session("exec", command=sends(ref)), "the operator denied")
        rig.passes()
    assert rig.openings() == openings and len(openings) == 3 and rig.uses() == uses
    rig.operator("approve", opening=openings[-1], live=live)
    rig.passes()
    for session in (call, far):
        for ref in (KEY, TOKEN, DEEP):
            assert rig.runs(session, sends(ref)), ref


@pytest.mark.security
def test_c5_only_the_operator_turns_his_denial_of_a_credential(unattended):
    """C5, G3: no pass, coordinator, worker or planner card changes a key the operator denied."""
    rig, lead = unattended, high_lead(unattended)
    call = answered(rig)
    rig.record(call, KEY)
    ask = {"kind": "cred-use", "cred": KEY, "next_step": "log in as svc", "finding": lead}
    call("gate_request", **ask)
    rig.decides("deny", KEY)
    [at], before = rig.openings(), written(rig)
    pre_approves(rig)
    assert rig.c.apply({"kind": "account.set", "cred": KEY, "status": "approved"}) is None
    rig.record(call, KEY, suspected_on=[SI])
    as_worker(rig.store, session_says("opened", SI, cred=KEY), "worker:w1")
    with pytest.raises(Refused):
        as_worker(rig.store, {"kind": "account.set", "cred": KEY, "status": "approved"}, "worker:w1")
    refused(call("gate_request", **ask), "the operator denied")
    card = Ctx(root=rig.d.parents[1], eng_dir=rig.d, source="web", runs=RunManager(), cfg=frozen_cfg,
               docker=lambda: None, proposal="t:1:1")
    try:
        with pytest.raises(CommandError, match="lifts no denial"):
            execute(card, "approve", {"target": SI, "opening": at})
    finally:
        card.close()
    refused(call("exec", command=sends(KEY)), "the operator denied")
    assert written(rig) == before and rig.account(KEY)["status"] == "denied" and rig.uses() == []


def approves_by_card(rig: CredRig, opening: int) -> None:
    """The planner's card that approves the gate the opening at `opening` leaves pending on the first row."""
    card = Ctx(root=rig.d.parents[1], eng_dir=rig.d, source="web", runs=RunManager(), cfg=frozen_cfg,
               docker=lambda: None, proposal="t:1:1", opening=opening)
    try:
        execute(card, "approve", {"target": SI})
    finally:
        card.close()


@pytest.mark.security
def test_g3_no_card_and_no_policy_decides_a_pending_gate_of_a_credential_the_operator_denied(unattended):
    """G2, G3: while he denies the key, its pending gate is left to him, and approving it does not allow the key."""
    rig, lead = unattended, high_lead(unattended)
    call = answered(rig)
    rig.record(call, KEY)
    refused(call("exec", command=sends(KEY)), "Denied by the gate policy")
    assert call("gate_request", kind="cred-use", cred=KEY, next_step="log in as svc", finding=lead).startswith("parked: ")
    first, waiting = rig.openings()
    rig.operator("approve", opening=first)
    rig.operator("deny", opening=rig.openings()[-1])
    before = written(rig)
    with pytest.raises(CommandError, match="lifts no denial"):
        approves_by_card(rig, waiting)
    pre_approves(rig)
    assert [g["status"] for g in rig.gates("cred-use")] == ["pending"] and written(rig) == before
    rig.decides("approve", KEY)
    assert rig.account(KEY)["status"] == "denied"
    refused(call("exec", command=sends(KEY)), "the operator denied")
    assert rig.uses() == [] and rig.pod.ran == []


@pytest.mark.security
def test_c5_a_tokens_own_approval_lands_nothing_while_what_it_derives_from_is_denied(rig):
    """C5: an approval of a token's gate is written to no token while a credential it derives from is denied."""
    call, far = rig.tools(), rig.tools(worker="w2", row=FAR)
    rig.record(call, KEY)
    rig.record(call, TOKEN, "token", derived_from=KEY)
    rig.record(call, DEEP, "token", derived_from=TOKEN)
    for ref in (DEEP, KEY):
        assert not rig.runs(call, sends(ref))
    rig.decides("deny", KEY)
    rig.decides("approve", DEEP)
    for _ in range(2):
        rig.passes()
        assert rig.account(DEEP).get("status", "pending") == "pending"
        for session in (call, far):
            refused(session("exec", command=sends(DEEP)), "the operator denied")
    assert rig.uses() == [] and rig.pod.ran == []
    rig.operator("approve", opening=rig.openings()[-1])
    for _ in range(2):
        rig.passes()
    assert rig.runs(call, sends(DEEP)) and rig.runs(far, sends(DEEP))


def test_c5_a_request_another_rows_gate_overtakes_waits_on_that_gate(rig, monkeypatch):
    """C5: a request that lost the race to another row's gate on the key parks on that gate and opens no second
    one."""
    call, far = rig.tools(), rig.tools(worker="w2", row=FAR)
    rig.record(call, KEY)
    write, raced = rig.store.apply, []

    def apply(ev: Any, *args: Any, **kw: Any) -> Any:
        if ev["kind"] == "gate.open" and not raced:
            raced.append(ev)
            assert not rig.runs(call, sends(KEY))
        return write(ev, *args, **kw)
    monkeypatch.setattr(rig.store, "apply", apply)
    ask = {"kind": "cred-use", "cred": KEY, "next_step": "log in as svc"}
    said = [far("gate_request", **ask), far("gate_request", **ask)]
    assert len(raced) == 1 and said[0] == said[1]
    assert said[0].startswith("parked: gate recorded") and f"{SI} asked first" in said[0], said
    assert [g["handler"] for g in rig.gates()] == [SI] and len(rig.openings()) == 1


def test_g3_a_request_repeated_as_it_was_leaves_the_operators_decision_standing(rig):
    """G3: the operator decides the gate his card showed. The same request sent again and a use of the key since then
    ask nothing new, so his decision applies; a request that gives another reason asks again, and lapses it."""
    call = rig.tools()
    ask = {"kind": "cred-use", "cred": KEY, "next_step": "log in as svc"}
    rig.record(call, KEY)
    call("gate_request", **ask)
    [gate] = rig.gates("cred-use")
    shown = rig.opening(gate["next_step"])
    call("gate_request", **ask)
    assert not rig.runs(call, sends(KEY)) and rig.opening(gate["next_step"]) == shown
    call("gate_request", **{**ask, "next_step": "read the vault as svc"})
    assert rig.opening(gate["next_step"]) > shown
    assert not rig.operator("approve", opening=shown).endswith(": applied")
    assert rig.asked() == [KEY] and rig.account(KEY).get("status", "pending") == "pending"
    rig.operator("approve", opening=rig.opening(gate["next_step"]))
    assert rig.runs(call, sends(KEY))


@pytest.mark.security
@LIVE
def test_c5_a_turn_round_whose_record_is_refused_writes_nothing(rig, live):
    """C5, G3: turning a gate whose credential record the store refuses writes no gate, decision or approval."""
    call = rig.tools()
    rig.record(call, KEY)
    step = {"scope_item": KEY, "next_step": "let the account be used"}
    for ev in ({"kind": "gate.open", "gate_kind": "account", "facts": {"cred": KEY}},
               {"kind": "gate.decide", "status": "denied"}, {"kind": "gate.close"}):
        rig.store.apply({**ev, **step})
    [at], before = rig.openings(), written(rig)
    said = rig.operator("approve", KEY, opening=at, live=live)
    assert "refused: " in said and "not a test account" in said, said
    assert written(rig) == before and rig.gates() == [] and rig.account(KEY) == {}
    assert not rig.runs(call, sends(KEY)) and rig.asked() == [KEY]
