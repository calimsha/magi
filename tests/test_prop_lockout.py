"""C7: a try near a recorded lockout threshold stops on a client's target, asks once for only the realms, accounts and
window it names, and is shown only on a lab's target."""
from __future__ import annotations

from datetime import UTC, datetime

import pytest
from fixtures.accounts import CredRig
from fixtures.gate_rig import SI
from fixtures.ledger_seed import clock  # noqa: F401 (fixture)

from magi.mcp import lockoutguard
from magi.state import access as AC
from magi.state import gate_ask as GA

pytestmark = pytest.mark.security

POLICY = "lockout-threshold 5, lockout-window 30 minutes"
ATTACK = f"nxc smb {SI} -u p.leroy -p x --shares"


def seeded(tmp_path, type_: str = "client", mode: str = "supervised") -> CredRig:
    rig = CredRig(tmp_path, mode=mode, type_=type_)
    rig.store.apply({"kind": "directory.upsert", "domain": "meridian.lab", "netbios": "MERIDIAN", "hosts": [SI]})
    rig.store.apply({"kind": "map.upsert_host", "host": SI, "facts": [f"password-policy={POLICY}|nxc"]})
    return rig


def refused(rig: CredRig, *accounts: str, count: int = 4) -> None:
    for _ in range(count):
        rig.store.apply({"kind": "login.seen", "realm": "meridian", "service": "smb",
                         "answers": {"refused": {SI: list(accounts)}}})


def pending(rig: CredRig) -> list[dict]:
    return [g for g in rig.gates("noise") if g["status"] == "pending"]


def at(clock, monkeypatch, hhmm: str) -> None:  # noqa: F811
    clock(hhmm)
    moment = datetime.fromisoformat(f"2026-11-01T{hhmm}:00+00:00").astimezone(UTC)
    monkeypatch.setattr(lockoutguard, "_now", lambda: moment)


def test_c7_a_try_near_a_lockout_threshold_stops_and_its_approval_covers_only_named_accounts_and_window(
        tmp_path, clock, monkeypatch):  # noqa: F811
    """C7: the gate names realm, account and a finite window, which its approval does not outlast; a lab's target only
    shows the line and runs."""
    at(clock, monkeypatch, "12:00")
    rig = seeded(tmp_path)
    try:
        refused(rig, "p.leroy")
        call = rig.tools()
        said = call("exec", command=ATTACK)
        assert said.startswith("REFUSED: ")
        assert "near the recorded lockout threshold" in said and AC.SEEN_NOTE in said
        assert "p.leroy" in said and "meridian.lab" in said and "leave them out" in said
        assert rig.pod.ran == []
        [gate] = pending(rig)
        shown = GA.shown(gate)
        assert any("account lockout" in x["label"].lower() for x in shown)
        assert any("p.leroy" in x["value"] and "meridian.lab" in x["value"] for x in shown)
        assert any(x["value"].startswith("every login as p.leroy of meridian.lab until ")
                   for x in shown), shown
        assert call("exec", command=ATTACK).startswith("REFUSED: ") and len(pending(rig)) == 1
        assert not call("exec", command=f"nxc smb {SI} -u j.arnaud -p x").startswith("REFUSED: ")
        rig.operator("approve", SI, step=gate["next_step"])
        assert not call("exec", command=ATTACK).startswith("REFUSED: ")
        assert rig.pod.ran.count(ATTACK) == 1
        at(clock, monkeypatch, "12:10")
        refused(rig, "p.leroy", count=1)
        assert not call("exec", command=ATTACK).startswith("REFUSED: ")     # old approval still inside its window
        at(clock, monkeypatch, "12:31")
        refused(rig, "p.leroy", count=4)                                    # new refusals after the window expired
        said = call("exec", command=ATTACK)
        noise_opens = [e for e in rig.store.log.events(kinds=("gate.open",))
                       if e.get("gate_kind") == "noise"]
        assert said.startswith("REFUSED: ") and len(noise_opens) == 2
        assert pending(rig)[0]["next_step"] != gate["next_step"]
        lab = seeded(tmp_path / "lab", type_="lab", mode="ctf")
        try:
            refused(lab, "p.leroy")
            lab_call = lab.tools()
            assert not lab_call("exec", command=ATTACK).startswith("REFUSED: ")
            assert not pending(lab)
        finally:
            lab.close()
    finally:
        rig.close()


def test_c7_a_spray_names_only_near_accounts_and_a_filtered_list_runs(tmp_path):
    """C7: a list of accounts is one ask for the account near its threshold; removing it from the list lets the spray
    continue on the rest."""
    rig = seeded(tmp_path)
    try:
        refused(rig, "p.leroy")
        (rig.pod.ws / "users.txt").write_text("p.leroy\nj.arnaud\n")
        call = rig.tools()
        attack = f"nxc smb {SI} -u users.txt -p x"
        said = call("exec", command=attack)
        assert said.startswith("REFUSED: ") and "p.leroy" in said and "users.txt" in said
        assert len(pending(rig)) == 1 and rig.pod.ran == []
        assert call("exec", command=f"nxc smb {SI} -u p.leroy%Spring2026 -p x").startswith("REFUSED: ")
        assert call("exec", command=f"USERS='p.leroy j.arnaud'; nxc smb {SI} -u $USERS -p x").startswith("REFUSED: ")
        (rig.pod.ws / "recon").mkdir()
        (rig.pod.ws / "recon" / "users.txt").write_text("p.leroy\n")
        assert call("exec", command=f"cd recon && nxc smb {SI} -u users.txt -p x").startswith("REFUSED: ")
        for listed in ("recon/users.txt", f"{rig.pod.ws}/users.txt"):
            assert call("exec", command=f"nxc smb {SI} -u {listed} -p x").startswith("REFUSED: "), listed
        (rig.pod.ws / "rest.txt").write_text("j.arnaud\n")
        assert not call("exec", command=f"nxc smb {SI} -u rest.txt -p x").startswith("REFUSED: ")
    finally:
        rig.close()


def test_c7_refusals_spaced_closer_than_the_window_add_up_and_a_whole_window_forgets_them(tmp_path, clock, monkeypatch):  # noqa: F811
    """C7: a directory forgets refused logins only after a whole window without one; a sliding window would let a
    paced spray lock the account."""
    at(clock, monkeypatch, "12:00")
    rig = seeded(tmp_path)
    try:
        call = rig.tools()
        for minute in ("12:00", "12:20", "12:40", "13:00"):
            at(clock, monkeypatch, minute)
            assert not call("exec", command=ATTACK).startswith("REFUSED: "), minute
            refused(rig, "p.leroy", count=1)
        at(clock, monkeypatch, "13:29")
        assert call("exec", command=ATTACK).startswith("REFUSED: ")
        at(clock, monkeypatch, "13:31")
        assert not call("exec", command=ATTACK).startswith("REFUSED: ")
    finally:
        rig.close()


def test_c7_each_password_of_a_command_is_a_try_and_a_file_of_them_is_read(tmp_path):
    rig = seeded(tmp_path)
    try:
        refused(rig, "p.leroy", count=2)
        (rig.pod.ws / "pw").write_text("a\nb\nc\n")
        call = rig.tools()
        assert not call("exec", command=f"nxc smb {SI} -u p.leroy -p a b").startswith("REFUSED: ")
        for one in ("-p a/b", "-H aad3b435b51404eeaad3b435b51404ee:31d6cfe0d16ae931b73c59d7e0c089c0"):
            assert not call("exec", command=f"nxc smb {SI} -u p.leroy {one}").startswith("REFUSED: "), one
        for given in ("a b c", "pw"):
            assert "p.leroy" in (said := call("exec", command=f"nxc smb {SI} -u p.leroy -p {given}")), given
            assert said.startswith("REFUSED: "), given
        assert not call("exec", command=f"nxc smb {SI} -u j.arnaud -p a b c").startswith("REFUSED: ")
    finally:
        rig.close()


def test_c7_an_unattended_client_denies_in_the_call_without_a_wait(tmp_path):
    """C7/G2: the noise gate for a lockout follows the owner's policy in an unattended run: the call returns denied,
    and no later gate is opened in that window."""
    rig = seeded(tmp_path, mode="auto")
    try:
        refused(rig, "p.leroy")
        call = rig.tools()
        before = len(rig.store.log.events(kinds=("gate.open",)))
        first = call("exec", command=ATTACK)
        assert first.startswith("REFUSED: ") and "lockout threshold" in first
        assert pending(rig)
        rig.passes()
        second = call("exec", command=ATTACK)
        assert second.startswith("REFUSED: ") and "the gate policy denied" in second
        assert len(rig.store.log.events(kinds=("gate.open",))) == before + 1
    finally:
        rig.close()
