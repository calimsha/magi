"""Credentials and test accounts on the paths a run has: a session records what it found with `record_cred` and uses
it on a command line, and the accounts the operator provides are installed as a run start installs them. The
coordinator and the pod are those of `fixtures.gate_rig`."""
from __future__ import annotations

import asyncio
from collections.abc import Callable, Mapping
from pathlib import Path
from typing import Any

from fixtures.coordinator import SI
from fixtures.engyaml import with_provided
from fixtures.gate_rig import GateRig
from fixtures.ledger_seed import ret, spawn

from magi.coordinator import gates as G
from magi.coordinator import stages as ST
from magi.coordinator.startup import install_provided_creds
from magi.state.rows import find

FAR = "10.0.0.6"                 # the second host of an `AccountRig`
SECRET = "Winter-2026-Rain"      # an account's password as the operator's file holds it


def provided_ref(user: str) -> str:
    """The reference under which a password the operator provides for `user` is recorded."""
    return f"evidence/provided/{user}.password"


class CredRig(GateRig):
    def record(self, call: Callable[..., str], ref: str, type_: str = "ssh-key", *, on: str = SI, **given: Any) -> str:
        """The session of `call` records credential `ref`, found on `on`; the tool's reply."""
        said = call("record_cred", cred=ref, type=type_, found_on=on, **given)
        assert not said.startswith(("REFUSED", "ERROR")), said
        return said

    def uses(self) -> list[tuple[str, str]]:
        """(credential, destination) of each use the ledger holds, oldest first."""
        return [(e["cred"], e["target"]) for e in self.store.log.events(kinds=("cred.use",))]

    def asked(self) -> list[str]:
        """The credential each open `cred-use` gate asks about."""
        return [g["facts"]["cred"] for g in self.gates("cred-use")]

    def decides(self, word: str, ref: str) -> None:
        """The operator's `/word` on the pending `cred-use` gate that asks about credential `ref`."""
        [gate] = [g for g in self.gates("cred-use") if g["facts"]["cred"] == ref and g["status"] == "pending"]
        self.operator(word, gate["handler"], step=gate["next_step"])

    def registers(self, call: Callable[..., str], name: str, stays: str | None = None) -> str:
        """The session of `call` registers the user `name` it is about to create, or with `stays` an object of that
        type which it cannot remove; the fixture's id."""
        what, removal = (f"{stays} {name}", "nobody removes it") if stays else (f"test user {name}", f"delete {name}")
        says = {"removable": not stays, **({"type": stays} if stays else {})} if self.c.owner.unremovable == "operator" else {}
        said = call("record_fixture", what=what, where=f"http://{SI}/users", removal=removal, **says)
        assert not said.startswith(("REFUSED", "ERROR")), said
        return self.store.state["cleanup"][-1]["id"]

    def asks_change(self, call: Callable[..., str], fixture: str) -> None:
        """The session of `call` asks for the state change that creates `fixture`."""
        said = call("gate_request", kind="state-change", fixture=fixture, next_step=f"create {fixture}")
        assert not said.startswith(("REFUSED", "ERROR")), said

    def decides_change(self, word: str, fixture: str) -> None:
        """The operator's `/word` on the pending gate of the state change on `fixture`."""
        [gate] = [g for g in self.gates("state-change-own") if g["facts"]["fixture"] == fixture]
        self.operator(word, gate["handler"], step=gate["next_step"])

    def account(self, ref: str) -> Mapping[str, Any]:
        """The account row of credential `ref`, empty while it has none."""
        return find(self.store.state["accounts"], "cred", ref) or {}


class AccountRig(CredRig):
    """Two hosts, SI and FAR, each with a handler session in course (`w1`, `w2`). `provided` maps each user name whose
    password account the operator provides for both to how it is shared."""

    def __init__(self, tmp_path: Path, provided: Mapping[str, str], mode: str = "supervised", **kw: Any) -> None:
        super().__init__(tmp_path, mode, hosts=(SI, FAR), **kw)
        with_provided(self.d, *({"username": u, "secret_file": f"creds/{u}", "sharing": s} for u, s in provided.items()),
                      secret=f"{SECRET}\n")
        self.c.reload_engagement()
        install_provided_creds(self.c)
        self.sessions = {SI: "w1", FAR: "w2"}

    def starts(self, row: str) -> Callable[..., str]:
        """The next handler session of row `row`, `w1-2` after `w1`; its tools."""
        self.sessions[row] += "-2"
        spawn(self.store, row, worker_id=f"worker:{self.sessions[row]}")
        return self.at(row)

    def ends(self, row: str) -> None:
        ret(self.store, row, ending="handback")

    def at(self, row: str) -> Callable[..., str]:
        """The tools of the handler session that runs on row `row`."""
        return self.tools(worker=self.sessions[row], row=row)

    def passes(self) -> bool:
        """What a pass does about the accounts: drains swept, the gate pass, then the reactions due."""
        async def one() -> bool:
            await ST.sweep_drains(self.c)
            goes_on = await G.process_gates(self.c)
            self.c.react()
            return goes_on
        return asyncio.run(one())
