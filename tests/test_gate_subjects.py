"""What stands of each thing a decision can be made on (`gate_ask.SUBJECTS`), read as the guards read it
(`gate_ask.stands`): one rule of precedence for all, each within its own reach (`docs/security.md` G3)."""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any

import pytest
from fixtures.ledger_seed import gate_decide, gate_open, mk

from magi.state import gate_ask as GA
from magi.state import gates as GT

pytestmark = pytest.mark.security

OWN, LEAD, OTHER = "10.0.0.5", "http://10.0.0.5:8080", "10.0.0.6"        # the asking row, a row of its host, another host's
NOW, END = "2026-12-04T10:00:00Z", "2026-12-04T10:30:00Z"


@dataclass(frozen=True)
class Named:
    """A gate that names one value of a subject (`opening`: its kind and its fields), the rows its decision speaks
    for, and whether the gate policy's decision of it counts."""
    value: str
    opening: tuple[str, dict[str, Any]]
    speaks_for: tuple[str, ...]
    policy: bool = True


NAMED = {
    GA.BURST: Named("/login", ("noise", {"facts": {"burst": ["/login"]}}), (OWN, LEAD)),
    GA.BUILD: Named("CVE-2026-1111", ("state-change", {"facts": {"build": ["CVE-2026-1111"]}}), (OWN, LEAD)),
    GA.STAYS: Named("order", ("state-change-own", {"facts": {"fixture": "fx-1", "stays": ["order"]}}), (OWN, LEAD), policy=False),
    GA.FIXTURE: Named("fx-1", ("state-change-own", {"facts": {"fixture": "fx-1"}}), (OWN,)),
    GT.CHECK: Named("sha256:aa http://10.0.0.5", ("check", {"facts": {"check": ["sha256:aa http://10.0.0.5"]}}), (OWN, LEAD, OTHER)),
    GT.CRACK: Named("hashes.txt", ("operator", {"ask": "crack", "facts": {"target": "hashes.txt"}}), (OWN,)),
    GA.LOCKOUT: Named(GA.lockout_key("corp.lab", "alice"), ("noise", {"facts": {"lockout": GA.lockout_values([("corp.lab", "Alice", END)])}}),
                      (OWN, LEAD, OTHER)),
}


@pytest.mark.parametrize("name", NAMED)
def test_g3_of_each_subject_the_operators_last_word_stands_over_the_policys_for_the_rows_it_speaks_for(tmp_path, name):
    """The policy's word stands, where it counts, until the operator gives one; then his latest does, whatever the
    policy decides after it. A row the decision does not speak for is told nothing."""
    n = NAMED[name]
    kind, fields = n.opening
    with mk(tmp_path) as s:
        turns = [("approved", None), ("denied", "operator"), ("approved", None), ("approved", "operator"), ("denied", "operator")]
        if name == GT.CRACK:                                        # no policy decides one
            turns = [t for t in turns if t[1]]
        for i in range(len(turns)):
            gate_open(s, OWN, f"step {i}", kind, **fields)
        his: tuple[str, bool] | None = None
        for i, (status, actor) in enumerate(turns):
            gate_decide(s, OWN, status, f"step {i}", actor=actor)
            his = (status, False) if actor else his
            stands = his or ((status, True) if n.policy else None)
            said = GT.recorded(s, lambda h: {row: GA.stands(h, name, n.value, row, NOW) for row in (OWN, LEAD, OTHER)})
            assert {row: w and (w.status, w.by_policy) for row, w in said.items()} == {
                row: stands if row in n.speaks_for else None for row in said}, i
        assert GT.recorded(s, lambda h: GA.stands(h, name, "another", OWN, NOW)) is None


def test_g3_every_subject_whose_decisions_a_guard_reads_from_the_history_is_held_to_the_rule():
    """A new subject has its row above, but for a credential, whose decision its account row holds, and what no guard
    reads."""
    assert {*NAMED} == {*GA.SUBJECTS} - {GA.CRED, GA.ENDPOINT, GA.OBJECT, GA.CLEANUP}


def test_g3_a_lockouts_decision_speaks_until_the_end_it_names_and_an_older_longer_one_takes_over(tmp_path):
    n = NAMED[GA.LOCKOUT]
    with mk(tmp_path) as s:
        for step, status, until in (("long", "approved", END), ("short", "denied", "2026-12-04T10:10:00Z")):
            gate_open(s, OWN, step, "noise", facts={"lockout": GA.lockout_values([("corp.lab", "Alice", until)])})
            gate_decide(s, OWN, status, step, actor="operator")

        def at(minute: str) -> str | None:
            word = GT.recorded(s, lambda h: GA.stands(h, GA.LOCKOUT, n.value, OWN, f"2026-12-04T10:{minute}:00Z"))
            return word and word.status
        assert [at(m) for m in ("00", "09", "10", "29", "30")] == ["denied", "denied", "approved", "approved", None]
