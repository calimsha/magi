"""The sections a fold writes by the rows an event touches (`fold.TOUCHES`): the store persists only those rows, so a
fold that changes a row it did not name leaves the stored snapshot apart from a replay of the log."""
import copy

from fixtures.ledger_seed import (
    finding_event,
    mk,
    reopened,
    seed,
)

from magi.state import db
from magi.state.fold import FOLD, TOUCHES
from magi.state.models import parse_event
from magi.state.rules import MAP_SKEL, STATE_SKEL


def steps(s, *events, actor=None):
    """Apply each event, then check the tables equal the replay; a fold that touched a row it did not declare fails here."""
    for ev in events:
        s.apply(ev, actor=actor)
        assert s.verify(), f"{ev['kind']}: the stored snapshot differs from a replay"


def undeclared(s) -> list[str]:
    """The kinds in `s`'s log whose fold, replayed, changed a row its TOUCHES did not name (the store would not have
    written it)."""
    bad, st, mp = [], copy.deepcopy(STATE_SKEL), copy.deepcopy(MAP_SKEL)
    for e in s.log.events():
        ev = parse_event({k: v for k, v in e.items() if k not in ("seq", "ts")})
        before = copy.deepcopy((st, mp))
        declared = {n: None if k is None else set(k(st, mp, ev)) for n, k in TOUCHES[ev.kind].items()}
        FOLD[ev.kind](st, mp, ev, e["ts"])
        st["last_seq"] = e["seq"]
        for name in (*db.SECTIONS, db.GATES):
            if name in db.OBSERVED:
                continue
            old, new, spec = db.section_rows(*before, name), db.section_rows(st, mp, name), db.spec(name)
            if name not in declared:
                changed = old != new
            elif declared[name] is None:
                continue
            else:
                keep = declared[name]
                changed = ([r for i, r in enumerate(old) if spec.named(i, r) not in keep]
                           != [r for i, r in enumerate(new) if spec.named(i, r) not in keep])
            if changed:
                bad.append(f"{ev.kind}:{name}")
    return bad


def test_a_chain_link_is_written_by_its_from_to_and_via_when_it_is_updated_after_later_links(tmp_path):
    """A link recorded again is its row updated in place whatever its place in the chain, a link that differs in one
    of from, to and via is a row of its own, and a finding or credential it names is written on the row it names."""
    s = mk(tmp_path)
    seed(s, "h1", "h2")
    s.apply(finding_event("h1", "rce", "unsafe-eval"))
    s.apply({"kind": "finding.review", "id": "F-001", "verdict": "accept"})
    link = {"kind": "chainlink", "from": "h1", "to": "root@h2", "via": "ssh key", "finding": "F-001"}
    steps(s, link, {**link, "via": "password reuse"}, {**link, "to": "root@h3"}, {**link, "from": "h0"},
          {**link, "status": "hypothesis"},                                            # the first, after three more
          {**link, "via": "password reuse", "credential": "loot/pw"},
          {**link, "to": "root@h3", "finding": "F-001", "status": "confirmed"},
          {**link, "status": "failed"}, {**link, "credential": "evidence/id_rsa"})
    assert [(x["from"], x["to"], x["via"], x.get("status")) for x in s.state["attack_chain"]] == [
        ("h1", "root@h2", "ssh key", "failed"), ("h1", "root@h2", "password reuse", None),
        ("h1", "root@h3", "ssh key", "confirmed"), ("h0", "root@h2", "ssh key", None)]
    assert undeclared(s) == [] and s.verify()
    s = reopened(s, tmp_path)
    assert s.state["attack_chain"][0]["credential"] == "evidence/id_rsa"


def test_the_lists_with_no_key_column_are_written_by_position_and_a_release_changes_rows_among_later_ones(tmp_path):
    """A release of a guardrail block changes, in place, the blocks of that row among those recorded before and
    after others."""
    s = mk(tmp_path)
    seed(s, "h1", "h2")
    block = {"kind": "guardrail.add", "agent": "handler", "model": "m1", "task_class": "payload class"}
    steps(s,
          {"kind": "hop", "hop": "fallback", "scope_item": "h1", "from_binding": "glm", "binding": "opus"},
          {"kind": "hop", "hop": "rate-limited", "binding": "glm"},
          {**block, "scope_item": "h1"}, {**block, "scope_item": "h2", "model": "m2"}, {**block, "scope_item": "h1"},
          {"kind": "hop", "hop": "retired", "scope_item": "h2", "reason": "context 92%"},
          {"kind": "deliverable.review", "artifact": "/report.md", "round": 1, "verdict": "revise", "note": "thin"},
          {**block, "scope_item": "h2"},
          {"kind": "guardrail.release", "scope_item": "h1"},                          # rows 0 and 2, among 4
          {**block, "scope_item": "h1"},
          {"kind": "guardrail.release", "scope_item": "h2"},
          {"kind": "guardrail.release", "scope_item": "h1"},                          # the one added since
          {"kind": "deliverable.review", "artifact": "/report.md", "round": 2, "verdict": "accept"})
    assert [bool(g.get("released")) for g in s.state["guardrail_blocks"]] == [True] * 5
    s.apply({"kind": "steer", "scope_item": "h1", "text": "first"}, actor="operator")
    steps(s, {"kind": "steer", "scope_item": "h2", "text": "second"}, {"kind": "steer", "scope_item": "*", "text": "all"})
    assert [x["n"] for x in s.state["steers"]] == [1, 2, 3]
    assert undeclared(s) == [] and s.verify()
    s = reopened(s, tmp_path)
    assert [h["hop"] for h in s.state["hops"]] == ["fallback", "rate-limited", "retired"]
    assert [r["round"] for r in s.state["deliverable_reviews"]] == [1, 2]
