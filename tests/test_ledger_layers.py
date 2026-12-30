"""The layers' rule (`state/kinds.py`; `docs/security.md` R1): a kind's fold writes the sections of its own layer, and
its hooks read its own layer and those before it: terms, then knowledge, then operations. Control is written under the
pass's grant alone."""
import ast
from collections import Counter

import pytest
from fixtures.checklists import Coord, corpus, decl, scan
from fixtures.content import SRC
from fixtures.ledger_seed import folded, mk, seed
from fixtures.pod import MemoryPod
from fixtures.worker import mcp_over, text_caller, worker_ctx

from magi.state import db
from magi.state import facets as FC
from magi.state import facts as FT
from magi.state import gates as GT
from magi.state import kinds as K
from magi.state import models as M
from magi.state.fold import projection as PR
from magi.state.fold import registry as R


def _allowed(kind: str) -> set[str]:
    return set(K.ORDER[:K.ORDER.index(K.KINDS[kind].layer) + 1])


def test_every_kind_is_declared_once_with_a_class_and_writers_there_are():
    assert [n for n, c in Counter(k.name for k in K.TABLE).items() if c > 1] == []
    assert K.KINDS.keys() == M._KINDS
    assert {k.cls for k in K.TABLE} <= K.LAYERS.keys()
    assert {w for k in K.TABLE for w in k.writers} <= {K.COORDINATOR, K.OPERATOR, K.PLANNER, K.WORKER}


def test_a_writers_checks_are_of_kinds_the_table_gives_it():
    assert set(R.WORKER_KINDS) <= {k.name for k in K.TABLE if K.WORKER in k.writers}
    assert set(R.PLANNER_KINDS) <= {k.name for k in K.TABLE if K.PLANNER in k.writers}


def test_the_pass_grant_is_passed_by_the_lock_holders_alone():
    """Only files that take the coordinator's lock pass its grant, so no session's task can write control."""
    passing = {path.relative_to(SRC).as_posix() for path in SRC.rglob("*.py") if path != SRC / "state/store.py"
               for node in ast.walk(ast.parse(path.read_text(), str(path)))
               if isinstance(node, ast.Call) and any(k.arg == "grant" for k in node.keywords)}
    assert passing == {"coordinator/commands.py", "coordinator/loop.py", "coordinator/planner.py"}


def test_a_fold_touching_a_section_of_another_layer_is_refused_when_it_registers():
    """R1: whatever the kind, a fold that declares a section of another layer does not register."""
    plain = [n for n, s in db.SECTIONS.items() if not s.observed]
    for kind, k in K.KINDS.items():
        other = next(n for n in plain if db.layer(n) != k.layer)
        with pytest.raises(ValueError, match="of another layer"):
            R.fold(kind, **{other: R.WHOLE})
        mine = next(n for n in plain if db.layer(n) == k.layer)
        R.fold(kind, **{mine: R.WHOLE})           # the deco is not applied: nothing registers


@pytest.mark.security
def test_a_hook_is_handed_the_sections_of_its_layers_alone(tmp_path, monkeypatch):
    """R1: through the store's write, a term's admission sees no knowledge or operations section and no control counter,
    a fact's sees no operations; an operational kind's sees every layer."""
    s = seed(mk(tmp_path), "h1")
    seen: dict[str, tuple[set[str], set[str], set[str]]] = {}

    def watching(kind: str) -> None:
        real = R.ADMIT[kind]

        def hook(st, mp, ev):
            seen[kind] = (set(st), set(mp), set(st["control"]))
            return real(st, mp, ev)
        monkeypatch.setitem(R.ADMIT, kind, hook)
    for kind in ("goal.set", "map.upsert_host", "goal.met"):
        watching(kind)
    s.apply({"kind": "goal.set", "goal_kind": "result", "text": "the root flag of the box is read"},
            actor="operator")
    s.apply({"kind": "map.upsert_host", "host": "h1", "ports": ["80/tcp:http"]})
    s.apply({"kind": "goal.met", "id": "G-1", "note": "read it"}, actor="operator")
    assert seen.keys() == {"goal.set", "map.upsert_host", "goal.met"}
    for kind, (st, mp, control) in seen.items():
        layers = {db.layer(n) for n in st | mp if n != "last_seq"}
        assert layers <= _allowed(kind), (kind, layers)
        assert (set(db.COUNTER_COLUMNS) <= control) == (K.KINDS[kind].layer == K.OPERATIONS), kind
    assert "coverage" not in seen["goal.set"][0] and "coverage" not in seen["map.upsert_host"][0]
    assert not seen["goal.set"][1]
    assert {"coverage", "goals"} <= seen["goal.met"][0]


def test_a_facts_fold_and_the_rows_it_touches_read_its_layers_alone(tmp_path, monkeypatch):
    """R1: a facet answer whose fold and declared rows are handed no coverage still lays its fact on the row's
    map host."""
    kind = "facet.answer"
    real, keys = R.FOLD[kind], R.TOUCHES[kind]

    def fold(st, mp, ev, ts):
        hs, hm = R.handed(kind, st, mp)
        out = real(hs, hm, ev, ts)
        st.update((k, v) for k, v in hs.items() if k != "control")
        mp.update(hm)
        return out
    monkeypatch.setitem(R.FOLD, kind, fold)
    monkeypatch.setitem(R.TOUCHES, kind, {n: k if k is None else (lambda st, mp, ev, k=k: k(*R.handed(kind, st, mp), ev))
                                          for n, k in keys.items()})
    ctx = worker_ctx(tmp_path, "handler")
    s, call = ctx.store, text_caller(mcp_over(ctx, MemoryPod({"evidence/scan.txt": "every TCP port scanned"})))
    scan(Coord(s, corpus(tmp_path / "c", {"recon": [decl("tcp-scan", closes={
        "fact": "tcp-scan", "shape": "one-of", "values": ["all", "partial"]})]}, live=["recon"])))
    (f,) = FC.of(FC.row_of(s.state, "h1"))

    def laid() -> list[tuple[str, str]]:
        return [(x["what"], x["value"]) for h in folded(s)[1]["hosts"] for x in h.get("facts") or ()
                if x.get("method") == "answer"]
    call("record_answer", answers=[{"facet": f["id"], "value": "most of them", "evidence": "evidence/scan.txt"}])
    assert laid() == []
    call("record_answer", answers=[{"facet": f["id"], "value": "all", "evidence": "evidence/scan.txt"}])
    assert laid() == [(FT.name("tcp-scan"), "all")] and s.verify()


def test_an_admission_needing_a_projection_past_its_layers_is_refused(monkeypatch):
    """R1: refused when the projections are sealed, here a term's admission that needs the gate history (operations)."""
    monkeypatch.setitem(R.NEEDS, "goal.set", (GT.HISTORY,))
    with pytest.raises(ValueError, match="past terms"):
        PR.seal()
