"""The planner's answer to a row's default stage (`state/fold/stages.py`): when it is a card or a record, and when
the stage a hand-back named starts before that answer (ADR-0062)."""

import asyncio
import json
from pathlib import Path

import pytest
from fixtures.assistant import ScriptedRt, called
from fixtures.commands import operator_ctx
from fixtures.coordinator import (
    SI,
    FakePlanner,
    calls_of,
    decided,
    hold_in_turn,
    idle_runtime,
    lab,
    open_gate,
    result_read,
    steer,
)
from fixtures.ledger_seed import planned, ret, seed, spawn, turned
from fixtures.planner_session import _direct, _planner, _turn, _turn_records
from fixtures.planner_stage import _directed, _read
from fixtures.runtime import fake_hub  # noqa: F401 -- the planner's turn is served from the in-memory hub

from magi.commands import REGISTRY, CommandError, execute
from magi.commands import console as CON
from magi.commands.cards import PROPOSABLE, checker
from magi.coordinator import directives as DR
from magi.coordinator import stages as ST
from magi.coordinator import turns as TU
from magi.engagement import threads as TH
from magi.state import EventStore, Refused
from magi.state import staged as SG

OBJECTIVE, STOP = "Fingerprint the admin panel behind the login", "its framework and version known"


def test_in_supervised_mode_a_replace_is_a_card_and_a_keep_is_the_planners_record():
    """docs/security.md, O4: in `supervised` mode a replace is the card that runs the operator's own `/stage`, bound
    to the record it answers; a keep is never a card."""
    cfg = {"coordinator": {"planner_session": "direct", "planner_directs": ["stage"]}}
    replace = {"row": SI, "how": "replace", "of": 7, "objective": OBJECTIVE, "stop": STOP, "facets": ["FT-1"]}
    card = DR.carded("stage", cfg, DR.SUPERVISED, replace)
    assert card is not None and DR.applies("stage", cfg, DR.SUPERVISED, replace) is None
    assert card.line(replace) == f'/stage {SI} --of=7 --facets=FT-1 --stop="{STOP}" {OBJECTIVE}'
    slug, raw, _ = CON.parse(card.line(replace))
    parsed = REGISTRY[slug].parse(raw)
    assert (slug, *(getattr(parsed, k) for k in ("of", "facets", "amend"))) == ("stage", 7, ["FT-1"], False)
    assert slug in PROPOSABLE
    keep = {"row": SI, "how": "keep", "of": 7}
    assert DR.carded("stage", cfg, DR.SUPERVISED, keep) is None and DR.applies("stage", cfg, DR.SUPERVISED, keep)


STEP = "write a marker (one file): then  remove it"


def _supervised(tmp_path) -> tuple[Path, EventStore]:
    """A supervised lab whose SI holds an open facet, a standing order of the operator's, his denial of STEP and the
    stage its hand-back named."""
    d = lab(tmp_path, mode="supervised")
    s = seed(d, SI)
    s.apply({"kind": "facet.open", "scope_item": SI, "declared": "lab-methodology/ports", "subject": {"per": "row"},
             "closes": {"fact": "ports", "shape": "text"}, "title": "ports", "phase": "recon", "do": "settle ports",
             "skill": "lab-methodology", "digest": "a" * 8})
    s.apply({"kind": "order.add", "text": "no password guessing"}, actor="operator")
    spawn(s, SI, worker_id="worker:w1")
    open_gate(s, SI, "state-change", STEP)
    decided(s, SI, "denied")
    ret(s, SI, ending="handback", next_objective="map the API", next_stop_condition="mapped")
    return d, s


def _returned(s: EventStore) -> int:
    """The position of the newest hand-back."""
    last = s.log.last("handler.return")
    assert last is not None
    return last["seq"]


def _carded(d: Path, s: EventStore, *made: dict) -> tuple[list[str], list[dict]]:
    """What the planner reads of each `stage` call `made` about SI's default, and the cards its turn stored."""
    seen: list[str] = []
    given = {"row": SI, "of": _returned(s)}
    planner = _planner(_direct(ScriptedRt({"opus": called(*(("stage", {**given, **x}) for x in made), seen=seen)}),
                               "stage"), d)
    planner.check = checker(lambda: operator_ctx(d, EventStore(d)))
    wake = TU.pending(s)
    assert wake is not None
    turned(planner, s, wake)
    return seen, [p for r in _turn_records(d) for p in r.get("proposals") or ()]


def _approved(d: Path, s: EventStore, card: dict) -> tuple[str, str, list[dict]]:
    """The objective, stop condition and limits of SI's stage once the operator approved `card`."""
    slug, raw, _ = CON.parse(card["line"])
    assert (slug, raw) == (card["slug"], card["args"])                 # the line he reads is what his approval runs
    execute(operator_ctx(d, s), slug, raw, confirm="yes")
    entry = SG.entry(s.state, SI)
    assert entry is not None and SG.operators(entry)
    return entry["objective"], entry["stop_condition"], entry.get("limits") or []


def test_approving_a_stages_card_records_each_field_in_the_planners_own_words(tmp_path):
    """A quoted limit or `--stop` stays in its own field; a limit whose source does not resolve makes no card."""
    d, s = _supervised(tmp_path)
    objective = f"{OBJECTIVE} - limit (x): y, as its banner says --stop there"
    limits = [{"text": 'try no "password": none', "source": "O-1"}, {"text": "write nothing", "source": f"gate:{STEP}"}]
    replace = {"how": "replace", "objective": objective, "stop": f"{STOP} - limit (scope): z", "facets": ["FT-1"]}
    seen, cards = _carded(d, s, *({**replace, "limits": x} for x in ([{"text": "none", "source": "O-9"}], limits)))
    assert seen[0].startswith("REFUSED") and "no active standing order" in seen[0], seen
    (card,) = cards
    assert '"write nothing"' in card["line"] and "gate:write a marker" in card["line"]
    assert _approved(d, s, card) == (objective, f"{STOP} - limit (scope): z", limits)
    s.close()


def test_approving_an_amend_with_no_note_changes_what_it_names_and_adds_no_words(tmp_path):
    """The hand-back's objective stays as it was: no missing note is written into it as "None"."""
    d, s = _supervised(tmp_path)
    _, (card,) = _carded(d, s, {"how": "amend", "stop": STOP})
    assert _approved(d, s, card) == ("map the API", STOP, [])
    s.close()


def test_a_typed_stage_keeps_its_words_and_takes_a_limit_only_under_a_source_that_resolves(tmp_path):
    d, s = _supervised(tmp_path)

    def typed(line: str) -> dict:
        slug, raw, _ = CON.parse(line)
        execute(operator_ctx(d, s), slug, raw)
        return SG.entry(s.state, SI) or {}
    entry = typed(f"/stage {SI} read the share - limit (§99): y{DR.STOP_MARK}read")
    assert (entry["objective"], entry["stop_condition"]) == ("read the share - limit (§99): y", "read")
    assert "limits" not in entry
    for source, taken in (("§99", False), ("§1", True)):
        limit = {"text": "stay on this host", "source": source}
        line = f"/stage {SI} --limits={json.dumps(limit, ensure_ascii=False)} read the share{DR.STOP_MARK}read"
        if taken:
            assert typed(line)["limits"] == [limit]
        else:
            with pytest.raises(CommandError, match="no section"):
                typed(line)
    s.close()


NAMED = {"next_objective": "map the API", "next_stop_condition": "mapped"}


def _after_a_hand_back(tmp_path, mode: str = "ctf", named: dict = NAMED):
    """A coordinator over a row that handed back `named`, the planner's turn on it still owed; also the runtime and
    the turnstile its sessions wait on."""
    d = lab(tmp_path, mode=mode)
    with EventStore(d) as s:
        seed(s, SI)
        spawn(s, SI, worker_id="worker:w1", stage="unwritten")
        ret(s, SI, ending="handback", **named)
    rt = idle_runtime()
    c = _directed(d, rt, FakePlanner())
    return c, rt, hold_in_turn(rt, "handler")


def _begun(c) -> list[tuple[str, str | None]]:
    """The objective and the reading of each start the coordinator recorded."""
    return [(e["objective"], e.get("read")) for e in c.store.log.events(0, ["handler.spawn"])[1:]]


async def _passes(c, n: int = 2) -> None:
    for _ in range(n):
        await c.tick()


async def _over(c, gate) -> None:
    """Every session let through to its end, and settled."""
    gate.turn(9)
    await c.effects.join()
    c.close()


@pytest.mark.parametrize(("mode", "named", "waits"), [("ctf", NAMED, False), ("ctf", {}, True), ("supervised", NAMED, True)])
def test_the_pass_after_a_hand_back_starts_the_stage_it_named_with_the_planners_turn_still_owed(
        tmp_path, mode, named, waits):
    c, _, gate = _after_a_hand_back(tmp_path, mode, named)

    async def go() -> None:
        await _passes(c, 1)
        assert TU.pending(c.store) is not None                     # no turn read the hand-back
        assert (_begun(c), ST.awaiting(c)) == (([], [SI]) if waits else ([("map the API", None)], []))
        _read(c.store)
        await _passes(c)
        begun, reading = _begun(c)[0]
        assert len(_begun(c)) == 1 and reading == ("turn" if waits else None)
        assert (begun == "map the API") is bool(named)
        await _over(c, gate)
    asyncio.run(go())


def test_an_open_card_of_the_planners_holds_its_row_outside_supervised_mode_until_the_operator_approves_it(tmp_path):
    """The planner answers the operator with a `/stage` card for a row whose hand-back named another stage."""
    c, _, gate = _after_a_hand_back(tmp_path)
    d, seen = c.eng_dir, []
    TH.post(d, "operator", "have the panel read next")
    line = f'/stage {SI} --stop="{STOP}" {OBJECTIVE}'
    planner = _planner(_direct(ScriptedRt({"opus": called(("propose", {"command": line, "why": "the panel first"}),
                                                          seen=seen)}), "stage"), d)
    planner.check = checker(lambda: operator_ctx(d, EventStore(d)))
    turned(planner, c.store, TU.Said())
    [card] = [p for r in _turn_records(d) for p in r.get("proposals") or ()]

    async def go() -> None:
        await _passes(c)
        assert (_begun(c), ST.awaiting(c)) == ([], [SI]), seen
        slug, raw, _ = CON.parse(card["line"])
        execute(operator_ctx(d, c.store), slug, raw, confirm="yes")
        await _passes(c)
        assert [o for o, _ in _begun(c)] == [OBJECTIVE]
        await _over(c, gate)
    asyncio.run(go())


def test_a_held_row_starts_no_stage_its_hand_back_named_until_the_operator_lets_it_go_on(tmp_path):
    c, _, gate = _after_a_hand_back(tmp_path)
    execute(operator_ctx(c.eng_dir, c.store), "hold", {"target": SI}, confirm="yes")

    async def go() -> None:
        await _passes(c)
        assert _begun(c) == [] and ST.awaiting(c) == []
        execute(operator_ctx(c.eng_dir, c.store), "reopen", {"target": SI}, confirm="yes")
        await _passes(c)
        assert _begun(c) == [("map the API", None)]
        await _over(c, gate)
    asyncio.run(go())


@pytest.mark.parametrize("when", ["before the pass", "while the start is decided"])
def test_a_stage_the_planner_writes_before_the_start_runs_in_place_of_the_one_the_hand_back_named(
        tmp_path, monkeypatch, when):
    """The planner's record that lands between the pass's look at the row and the write of its start sends that start
    back: the row starts once, on the planner's stage."""
    c, _, gate = _after_a_hand_back(tmp_path)

    def replaced() -> None:
        planned(c.store, SI, objective=OBJECTIVE, stop_condition=STOP)
    if when == "before the pass":
        replaced()
    else:
        brake = ST.brake

        def late(*a):
            monkeypatch.setattr(ST, "brake", brake)
            replaced()
            return brake(*a)
        monkeypatch.setattr(ST, "brake", late)

    async def go() -> None:
        await _passes(c, 3)
        assert _begun(c) == [(OBJECTIVE, "replaced")] and SG.entry(c.store.state, SI) is None
        await _over(c, gate)
    asyncio.run(go())


def test_a_planner_that_reads_the_hand_back_after_the_start_steers_the_session_and_stages_the_row_at_its_end(tmp_path):
    c, rt, gate = _after_a_hand_back(tmp_path)

    async def go() -> None:
        await _passes(c)
        await asyncio.sleep(0)
        (call,) = calls_of(rt, "handler")
        steer(c.store, SI, "leave the API, read the share", actor="planner")
        assert "read the share" in (result_read(call["steer_claim"]) or "")
        with pytest.raises(Refused, match="at work"):
            planned(c.store, SI, objective=OBJECTIVE, stop_condition=STOP)
        await _passes(c)
        assert _begun(c) == [("map the API", None)]                # the session goes on, and nothing starts beside it
        gate.turn()
        await c.effects.join()
        planned(c.store, SI, objective=OBJECTIVE, stop_condition=STOP)
        await _passes(c)
        assert [o for o, _ in _begun(c)] == ["map the API", OBJECTIVE]
        await _over(c, gate)
    asyncio.run(go())


def _answers(d, s, *made: dict) -> list[str]:
    """What the planner reads of each `stage` call `made` about SI, made in the turn the ledger owes it."""
    seen: list[str] = []
    _turn(_direct(ScriptedRt({"opus": called(*(("stage", {"row": SI, **given}) for given in made), seen=seen)}), "stage"),
          d, s)
    assert len(seen) == len(made)
    return seen


@pytest.mark.parametrize("carried", [{"limits": [{"text": "stay on this host", "source": "scope"}]},
                                     {"skill": "web-recon"}, {"note": "start with the login form"}, {"needs_gui": True}])
def test_a_keep_that_carries_any_of_the_stage_is_refused(tmp_path, carried):
    """A keep lets the default run as it is: one that carries a limit, or any other part of a stage, is refused and
    nothing is recorded, where the planner was told it was kept."""
    d = lab(tmp_path)
    s = seed(d, SI)
    spawn(s, SI, worker_id="worker:w1")
    ret(s, SI, ending="handback", next_objective="map the API", next_stop_condition="mapped")
    [said] = _answers(d, s, {"how": "keep", "of": _returned(s), **carried})
    assert said.startswith("REFUSED") and "a keep carries no stage" in said, said
    assert s.log.events(kinds=("coverage.stage",)) == []
    s.close()


def test_a_replace_names_an_open_facet_and_a_default_a_session_started_is_answered_no_more(tmp_path):
    d = lab(tmp_path)
    s = seed(d, SI)
    s.apply_many([{"kind": "facet.open", "scope_item": SI, "declared": f"lab-methodology/{n}", "subject": {"per": "row"},
                   "closes": {"fact": n, "shape": "text"}, "title": n, "phase": "recon", "do": f"settle {n}",
                   "skill": "lab-methodology", "digest": "a" * 8} for n in ("ports", "services")])
    s.apply({"kind": "facet.rule", "scope_item": SI, "rule_out": [{"id": "FT-2", "reason": "barred by the brief"}]},
            actor="planner")
    spawn(s, SI, worker_id="worker:w1")
    ret(s, SI, ending="handback", next_objective="map the API", next_stop_condition="mapped")
    of = _returned(s)
    replace = {"how": "replace", "of": of, "objective": OBJECTIVE, "stop": STOP}
    said = _answers(d, s, *({**replace, "facets": f} for f in ([], ["FT-2"], ["FT-1"])))
    assert [x.startswith("REFUSED") for x in said] == [True, True, False], said
    assert all("open facet" in x for x in said[:2]), said
    spawn(s, SI, worker_id="worker:w2", objective=OBJECTIVE, stop=STOP, stage="unwritten")
    open_gate(s, SI, "state-change", "write a marker")
    ret(s, SI, ending="parked")
    [late] = _answers(d, s, {"how": "keep", "of": of})
    assert late.startswith("REFUSED") and "answered already" in late, late
    assert [e["facets"] for e in s.log.events(kinds=("coverage.stage",))] == [["FT-1"]]
    s.close()
