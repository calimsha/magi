"""Coverage-row lifecycle: the readers of a row's state and flags, run over every state and flag (`ROWS`), and the
words each audience is told."""
import copy
import itertools
from typing import Any, get_args

import pytest
from fixtures.ledger_seed import mk, seed

from magi.state import Refused
from magi.state import lifecycle as LC
from magi.state.allocation import rank
from magi.state.fold import FOLD
from magi.state.metrics import metrics_from_snapshot
from magi.state.models import Verdict, parse_event
from magi.state.rules import check_protocol
from magi.state.views import debrief as VD
from magi.state.views import planner as VP
from magi.state.views import status as VS

SI = "10.0.0.5"
TS = "2026-01-01T00:00:00Z"
STATES = ("untouched", "in_progress", "covered", "deferred", "revisit")
DONE = ("covered", "deferred")
FLAGS = ("held", "steered", "policy_blocked", "decomposed")


def _rows() -> list[tuple[str, dict[str, Any]]]:
    out = []
    for state, *on in itertools.product(STATES, *[(False, True)] * len(FLAGS)):
        flags = [k for k, v in zip(FLAGS, on, strict=True) if v]
        if "steered" in flags and "held" not in flags:
            continue                                     # `steered` exists only under a hold
        r = {"state": state, "verdict": "not_reached", "attempts": 0, "note": "", "review": "none",
             "scope_item": SI} | dict.fromkeys(flags, True)
        out.append(("-".join([str(state), *flags]), r))
    return out


ROWS = _rows()


# ---------------------------------------------------------------- the oracles (the rules as the sites spell them)

def done(r):            # finished: closed, or set aside
    return r["state"] in DONE


def held(r):
    return bool(r.get("held"))


# ---------------------------------------------------------------- fixtures and fakes

@pytest.fixture(scope="module")
def base(tmp_path_factory):
    s = mk(tmp_path_factory.mktemp("lifecycle"), container="")
    seed(s, SI)
    return s.snapshot()


def with_row(base, r, **extra):
    st, mp = copy.deepcopy(base)
    st["coverage"] = [copy.deepcopy(r) | extra]
    return st, mp


def _ev(ev: dict):
    return parse_event({"actor": "coordinator", **ev})


def _refusal(fn) -> str | None:
    try:
        fn()
    except Refused as e:
        return str(e)
    return None


def _fold(base, r, ev):
    st, mp = with_row(base, r)
    FOLD[ev.kind](st, mp, ev, TS)
    return next(x for x in st["coverage"] if x["scope_item"] == SI)


def _listed_under(view: str, state: str, si: str) -> bool:
    """Whether the first line of `view`'s section whose header names `state` lists `si`."""
    lines = view.split("\n")
    header = next((i for i, ln in enumerate(lines) if ln.startswith("-- ") and state in ln), None)
    assert header is not None, f"no section of the view names {state}"
    return si in lines[header + 1]


# ---------------------------------------------------------------- state lenses and ranking

def test_views_count_a_row_done_when_covered_or_deferred(base):
    for rid, r in ROWS:
        st, mp = with_row(base, r)
        brief = VS.brief(st, inventory=None)
        assert (SI in brief) is not done(r), rid                           # only an unfinished row is listed
        assert ", ".join(f"{int(k == r['state'])} {LC.WORDS['operator'][k]}" for k in STATES) in brief, rid
        # named as not closed; a deferred row is also named (set aside or held), never closed-and-invisible
        assert (SI in VD.debrief(st, mp)) is (not done(r) or r["state"] == "deferred"), rid
        m = metrics_from_snapshot(st)
        assert (m["covered"], m["deferred"]) == (int(r["state"] == "covered"), int(r["state"] == "deferred")), rid
        chain = VP.chain(st, mp, inventory=None)
        assert (_listed_under(chain, "covered", SI), _listed_under(chain, "revisit", SI)) == (
            r["state"] == "covered", r["state"] == "revisit"), rid


@pytest.mark.parametrize("idle", [False, True])
def test_rank_skips_done_rows_puts_a_resume_and_a_revisit_first_and_sinks_a_blocked_row(base, idle):
    """The row sits between two untouched ones: a live session or a revisit puts it first, a guardrail refusal last
    unless it is a revisit."""
    before, after = ({"scope_item": si, "state": "untouched", "verdict": "not_reached"} for si in ("10.9.9.1", "10.9.9.2"))
    for rid, r in ROWS:
        st, _ = with_row(base, r)
        st["coverage"] = [before, *st["coverage"], after]
        if idle:
            st["handlers"] = [{"scope_item": SI, "status": "idle", "last_summary": "",
                               "live_helpers": 0, "objective": "o", "stop_condition": "s"}]
        cands, skipped = rank(st, {}, {})
        order = ["10.9.9.1", SI, "10.9.9.2"]
        if done(r):
            order = ["10.9.9.1", "10.9.9.2"]
        elif r.get("policy_blocked") and r["state"] != "revisit":
            order = ["10.9.9.1", "10.9.9.2", SI]
        elif r["state"] == "revisit" or r["state"] == "in_progress" and idle:
            order = [SI, "10.9.9.1", "10.9.9.2"]
        assert [c["scope_item"] for c in cands] == order, rid
        assert skipped == ([(SI, r["state"])] if done(r) else []), rid


# ---------------------------------------------------------------- the ledger's transitions (ADMIT hooks and folds)


@pytest.mark.parametrize("fields", [*({"state": s} for s in ("untouched", "in_progress", "covered", "deferred")),
                                    {"note": "n"}, {"prioritised": False}],
                         ids=lambda e: "-".join(f"{k}={v}" for k, v in e.items()))
def test_the_operators_decision_marks_only_a_row_left_done_and_ends_only_when_an_event_opens_the_row(base, fields):
    opened = fields.get("state") in ("untouched", "in_progress")
    for (rid, r), marked, by in itertools.product(ROWS, (False, True), (False, True)):
        ev = _ev({"kind": "coverage.set", "scope_item": SI, **fields, **({"by_operator": True} if by else {})})
        row = _fold(base, r | ({"by_operator": True} if marked else {}), ev)
        want = (by and fields.get("state", r["state"]) in DONE) or (marked and not opened)
        assert bool(row.get("by_operator")) is want, (rid, marked, by)


@pytest.mark.parametrize("move", [
    *({"kind": "coverage.set", "state": s} for s in ("untouched", "in_progress", "covered", "deferred")),
    {"kind": "coverage.close", "state": "deferred", "verdict": "clean"}, {"kind": "coverage.revisit", "key": "k", "reason": "cve"},
    {"kind": "lead.pick", "lead": "F-001", "asset": SI}], ids=lambda e: "-".join(map(str, e.values())))
def test_every_move_of_a_row_ends_that_it_was_set_aside_for_its_networks_inventory(base, move):
    row = {"scope_item": f"{SI}#lead-f-001", "state": "deferred", "verdict": "not_reached", "by_inventory": True}
    st, mp = with_row(base, row)
    ev = _ev({"scope_item": row["scope_item"], **move})
    FOLD[ev.kind](st, mp, ev, TS)
    assert "by_inventory" not in st["coverage"][0] and len(st["coverage"]) == 1


def test_the_protocol_invariants_of_a_row():
    for state, verdict, review, grant in itertools.product(STATES, ("not_reached", "clean"),
                                                           ("none", "owed", "in_review", "done"), (None, False, True)):
        r: dict[str, Any] = {"scope_item": SI, "state": state, "verdict": verdict, "review": review}
        if grant is not None:
            r["revisits"] = [{"cred": "c", "reason": "valid_on", "budget": 3, "consumed": not grant}]
        want: tuple[str, ...] | None = None                           # what the breach names
        if state == "covered" and verdict == "not_reached":
            want = ("not_reached",)
        elif state in ("untouched", "in_progress", "revisit") and verdict != "not_reached":
            want = (state, verdict)
        elif state == "revisit" and not grant:
            want = ("revisit",)
        st = {"handlers": [], "coverage": [r], "control": {"max_concurrent_handlers": 4}}
        got = _refusal(lambda st=st: check_protocol(st))
        assert (got is None) is (want is None), (state, verdict, review, grant)
        assert want is None or (SI in (got or "") and all(t in (got or "") for t in want)), (state, verdict, review, grant)


# ---------------------------------------------------------------- the words of a row's state

def test_every_state_and_verdict_of_a_row_has_a_word_for_every_audience_and_the_console_one_for_each_status():
    for audience in get_args(LC.Audience):
        assert all(LC.WORDS[audience].get(s) for s in LC.STATES), audience
        assert all(LC.VERDICTS[audience].get(v) for v in get_args(Verdict)), audience
    assert all(LC.WORDS["operator"].get(s) for s in LC.STATUSES)
