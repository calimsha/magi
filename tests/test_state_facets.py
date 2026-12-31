"""The facets of the rows: the number each new one takes, and a note recorded over several lines, which stays on its
facet's line of the brief."""
import random
from itertools import count

import pytest
from fixtures.ledger_random import ROWS, random_run
from fixtures.ledger_seed import REPO, attempt, audited, mk, on_a_line, private, seed, spawn
from fixtures.projections import holds

from magi.state import Refused
from magi.state import tracks as TR
from magi.state.fold import FOLLOWS
from magi.state.views import viewed


def _numbers(st: dict) -> list[int]:
    return sorted(int(f["id"][3:]) for r in st["coverage"] for f in r.get("facets") or () if f["id"].startswith("FT-"))


def _step(si: str, port: int) -> dict:
    return {"kind": "facet.open", "scope_item": si, "declared": "web-recon/title", "title": "title",
            "subject": {"per": "port", "key": f"{port}/tcp", "label": "a port"}, "phase": "recon", "do": "read it", "digest": "a" * 8}


@pytest.mark.parametrize("seed_", range(3))
def test_every_new_facet_takes_the_number_after_the_highest_whoever_writes_and_however_many_at_once(tmp_path, seed_):
    """At every position of the log the facets are numbered from 1 with none left out or given twice: opened alone, in a
    batch, on a repository's new surfaces, by a writer of another process, and after a write that was refused."""
    s = mk(tmp_path)
    other, rnd, n = private(tmp_path), random.Random(f"numbers {seed_}"), count()
    slugs, seen = iter(sorted(TR.SURFACES)), {"batch": 0, "refused": 0, "surface": 0}

    def opened() -> dict:
        return _step(rnd.choice(ROWS), next(n))

    def each(*_a) -> None:
        if (pick := rnd.random()) > 0.4:
            return
        evs = [opened() for _ in range(rnd.randint(1, 4))]
        if pick < 0.1 and (slug := next(slugs, None)):
            evs.insert(rnd.randint(0, len(evs)), {"kind": "coverage.tracks", "scope_item": REPO, "tracks": [slug],
                                                  "facets": {slug: ["login is throttled", "a session ends"]}})
        elif pick < 0.2:
            evs.append({**opened(), "scope_item": "10.99.0.1"})             # no row: nothing of the batch is recorded
        try:
            rnd.choice((s, other)).apply_many(evs, actor="coordinator")
        except Refused:
            seen["refused"] += 1
        else:
            seen["batch"] += 1
            seen["surface"] += any(e["kind"] == "coverage.tracks" for e in evs)
    random_run(s, seed_, 1)
    audited(s, REPO)
    random_run(s, seed_, 90, each, facets=True)

    def numbered(_event, st: dict, _mp) -> None:
        assert (held := _numbers(st)) == [*range(1, len(held) + 1)]
    numbered(None, s.replay(numbered)[0], None)
    assert min(seen.values()) >= 2 and len(_numbers(s.state)) > 30
    holds(s)
    assert s.verify() and other.verify()


@pytest.mark.parametrize("kept", [True, False], ids=["the number is kept", "another process"])
def test_a_facet_another_record_brings_into_its_write_takes_the_number_after_the_highest(tmp_path, monkeypatch, kept):
    """The record itself moves no row, so nothing of what was submitted asks for a number."""
    s = mk(tmp_path)
    seed(s, "h1")
    s.apply(_step("h1", 80), actor="coordinator")
    s = s if kept else private(tmp_path)
    monkeypatch.setitem(FOLLOWS, "map.upsert_host", lambda _st, _mp, _ev: [_step("h1", 443), _step("h1", 8443)])
    s.apply({"kind": "map.upsert_host", "host": "h1", "ports": ["443/tcp:https"]}, actor="coordinator")
    assert _numbers(s.state) == [1, 2, 3]
    holds(s)
    assert s.verify()


def test_a_note_recorded_over_several_lines_stays_on_its_facets_line_of_the_brief(tmp_path):
    s = mk(tmp_path)
    seed(s, "h1")
    spawn(s, "h1", worker_id="worker:w1")
    attempt(s, "h1", "get execution", note="upload filter\n  blocks .php\n\n(tried .phtml)")
    assert on_a_line(viewed(s, "spawn-brief", "h1"), "get execution 1/5", "upload filter blocks .php (tried .phtml)")
