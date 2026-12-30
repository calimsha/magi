"""Reviews across a restart: what a review owes is read from the
ledger, so a coordinator restarted after any record of a run, or killed at any write, judges what the live one judged,
each draft version once; the pass starts and settles each review and its work records nothing. A run is taken whole
through the coordinator; the engagement and its pod are then cut after each of its records and run again to the end by
scripts that answer by what they are shown, not by how often they were called."""
from __future__ import annotations

import asyncio
import hashlib
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from fixtures.coordinator import (
    DELIV,
    SI,
    FakeExec,
    FakeRuntime,
    _closing,
    calls_of,
    coordinator,
    decide,
    handback,
    hold_role,
    in_turn,
    lab,
    on_row,
    own_cfg,
    row_verdict,
    run_coordinator,
    run_to_end,
    run_until,
    steer,
    verdict,
)
from fixtures.kill import kills
from fixtures.profiles import vary
from fixtures.tuned import tuned
from fixtures.wait import eventually
from plannercheck.replay import cut

from magi.coordinator.commands import append_command
from magi.coordinator.loop import Coordinator
from magi.engagement.profile import StepOrder
from magi.exec.service import JOBS_DIR, ExecError
from magi.state import EventStore

ONE, TWO = (f"/workspace/findings/{SI}-{name}.md" for name in ("weak-config", "open-share"))
ASKED = "the repro names no request"


class Files(dict):
    """A pod's files, each write kept with the ledger position it followed, so the pod can be cut with the ledger."""

    def __init__(self, files: dict[str, str]):
        super().__init__(files)
        self.head: Callable[[], int] = lambda: 0
        self.writes: list[tuple[int, str, str]] = [(0, k, v) for k, v in files.items()]

    def __setitem__(self, path: str, text: str) -> None:
        self.writes.append((self.head(), path, text))
        super().__setitem__(path, text)

    def at(self, seq: int) -> dict[str, str]:
        return {path: text for n, path, text in self.writes if n <= seq}


def _script(files: dict[str, str]) -> Callable[[str, dict], dict]:
    """The handler drafts two findings, and rewrites the one a revise stage names; the reviewer reads the copy of each
    draft it is assigned and sends back the text that names no request."""
    def script(role: str, call: dict) -> dict:
        if role == "handler":
            if ASKED in call["objective"]:
                files[ONE] = "# weak config\nGET /admin\n"
                return handback("revised", drafts_pending=[ONE], coverage_verdict="n/a")
            files[ONE], files[TWO] = "# weak config\n", "# open share\nGET /share\n"
            return handback("mapped", drafts_pending=[ONE, TWO], coverage_verdict="clean")
        if role == "reviewer" and call["review_copies"]:
            return {"verdicts": [verdict(k, *(("accept", "ok") if "GET" in files[copy] else ("revise", ASKED)))
                                 for k, copy in call["review_copies"].items()]}
        return _closing(role, call)
    return script


def _log(d: Path, *kinds: str) -> list[dict]:
    store = EventStore(d)
    try:
        return list(store.log.events(0, kinds or None))
    finally:
        store.close()


def _outcome(d: Path) -> dict[str, Any]:
    """What the run's reviews came to: every verdict by the version it judged, each finding's end and the row's."""
    store = EventStore(d)
    try:
        assert store.verify()
        st = store.state
        return {"judged": sorted((e["draft"], e["draft_sha"], e["verdict"])
                                 for e in store.log.events(0, ("finding.review",))),
                "findings": sorted((f["draft"], f["review"], bool(f.get("promoted"))) for f in st["findings"]),
                "row": [(r["state"], r["verdict"], r.get("review")) for r in st["coverage"]],
                "notes": [m["revise_notes"] for m in st.get("target_memory") or () if m.get("revise_notes")]}
    finally:
        store.close()


@pytest.fixture
def heads(monkeypatch) -> list[int]:
    """The position each write of the test ended at, in order: the states its ledger was in, where it may be cut."""
    out = [0]
    write = EventStore._write

    def noted(self: EventStore, *a: Any, **kw: Any) -> Any:
        done = write(self, *a, **kw)
        out.extend(done.positions[-1:])
        return done
    monkeypatch.setattr(EventStore, "_write", noted)
    return out


def test_a_review_cut_after_any_write_ends_as_the_live_one_with_each_version_judged_once(tmp_path, heads):
    """Two drafts, one sent back and rewritten: a cut after any write from the first hand-back on ends with the same
    verdicts, one for each version."""
    d = lab(tmp_path)
    files = Files({"/workspace/analysis.md": "a", "/workspace/writeup.md": "w"})
    files.head = lambda: heads[-1]
    assert run_to_end(d, FakeRuntime(_script(files)), files) == "done"
    live = _outcome(d)
    assert sorted(v for *_, v in live["judged"]) == ["accept", "accept", "revise"]
    assert [f[1:] for f in live["findings"]] == [("accept", True)] * 2 and live["row"][0][2] == "done"
    log = _log(d)
    first = next(e["seq"] for e in log if e["kind"] == "handler.return")
    last = max(e["seq"] for e in log if e["kind"] == "finding.promote")
    for seq in [n for n in heads if first <= n <= last]:
        at, left = cut(d, tmp_path / f"cut{seq}", seq), files.at(seq)
        assert run_to_end(at, FakeRuntime(_script(left)), left) == "done", (seq, log[seq - 1]["kind"])
        assert _outcome(at) == live, (seq, log[seq - 1]["kind"])


# ---------------------------------------------------------------- the review of a row's carried verdict

def _clean(role: str, call: dict) -> dict:
    return handback("done", coverage_verdict="clean") if role == "handler" else _closing(role, call)


def _judging(d: Path, rt: FakeRuntime, *, reviewer: str = "glm", family: str | None = None,
             attended: bool = False, files: dict[str, str] | None = None) -> Coordinator:
    """A coordinator whose carried verdicts `reviewer` alone reviews; `family` is put on the handlers' binding when it
    is not the reviewer's own, and `files` are the pod's (default DELIV)."""
    cfg = own_cfg(rt)
    cfg["roles"]["reviewer"] = {**cfg["roles"]["reviewer"], "binding": reviewer, "fallback": []}
    if family:
        cfg["bindings"]["glm"]["family"] = family
    c = coordinator(d, rt, dict(files or DELIV), wait_for_operator=attended)
    vary(c, order=StepOrder())      # the default order takes a verdict review, whatever the type's work file leaves out
    return c


def _supported(role: str, call: dict) -> dict:
    """Every handler hands back clean and every verdict review accepts it."""
    if role == "reviewer" and SI in call["objective"] and not call["review_copies"]:
        return {"verdicts": [row_verdict()]}
    return _clean(role, call)


def _row(d: Path) -> tuple[str, str]:
    store = EventStore(d)
    try:
        [r] = store.state["coverage"]
        return r["state"], r["verdict"]
    finally:
        store.close()


def _asked(d: Path) -> list[dict]:
    return [e for e in _log(d, "gate.open") if e["scope_item"] == SI and "author's family" in e["next_step"]]


def _denied_verdict(tmp_path: Path) -> Path:
    """A row whose carried verdict no reviewer outside its author's family can judge: the run pauses at that gate, and
    the operator denies it."""
    d = lab(tmp_path)
    assert run_coordinator(_judging(d, FakeRuntime(_clean))) == "paused" and len(_asked(d)) == 1
    decide(d, SI, "denied")
    return d


def test_a_denied_verdict_review_stands_after_a_restart_and_is_not_asked_again(tmp_path, heads):
    """A coordinator restarted at any write after the operator's denial closes the row with its carried verdict and
    asks nothing."""
    d = _denied_verdict(tmp_path)
    denied = heads[-1]
    rt = FakeRuntime(_clean)
    assert run_coordinator(_judging(d, rt)) == "done"
    log = _log(d)
    closed = next(e["seq"] for e in log if e["kind"] == "coverage.close")
    settled = [n for n in heads if denied <= n < closed]
    assert any(e["kind"] == "coverage.set" and e.get("review") == "done" for e in log if denied < e["seq"] < closed)
    for seq in settled:
        at = cut(d, tmp_path / f"cut{seq}", seq)
        assert run_coordinator(_judging(at, FakeRuntime(_clean))) == "done", (seq, log[seq - 1:closed], _log(at)[seq:])
        store = EventStore(at)
        assert [(r["state"], r["verdict"]) for r in store.state["coverage"]] == [("covered", "clean")], seq
        store.close()
        assert len(_asked(at)) == 1 and not _log(at, "coverage.review"), seq


@pytest.mark.parametrize("restart", [False, True])
def test_an_approved_family_review_runs_in_the_author_s_family_in_the_run_that_asked_and_after_a_restart(
        tmp_path, monkeypatch, restart):
    """An approved review has no walk of the chain to go on with,
    and a new walk allows nothing of the author's family."""
    script = lambda role, call: ({"verdicts": [row_verdict()]} if role == "reviewer" and SI in call["objective"]
                                 and not call["review_copies"] else _clean(role, call))
    d = lab(tmp_path)
    c = _judging(d, FakeRuntime(script))
    if restart:
        assert run_coordinator(c) == "paused"
        c = _judging(d, FakeRuntime(script))
        decide(d, SI, "approved")
    else:
        decides = c.decide

        def approved(evs: Any, at: Any = None) -> Any:
            done = decides(evs, at)
            if any(isinstance(ev, dict) and ev["kind"] == "gate.open" and ev["scope_item"] == SI for ev in evs):
                decide(d, SI, "approved")
            return done
        monkeypatch.setattr(c, "decide", approved)
    run_coordinator(c)
    assert [(e["verdict"], e["reviewer"]) for e in _log(d, "coverage.review")] == [("accept", "glm")]
    assert len(_asked(d)) == 1


def test_a_denial_that_asked_about_other_families_leaves_the_verdict_owed_its_review(tmp_path):
    """A denied gate whose families the review no longer excludes is closed unanswered and a reviewer judges the
    verdict: the denial must not close a row on a verdict nobody was asked about."""
    d = _denied_verdict(tmp_path)
    script = lambda role, call: ({"verdicts": [row_verdict()]} if role == "reviewer" and not call["review_copies"]
                                 and SI in call["objective"] else _clean(role, call))
    run_coordinator(_judging(d, FakeRuntime(script), reviewer="sonnet", family="another"))
    assert [(e["verdict"], e["reviewer"]) for e in _log(d, "coverage.review")] == [("accept", "sonnet")]


def test_a_rejected_verdict_leaves_the_row_work_at_every_cut(tmp_path):
    """The one record that withdraws a rejected verdict is what gives the row work again."""
    d = lab(tmp_path)
    answers = iter(("reject", "accept"))
    script = lambda role, call: ({"verdicts": [row_verdict(verdict=next(answers, "accept"))]}
                                 if role == "reviewer" and f"verdict 'clean' of {SI}" in call["objective"]
                                 else _clean(role, call))
    run_coordinator(_judging(d, FakeRuntime(script), reviewer="sonnet"), once=False)
    rejected = next(e for e in _log(d, "coverage.review") if e["verdict"] == "reject")
    assert any(e["seq"] > rejected["seq"] and e["scope_item"] == SI for e in _log(d, "handler.spawn"))


@pytest.mark.security
@pytest.mark.parametrize("carried", [True, False])
def test_an_undecided_family_gate_stops_an_unattended_run_before_close_out_or_with_its_document_unreviewed(
        tmp_path, carried):
    """R3: with no reviewer outside the author's family, a row's verdict gate stops the run before its reporter; a
    document's ends it `stopped`, the document under the UNREVIEWED banner."""
    d = lab(tmp_path)
    rt = FakeRuntime(_supported)
    status = run_coordinator(_judging(d, rt, reviewer="glm" if carried else "sonnet"))
    gates = [g["facts"]["subject"] for g in _log(d, "gate.open") if "author's family" in g["next_step"]]
    if carried:
        assert (status, gates) == ("paused", [SI]) and _row(d) == ("in_progress", "not_reached")
        assert not calls_of(rt, "reporter") and not calls_of(rt, "reviewer")
        return
    assert status == "stopped" and sorted(gates) == ["analysis.md", "writeup.md"]
    assert all("UNREVIEWED DRAFT" in (d / name).read_text() for name in gates)
    assert [call for call in calls_of(rt, "reviewer") if "Deliverable" in call["objective"]] == []


def test_an_approval_answers_its_review_through_a_kill_at_any_write_and_is_asked_once(tmp_path):
    """R3: a kill after any write of the run that takes the approval leaves the next one to review the verdict in the
    author's family, once, and ask nothing again."""
    d = lab(tmp_path)
    assert run_coordinator(_judging(d, FakeRuntime(_supported))) == "paused" and len(_asked(d)) == 1
    decide(d, SI, "approved")
    live = kills(d, tmp_path, lambda: run_coordinator(_judging(d, FakeRuntime(_supported))))
    assert {"reviewer working", "reviewer done", "coverage.review+gate.close"} <= {k.after for k in live}
    for k in live:
        assert run_coordinator(_judging(k.dir, FakeRuntime(_supported))) == "done", k.after
        assert [e["reviewer"] for e in _log(k.dir, "coverage.review")] == ["glm"], k.after
        assert len(_asked(k.dir)) == 1 and _row(k.dir) == ("covered", "clean"), k.after


def test_an_approval_is_spent_by_the_first_verdict_it_authorised_and_a_kill_after_it_reviews_no_later_draft(tmp_path):
    """R3: with two drafts, one a session, the approval of the first is closed in the write of its verdict, so the
    second is asked about again even after a kill."""
    drafts = {ONE: "# weak config\nGET /admin\n", TWO: "# open share\nGET /share\n", **DELIV}

    def script(role: str, call: dict) -> dict:
        if role == "handler":
            return handback("mapped", drafts_pending=[ONE, TWO], coverage_verdict="clean")
        return _accepts(call) if role == "reviewer" and call["review_copies"] else _clean(role, call)

    def run(at: Path) -> str:
        c = _judging(at, rt := FakeRuntime(script), files=drafts)
        rt.cfg["roles"]["reviewer"]["max_drafts_per_session"] = 1
        return run_coordinator(c)

    def came(at: Path) -> tuple[int, list[str]]:
        return len(_asked(at)), [Path(e["draft"]).name for e in _log(at, "finding.review")]
    d = lab(tmp_path)
    assert run(d) == "paused" and came(d) == (1, [])
    decide(d, SI, "approved")
    live = kills(d, tmp_path, lambda: run(d))
    want = (2, [Path(ONE).name])
    assert came(d) == want and any(came(k.dir) == (1, want[1]) for k in live)
    got = {n: (k.after, run(k.dir), came(k.dir)) for n, k in enumerate(live)}
    wrong = {n: g for n, g in got.items() if g[1:] != ("paused", want)}
    assert wrong == {}


def test_a_documents_approval_closes_with_its_review_and_a_kill_before_it_asks_nothing_again(tmp_path):
    """R3: a document's gate closes only where its review is recorded,
    so a kill before the review keeps the approval."""
    d = lab(tmp_path)
    assert run_coordinator(_judging(d, FakeRuntime(_supported), reviewer="sonnet")) == "stopped"
    asked = _log(d, "gate.open")
    for g in asked:
        decide(d, "coordinator", "approved", g["next_step"])
    before = len(_log(d, "deliverable.review"))
    live = kills(d, tmp_path, lambda: run_coordinator(_judging(d, FakeRuntime(_supported), reviewer="sonnet")))
    steps = {g["next_step"]: g["facts"]["subject"] for g in asked}
    assert sorted(steps.values()) == ["analysis.md", "writeup.md"]
    early = []
    for k in live:
        reviewed = {e["artifact"].removeprefix("/workspace/") for e in _log(k.dir, "deliverable.review")[before:]}
        assert {steps[e["next_step"]] for e in _log(k.dir, "gate.close") if e["next_step"] in steps} == reviewed, k.after
        early += [] if reviewed else [k]
    assert "reviewer done" in {k.after for k in early} and len(early) < len(live)
    for k in early:
        assert run_coordinator(_judging(k.dir, FakeRuntime(_supported), reviewer="sonnet")) == "done", k.after
        assert len(_log(k.dir, "gate.open")) == len(asked), k.after


def test_what_a_documents_writers_came_to_is_recorded_once_the_last_of_them_ended(tmp_path):
    """The reporter's first binding refuses and the next writes the documents: no write of the ledger comes between
    the sessions, and the journal entry and the hop are there once the writing is over."""
    def script(role: str, call: dict) -> dict:
        if role == "reporter" and call["binding"] == first:
            return {"status": "refusal", "error": "blocked"}
        return _supported(role, call)
    d = lab(tmp_path)
    rt = FakeRuntime(script)
    tuned("coordinator.closeout.DOCUMENTS_MAX", 1)
    first = own_cfg(rt)["roles"]["reporter"]["binding"]
    live = kills(d, tmp_path, lambda: run_coordinator(_judging(d, rt, reviewer="sonnet")))
    after = [k.after for k in live]
    opened = [i for i, name in enumerate(after) if name == "reporter working"]
    assert all(name.startswith(("reporter ", "usage")) for name in after[opened[0]:opened[1]]), after
    assert after.index("hop") > opened[1]
    assert next(e for e in _log(d, "hop") if e["reason"].startswith("reporter"))["from_binding"] == first


@pytest.mark.security
def test_a_row_whose_verdict_owes_its_review_closes_once_a_reviewer_judged_it(tmp_path):
    """R4: the row's work is done and its carried verdict is under review. Passes go by and the row stays open; it
    closes with the verdict once the reviewer's accept is recorded."""
    d = lab(tmp_path)
    rt = FakeRuntime(_supported)
    held = hold_role(rt, "reviewer")

    async def drive() -> str:
        c = _judging(d, rt, reviewer="sonnet")
        run = await run_until(c, lambda: calls_of(rt, "reviewer"))
        passes: list[int] = []
        start = c.reviews.start
        c.reviews.start = lambda: (passes.append(1), start())[1]      # type: ignore[method-assign]
        await eventually(lambda: len(passes) >= 5)
        assert _row(d) == ("in_progress", "not_reached")
        held.set()
        return await asyncio.wait_for(run, 20)
    asyncio.run(drive())
    assert _row(d) == ("covered", "clean")
    assert [e["kind"] for e in _log(d, "coverage.review", "coverage.close")] == ["coverage.review", "coverage.close"]


def test_a_denial_stands_only_the_verdict_of_the_hand_back_its_gate_named(tmp_path):
    """R4: after a denial for an earlier hand-back the row stays open and a gate for the later one is asked."""
    d = lab(tmp_path)

    async def drive() -> str:
        c = _judging(d, FakeRuntime(_clean), attended=True)
        run = await run_until(c, lambda: _asked(d))
        steer(d, SI, "look at the admin panel")
        await eventually(lambda: len(_log(d, "handler.return")) == 2)
        decide(d, SI, "denied")
        await eventually(lambda: len(_asked(d)) == 2)
        assert _row(d) == ("in_progress", "not_reached")
        decide(d, SI, "denied")
        return await asyncio.wait_for(run, 20)
    assert asyncio.run(drive()) == "done" and _row(d) == ("covered", "clean")
    assert [g["facts"]["returned"] for g in _asked(d)] == [e["seq"] for e in _log(d, "handler.return")]
    assert not _log(d, "coverage.review")


def test_a_verdict_review_judges_the_hand_back_it_was_assigned_and_a_later_one_owes_its_own(tmp_path):
    """R3: while a reviewer judges a row's carried verdict a later hand-back carries another. The verdict given then
    is recorded on neither, a second review judges the later hand-back, and the row closes with that one judged."""
    d = lab(tmp_path)
    rt = FakeRuntime(_supported)
    held = hold_role(rt, "reviewer")

    async def drive() -> str:
        run = await run_until(_judging(d, rt, reviewer="sonnet"), lambda: calls_of(rt, "reviewer"))
        steer(d, SI, "look at the admin panel")
        await eventually(lambda: len(_log(d, "handler.return")) == 2)
        held.set()
        return await asyncio.wait_for(run, 20)
    asyncio.run(drive())
    reviews = [call for call in calls_of(rt, "reviewer") if SI in call["objective"]]
    [judged] = _log(d, "coverage.review")
    assert len(reviews) == 2 and judged["returned"] == _log(d, "handler.return")[-1]["seq"]
    assert _log(d, "coverage.close")[0]["seq"] > judged["seq"]


# ---------------------------------------------------------------- one draft, and what a review of it leaves

def _drafted(answer: Callable[[dict], dict], *, severity: str = "low", carried: str | None = "clean",
             ) -> Callable[[str, dict], dict]:
    """A handler that records one finding of `severity` and hands back its draft, whose reviewer sessions `answer`,
    with the verdict `carried` (None: none)."""
    found = {"kind": "finding.add", "title": "weak config", "severity": severity, "draft": ONE, "artifact": ONE,
             "scope_item": SI, "root_cause": "weak-config"}

    def script(role: str, call: dict) -> dict:
        if role == "handler":
            return handback("mapped", emit=[found], drafts_pending=[ONE],
                            **({"coverage_verdict": carried} if carried else {}))
        return answer(call) if role == "reviewer" and call["review_copies"] else _closing(role, call)
    return script


def _drafts(text: str = "# weak config\nGET /admin\n") -> dict[str, str]:
    return {ONE: text, **DELIV}


def _reviews(rt: FakeRuntime) -> int:
    return sum(bool(call["review_copies"]) for call in calls_of(rt, "reviewer"))


def _accepts(call: dict) -> dict:
    return {"verdicts": [verdict(k) for k in call["review_copies"]]}


def test_a_review_and_its_confirmation_killed_at_any_write_record_each_verdict_once(tmp_path):
    """A verdict recorded before a kill is not asked for again, and the next run ends with one accept and one
    confirmation by the live run's reviewers."""
    d = lab(tmp_path)
    script = _drafted(_accepts, severity="high")
    live = kills(d, tmp_path, lambda: run_to_end(d, FakeRuntime(script), _drafts()))

    def came(at: Path) -> tuple:
        return ([(e["draft_sha"], e["verdict"], e["reviewer"], bool(e.get("confirms"))) for e in _log(at, "finding.review")],
                _outcome(at)["findings"], _outcome(at)["row"])
    first, second = came(d)[0]
    assert (first[3], second[3]) == (False, True) and first[2] != second[2]
    returned = [k for k in live if _log(k.dir, "handler.return")]
    assert {"coverage.set", "reviewer working", "reviewer done"} <= {k.after for k in returned}
    for k in returned:
        judged, rt = len(_log(k.dir, "finding.review")), FakeRuntime(script)
        assert run_to_end(k.dir, rt, _drafts() | _copies(k.dir)) == "done", k.after
        assert came(k.dir) == came(d) and _reviews(rt) == 2 - judged, k.after


def _copies(d: Path) -> dict[str, str]:
    """The review copies the pod of `d` holds: each version its ledger recorded of the one draft."""
    return {f"/workspace/reviews/{e['draft_sha'][:16]}/{Path(e['draft']).name}": _drafts()[ONE]
            for e in _log(d, "draft.version")}


def test_the_work_of_a_review_records_nothing(tmp_path, monkeypatch):
    """A work that wrote verdicts, state or hops would do so while the pass decides on the ledger they change."""
    writers: set[str] = set()
    write = EventStore._write

    def noted(self: EventStore, *a: Any, **kw: Any) -> Any:
        writers.add(t.get_name() if (t := asyncio.current_task()) else "")
        return write(self, *a, **kw)

    d = lab(tmp_path)
    rt = FakeRuntime(_drafted(lambda call: handback("no verdict") if _reviews(rt) == 1 else _accepts(call), severity="high"))
    c = coordinator(d, rt, _drafts())
    monkeypatch.setattr(EventStore, "_write", noted)
    assert run_coordinator(c) == "done"
    assert not [name for name in writers if name.startswith(("review:", "reviewer:" + SI))], writers
    assert [bool(e.get("confirms")) for e in _log(d, "finding.review")] == [False, True]
    assert [(e["from_binding"], e["reason"]) for e in _log(d, "hop") if e.get("scope_item") == SI]
    assert [e for e in _log(d, "journal") if f"review of {SI} inconclusive" in e["text"]]


@pytest.mark.parametrize(("carried", "word", "answer", "verdict_"), [
    ("clean", None, "accept", "finding"), ("clean", None, "reject", "clean"), ("clean", "defer", "accept", "clean"),
    (None, None, "accept", "exhausted_transient")])
def test_a_review_that_settles_after_its_rows_close_derives_only_the_verdict_the_close_derived(
        tmp_path, carried, word, answer, verdict_):
    """R4, R3: a verdict the close derived is derived again from the review; the operator's closed state and a verdict
    the close was given stand."""
    d = lab(tmp_path)
    rt = FakeRuntime(_drafted(lambda call: {"verdicts": [verdict(k, answer) for k in call["review_copies"]]},
                              carried=carried))
    held = hold_role(rt, "reviewer")

    async def drive() -> str:
        run = await run_until(coordinator(d, rt, _drafts()),
                              lambda: calls_of(rt, "reviewer") and _row(d)[0] == "covered")
        assert not _log(d, "finding.review")
        if word:
            on_row(d, word)
            await eventually(lambda: any(e.get("by_operator") for e in _log(d, "coverage.set")))
        held.set()
        return await asyncio.wait_for(run, 20)
    assert asyncio.run(drive()) == "done"
    assert [e["verdict"] for e in _log(d, "finding.review")] == [answer] and _row(d) == ("covered", verdict_)


def test_a_finishs_close_out_reviews_every_draft_a_row_handed_back(tmp_path):
    """Seven drafts take more than one review session of five,
    and the high one is confirmed before the reporter writes."""
    d = lab(tmp_path)
    files = {f"/workspace/findings/{SI}-f{n}.md": f"# f{n}\nGET /f{n}\n" for n in range(7)}

    def script(role: str, call: dict) -> dict:
        if role == "handler":
            EventStore(d).apply({"kind": "finish", "note": "the test window ended"}, actor="operator")
            return handback("mapped", drafts_pending=list(files), coverage_verdict="clean",
                            emit=[{"kind": "finding.add", "title": f"f{n}", "severity": "low" if n else "high", "draft": f,
                                   "artifact": f, "scope_item": SI, "root_cause": f"f{n}"} for n, f in enumerate(files)])
        return _accepts(call) if role == "reviewer" and call["review_copies"] else _closing(role, call)
    rt = FakeRuntime(script)
    assert run_to_end(d, rt, {**files, **DELIV}) == "done"
    assert [len(call["review_copies"]) for call in calls_of(rt, "reviewer") if call["review_copies"]] == [5, 2, 1]
    assert {f[1] for f in _outcome(d)["findings"]} == {"accept"} and len(_log(d, "finding.review")) == 8
    reported = calls_of(rt, "reporter")
    assert reported and rt.calls.index(reported[0]) > max(i for i, call in enumerate(rt.calls) if call.get("review_copies"))


def test_a_confirmation_the_pod_cannot_be_read_for_leaves_its_finding_single_reviewed_and_the_run_ends(tmp_path):
    """After the second failed read in a row the finding stays single-reviewed, which one journal line says."""
    class Pod(FakeExec):
        def read_file(self, path: str, *a: Any, **kw: Any) -> str:
            if "/reviews/" in path and accepted:
                raise ExecError("Input/output error")
            return super().read_file(path, *a, **kw)
    accepted: list[str] = []
    d = lab(tmp_path)
    rt = FakeRuntime(_drafted(_accepts, severity="high"))
    c = coordinator(d, rt, pod=Pod(_drafts()))
    decides = c.decide

    def noted(evs: Any, at: Any = None) -> Any:
        done = decides(evs, at)
        accepted.extend(ev["id"] for ev in evs if isinstance(ev, dict) and ev["kind"] == "finding.review")
        return done
    c.decide = noted                        # type: ignore[method-assign]
    assert run_coordinator(c) == "done" and _reviews(rt) == 1
    said = [e["text"] for e in _log(d, "journal") if "stays single-reviewed" in e["text"]]
    assert len(said) == 1 and "Input/output error" in said[0]


@pytest.mark.parametrize("unread", [0, 1])
def test_a_proof_the_pod_cannot_read_leaves_its_own_confirmation_group_single_reviewed_and_no_other(tmp_path, unread):
    """One unreadable proof file must not keep the other group from its confirmer."""
    drafts, d = [ONE, TWO], lab(tmp_path)
    outs = [f"{JOBS_DIR}/20261101-00000{n}-abc00{n}.out" for n in (1, 2)]
    proofs = [{"kind": "exec_marker", "ref": Path(out).stem, "marker": "order-owner", "shows": "effect",
               "observed": "another customer's order was read"} for out in outs]
    found = [ev for n, draft in enumerate(drafts) for ev in (
        {"kind": "finding.add", "title": f"flaw {n}", "severity": "high", "draft": draft, "artifact": draft,
         "scope_item": SI, "root_cause": f"flaw-{n}", "proof": proofs[n]},
        {"kind": "finding.proof", "draft": draft, "proof": proofs[n], "state": "checked", "grade": "effect", "stream": "out",
         "digest": hashlib.sha256(b"order-owner: 7\n").hexdigest()})]

    def script(role: str, call: dict) -> dict:
        if role == "handler":
            for ev in found:                                   # the harness records the check of a proof, no worker
                c.store.apply(ev)
            return handback("mapped", drafts_pending=drafts, coverage_verdict="clean")
        if role == "reviewer" and call["review_copies"]:       # the second draft's first reviewer gives no verdict
            return handback("no verdict") if _reviews(rt) == 2 else _accepts(call)
        return _closing(role, call)
    rt = FakeRuntime(script)
    pod = FakeExec({ONE: "# flaw 0\n", TWO: "# flaw 1\n", **dict.fromkeys(outs, "order-owner: 7\n"), **DELIV})
    c = coordinator(d, rt, pod=pod)
    rt.cfg["roles"]["reviewer"]["max_drafts_per_session"] = 1
    decides = c.decide

    def accepted(evs: Any, at: Any = None) -> Any:
        done = decides(evs, at)
        if len(_log(d, "finding.review")) == 2:
            pod.unread.add(outs[unread])
        return done
    c.decide = accepted                     # type: ignore[method-assign]
    assert run_coordinator(c) == "done"
    reviews = _log(d, "finding.review")
    assert len({e["reviewer"] for e in reviews[:2]}) == 2
    assert [Path(e["draft"]).name for e in reviews if e.get("confirms")] == [Path(drafts[1 - unread]).name]
    said = [e["text"] for e in _log(d, "journal") if "stays single-reviewed" in e["text"]]
    assert len(said) == 1 and said[0].startswith(f"F-00{unread + 1} ") and "Permission denied" in said[0]


@pytest.mark.parametrize("swaps", [1, 2])
def test_a_verdict_on_a_copy_changed_since_its_assignment_is_not_recorded_and_its_review_comes_again(tmp_path, swaps):
    """No verdict stands for a text its reviewer was not shown. `swaps` is the session whose copy is written over: the
    first review's or the confirmation's."""
    d, files = lab(tmp_path), _drafts()

    def answer(call: dict) -> dict:
        if _reviews(rt) == swaps:
            files.update(dict.fromkeys(call["review_copies"].values(), "# something else\n"))
        return _accepts(call)
    rt = FakeRuntime(_drafted(answer, severity="high"))
    assert run_coordinator(coordinator(d, rt, files)) == "done" and _reviews(rt) == 3
    assert [bool(e.get("confirms")) for e in _log(d, "finding.review")] == [False, True]
    assert sum("version reviewed" in e["text"] for e in _log(d, "journal")) == 1
    assert "GET /admin" in (d / "findings" / Path(ONE).name).read_text()


def test_a_draft_no_reviewer_judges_is_settled_for_the_run_and_reviewed_once_more_by_the_next(tmp_path, heads):
    """The settlement is in the ledger, so a restart at any write from it on does not review the version again."""
    d = lab(tmp_path)
    rt = FakeRuntime(_drafted(lambda call: handback("no verdict")))
    assert run_to_end(d, rt, _drafts()) == "done" and _reviews(rt) == 2
    log = _log(d)
    settled = next(e["seq"] for e in log if e["kind"] == "coverage.set" and "UNREVIEWED" in (e.get("note") or ""))
    ended = next(e["seq"] for e in log if e["kind"] == "run.end")
    assert settled in heads and settled - 1 not in heads
    for seq in [n for n in heads if settled <= n < ended][:6]:
        again = FakeRuntime(_drafted(lambda call: handback("no verdict")))
        assert run_to_end(cut(d, tmp_path / f"cut{seq}", seq), again, _drafts()) == "done"
        assert _reviews(again) == 0, seq
    later = FakeRuntime(_drafted(lambda call: {"verdicts": [verdict(k) for k in call["review_copies"]]}))
    assert run_to_end(d, later, _drafts()) == "done" and _reviews(later) == 1
    assert [f["review"] for f in EventStore(d).state["findings"]] == ["accept"]


def test_a_verdict_is_read_again_when_its_draft_s_record_moved_as_it_was_recorded(tmp_path, monkeypatch):
    """A session of the reviewer's family recorded among the draft's writers as its accept is written: the accept is
    refused and the draft reviewed outside that family."""
    d = lab(tmp_path)
    rt = FakeRuntime(_drafted(lambda call: {"verdicts": [verdict(k) for k in call["review_copies"]]}))
    c = coordinator(d, rt, _drafts())
    decide_, moved = c.decide, []

    def joined(evs, at=None):
        if not moved and evs[0]["kind"] == "finding.review":
            moved.append(evs[0]["reviewer"])
            c.apply({"kind": "draft.version", "scope_item": SI, "draft": evs[0]["draft"],
                     "draft_sha": evs[0]["draft_sha"], "writers": moved[:]})
        return decide_(evs, at)
    monkeypatch.setattr(c, "decide", joined)
    assert run_coordinator(c) == "done"
    first = [call["binding"] for call in calls_of(rt, "reviewer") if call["review_copies"]]
    family = {b: v.get("family") for b, v in rt.cfg["bindings"].items()}
    judged = [e["reviewer"] for e in _log(d, "finding.review")]
    assert first[0] == moved[0] and judged and family[judged[0]] != family[moved[0]]


def test_a_review_the_operator_cancels_waits_for_the_next_run(tmp_path):
    """The run stops before close-out naming the review, and it does not start again at the next pass."""
    d = lab(tmp_path)
    accept = _drafted(lambda call: {"verdicts": [verdict(k) for k in call["review_copies"]]})
    rt = FakeRuntime(accept)
    rt.role_block["reviewer"] = asyncio.Event()
    c = coordinator(d, rt, _drafts())

    async def cancelled() -> str:
        run = asyncio.create_task(c.run())
        while not calls_of(rt, "reviewer"):
            await asyncio.sleep(0.01)
        await asyncio.sleep(0.05)
        append_command(d, {"cmd": "cancel", "target": f"reviewer:{SI}"})
        return await asyncio.wait_for(run, 20)
    assert asyncio.run(cancelled()) == "stopped" and _reviews(rt) == 1
    assert any(f"review of {SI} cancelled" in e["text"] for e in _log(d, "journal"))
    rt = FakeRuntime(accept)
    assert run_to_end(d, rt, _drafts()) == "done" and _reviews(rt) == 1


# ---------------------------------------------------------------- when a review that came back owed starts again

def _owed(tmp_path: Path, *rows: str) -> tuple[Coordinator, FakeRuntime, dict[str, str], list[datetime]]:
    """A coordinator whose `rows` each owe the review of one draft, on a runner that is down, with the clock the test
    moves (`now[0]`) and the pod's files."""
    d = lab(tmp_path, hosts=rows)
    rt = FakeRuntime(lambda role, call: {"status": "unavailable", "error": "runner down"})
    files, now = {}, [datetime(2026, 12, 22, tzinfo=UTC)]
    for si in rows:
        files[f"/workspace/findings/{si}-x.md"] = f"draft of {si}"
    c = coordinator(d, rt, files, clock=lambda: now[0])
    c.apply({"kind": "coverage.seed", "items": [{"scope_item": si} for si in rows]})
    for si in rows:
        with c.memory.changing(si) as mem:
            mem.kept.drafts = [f"/workspace/findings/{si}-x.md"]
            c.reviews.sweep(si)
    return c, rt, files, now


async def _pass(c: Coordinator) -> list[str]:
    """One pass of the reviews to the end of the works it started: the rows it started."""
    c.reviews.start()
    started = list(c.reviewing)
    if started:
        await asyncio.wait(c.reviewing.values())
    await c.effects.drain(0)
    return started


def test_a_review_that_comes_back_owed_lets_the_next_row_s_start(tmp_path):
    """With one review at a time and the runner down, the first row's review must not keep the one place."""
    c, _, _, now = _owed(tmp_path, "10.0.0.5", "10.0.0.6")
    tuned("coordinator.reviews.REVIEWS_MAX", 1)

    async def passes() -> list[str]:
        out = []
        for _ in range(3):
            c.capacity.inflight.clear()
            out += await _pass(c)
            now[0] += timedelta(seconds=1)
        return out
    try:
        assert asyncio.run(passes()) == ["10.0.0.5", "10.0.0.6", "10.0.0.5"]
    finally:
        c.close()


def test_a_review_whose_copy_is_gone_while_its_row_runs_waits_before_it_looks_again(tmp_path, monkeypatch):
    """The review stays owed and reads the pod again only after a wait, not at every pass."""
    c, rt, files, now = _owed(tmp_path, SI)
    for path in [p for p in files if "/reviews/" in p]:
        del files[path]
    files[f"/workspace/findings/{SI}-x.md"] = "half rewritten"
    pod, looked = c.exec(), []
    read = pod.read_file
    monkeypatch.setattr(pod, "read_file", lambda path, **kw: looked.append(path) or read(path, **kw))

    async def passes() -> list[bool]:
        async def looks() -> bool:
            looked.clear()
            assert await _pass(c) == []
            return bool(looked)
        with in_turn(c):
            out = [await looks(), await looks()]
            now[0] += timedelta(seconds=20)
            return [*out, await looks()]
    try:
        assert asyncio.run(passes()) == [True, False, True] and not calls_of(rt, "reviewer")
        assert c.store.state["coverage"][0]["review"] == "owed"
    finally:
        c.close()
