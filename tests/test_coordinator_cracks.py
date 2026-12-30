"""The cracks a run follows (`coordinator/cracks.py`): one that alone keeps it going is stopped, each end is recorded once, and what
did not finish is told as untested."""
import asyncio
from types import SimpleNamespace
from typing import Any, cast

import pytest
from fixtures.coordinator import SI, coordinator, idle_runtime, in_flight, lab
from fixtures.pod import FakeExec

from magi.coordinator import closeout as CO
from magi.coordinator import cracks as CK
from magi.coordinator import seeding as SD
from magi.exec.service import NoJob
from magi.state import cracks as CR
from magi.state import not_tested as NT

JOB, OTHER = "20260101-000000-abcdef", "20260101-000000-abcde0"
RUNNING = "Status...........: Running\nRecovered........: 0/1 (0.00%) Digests\nProgress.........: 41158656/693000000 (5.94%)\n"
DONE = "Status...........: Exhausted\nGuess.Queue......: 1/1 (100.00%)\nRecovered........: 0/1 (0.00%) Digests\n"


class Pod(FakeExec):
    """A pod whose jobs `printed` what they did; those of `live` run."""

    def __init__(self, printed: dict[str, str], live: tuple[str, ...] = ()) -> None:
        super().__init__({})
        self.printed, self.live, self.ends = printed, set(live), list[tuple[str, bool]]()
        self.store: Any = None

    def job_status(self, jid: str) -> Any:
        if jid not in self.printed:
            raise NoJob(jid)
        return ("running", None) if jid in self.live else ("done", 1)

    def sh(self, script: str, *, args=(), stdin=None) -> tuple[int, str, str]:
        jid = next((j for j in self.printed if any(j in str(a) for a in args)), None)
        if jid is None and not any("/jobs/" in str(a) for a in args):
            return super().sh(script, args=args, stdin=stdin)
        return 0, self.printed.get(jid or "", ""), ""

    def job_kill(self, jid: str, *, worker_id: str = "operator") -> bool:
        self.ends.append((jid, CR.cracks(self.store)[jid].end is not None))
        self.live.discard(jid)
        return True


def _started(c, job: str = JOB, *, on: str = "sha256:a", by: str = "sha256:l", si: str = SI) -> None:
    c.apply({"kind": CR.KIND, "scope_item": si, "job": job, "tool": "hashcat", "status": "started",
             "attacks": [{"on": [on], "by": [by], "lists": ["rockyou"], "hashes": 1}]})


@pytest.fixture
def run(tmp_path):
    """(coordinator, pod, `waits(text)`): a run whose one session waits as `text` says and does nothing else."""
    pod = Pod({JOB: RUNNING}, (JOB,))
    c = coordinator(lab(tmp_path), idle_runtime(), pod=pod)
    pod.store = c.store
    SD.seed(c)
    key = in_flight(c)

    def waits(on: str | None) -> None:
        c.controls[key] = cast(Any, SimpleNamespace(waits_on=lambda span: on if span == CK.WAIT_S else None, done=False))
    yield c, pod, waits
    c.effects.works.clear()
    c.controls.clear()


def _follow(c, **kw: Any) -> None:
    c.effects.tried.clear()
    asyncio.run(CK.follow(c, **kw))


def _gaps(c) -> list[str]:
    st = c.store.state
    return [g.said for h in NT.not_tested(c.store, st, c.store.map).hosts for g in h.parts["later"] if "crack" in g.said]


def test_a_crack_that_alone_keeps_the_run_going_is_stopped_and_told_as_unfinished_with_how_far_it_came(run):
    """Its end is on record before its job ends, so that the session's wait says who stopped it."""
    c, pod, waits = run
    _started(c)
    waits(f"job {JOB} running, started 900s ago, last output 1s ago")
    _follow(c)
    crack = CR.cracks(c.store)[JOB]
    assert pod.ends == [(JOB, True)] and crack.end is not None and (crack.whole, crack.end["stopped"]) == (False, True)
    assert _gaps(c) == ["a crack of 1 hash with rockyou did not finish: it came to 5.94%"]
    _follow(c)
    assert len(c.store.log.events(kinds=(CR.KIND,))) == 2                       # one end


@pytest.mark.parametrize("busy", ["working", "another job", "a ready row", "a review"])
def test_a_crack_goes_on_beside_other_work(run, monkeypatch, busy):
    c, pod, waits = run
    _started(c)
    waits(None if busy == "working" else f"job {OTHER if busy == 'another job' else JOB} running, started 900s ago")
    if busy == "a ready row":
        monkeypatch.setattr(c.ranking, "of", lambda st: ([{"scope_item": "10.0.0.6"}], []))
    if busy == "a review":
        c.effects.works["review:x"] = c.effects.works[next(iter(c.effects.works))]
    _follow(c)
    assert pod.ends == [] and CR.cracks(c.store)[JOB].end is None


def test_a_crack_nobody_waited_for_is_recorded_as_it_ended_and_close_out_records_what_it_cut(run, monkeypatch):
    c, pod, _ = run
    pod.printed, pod.live = {JOB: DONE, OTHER: RUNNING}, {OTHER}
    _started(c)
    _started(c, OTHER, by="sha256:other")
    _started(c, "20250101-000000-000000", by="sha256:l")                        # of a pod that is gone
    _follow(c)
    assert not CR.cracks(c.store)["20250101-000000-000000"].whole
    assert CR.cracks(c.store)[JOB].whole and CR.cracks(c.store)[OTHER].end is None
    reaped = []

    async def reap(why: str) -> None:
        reaped.append(why)
        pod.live.clear()
    monkeypatch.setattr(c, "reap_pod", reap)
    monkeypatch.setattr(c.reviews, "gated", lambda: (_ for _ in ()).throw(StopAsyncIteration))      # nothing past it matters here
    with pytest.raises((StopAsyncIteration, RuntimeError)):
        asyncio.run(CO.closeout(c))
    assert reaped and not CR.cracks(c.store)[OTHER].whole and _gaps(c) == ["a crack of 1 hash with rockyou did not finish: it came to 5.94%"]


def test_a_crack_another_one_finished_is_no_gap(run):
    c, pod, _ = run
    pod.printed, pod.live = {JOB: RUNNING, OTHER: DONE}, set()
    _started(c)
    _started(c, OTHER)
    _follow(c)
    assert _gaps(c) == []
