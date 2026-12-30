"""The cracks a run follows (`coordinator/cracks.py`): one that alone keeps it going is stopped, and each that did not finish is
told as untested with its list and how far it came."""
import asyncio
from pathlib import Path
from types import SimpleNamespace
from typing import Any, cast

import pytest
from fixtures.coordinator import SI, coordinator, idle_runtime, in_flight, lab
from fixtures.pod import FakeExec, local_pod
from fixtures.worker import caller, mcp_over, tool_text, worker_ctx

from magi.coordinator import closeout as CO
from magi.coordinator import cracks as CK
from magi.coordinator import seeding as SD
from magi.exec.service import JOBS_DIR, NoJob
from magi.mcp.worker import make_exec
from magi.state import not_tested as NT
from magi.state.runs import JOB_DIR

JOB, OTHER = "20260101-000000-abcdef", "20260101-000000-abcde0"
CRACK = "hashcat -m 3200 --username web.txt /usr/share/wordlists/rockyou.txt.gz"
# the end of a run of hashcat 6.2.6 and of john 1.9.0-jumbo-1, as each prints it
DONE = """Session..........: hashcat
Status...........: Exhausted
Hash.Mode........: 0 (MD5)
Guess.Base.......: File (big.txt)
Guess.Queue......: 1/1 (100.00%)
Recovered........: 0/1 (0.00%) Digests (total), 0/1 (0.00%) Digests (new)
Progress.........: 300000/300000 (100.00%)
"""
CUT = DONE.replace("Exhausted", "Aborted (Runtime)").replace("300000/300000 (100.00%)", "41158656/693000000 (5.94%)")
RUNNING = CUT.replace("Aborted (Runtime)", "Running")
FIRST_OF_TWO = DONE.replace("1/1 (100.00%)\nRec", "1/2 (50.00%)\nRec")
JOHN_DONE = "0g 0:00:00:30 DONE (2026-12-30 20:09) 0g/s 27655Kp/s 27655Kc/s 27655KC/s Zz29956438..Zz30000038\nSession completed\n"
JOHN_CUT = "0g 0:00:00:03 12.50% (ETA: 23:32) 0g/s 5836Kp/s 5836Kc/s 5836KC/s 13009882..13017552\nSession aborted\n"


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
        if not any(f"{JOBS_DIR}/" in str(a) for a in args):
            return super().sh(script, args=args, stdin=stdin)
        return 0, next((text for j, text in self.printed.items() if any(j in str(a) for a in args)), ""), ""

    def job_kill(self, jid: str, *, worker_id: str = "operator") -> bool:
        self.ends.append((jid, self.store.runs.cracks()[jid].stopped))
        self.live.discard(jid)
        return True


def _started(c, job: str = JOB, command: str = CRACK, cwd: str | None = None) -> None:
    for tool, said in (("job_start", command), *([(JOB_DIR, cwd)] if cwd else [])):
        c.store.runs.record_transcript(ts=1.0e9, worker_id="w1", tool=tool, summary=said, path=f"{JOBS_DIR}/{job}",
                                       exit_code=None, duration_ms=0, command=command if tool == "job_start" else None)


@pytest.fixture
def run(tmp_path):
    """(coordinator, pod, `waits(job)`): a run whose one session waits for `job` and does nothing else, None: works."""
    pod = Pod({JOB: RUNNING}, (JOB,))
    c = coordinator(lab(tmp_path), idle_runtime(), pod=pod)
    pod.store = c.store
    SD.seed(c)
    c.store.runs.upsert_session(worker_id="w1", role="handler", binding="b", session_id="x", status="working", scope_item=SI)
    key = in_flight(c)

    def waits(on: str | None) -> None:
        c.controls[key] = cast(Any, SimpleNamespace(
            waits_on=lambda span: ("w1", on) if on and span == CK.WAIT_S else None, done=False))
    yield c, pod, waits
    c.effects.works.clear()
    c.controls.clear()


def _follow(c, **kw: Any) -> None:
    c.effects.tried.clear()
    asyncio.run(CK.follow(c, **kw))


def _gaps(c) -> list[str]:
    st = c.store.state
    return [g.said for h in NT.not_tested(c.store, st, c.store.map).hosts for g in h.parts["later"] if "crack" in g.said]


@pytest.mark.parametrize(("command", "cwd"), [(CRACK, None), ("sh crack.sh", None), ("sh crack.sh", "/workspace/loot"),
                                              ("cd hashes && ./crack.sh", "/workspace/loot")])
def test_a_crack_that_alone_keeps_the_run_going_is_stopped_and_told_as_unfinished_with_how_far_it_came(run, command, cwd):
    """Its end is on record before its job ends, so that the session's wait says who stopped it. One that a script runs, from
    whatever directory its job started in, is a crack too, and every other crack still running goes with it."""
    c, pod, waits = run
    pod.files["/".join(filter(None, (cwd or "/workspace", "hashes" if "cd " in command else "", "crack.sh")))] = f"#!/bin/sh\n{CRACK}\n"
    pod.printed[OTHER], pod.live = RUNNING.replace("5.94%", "1.00%"), {JOB, OTHER}
    _started(c, command=command, cwd=cwd)
    _started(c, OTHER, "john --wordlist=names.lst shadow.txt")
    waits(JOB)
    _follow(c)
    assert pod.ends == [(JOB, True), (OTHER, True)]
    assert _gaps(c) == ["a crack with rockyou did not finish: it came to 5.94%", "a crack with names did not finish"]
    _follow(c)
    _follow(c, over=True)
    assert len(pod.ends) == 2 and len(_gaps(c)) == 2                        # one end each


def test_a_job_is_recorded_with_the_directory_it_started_in_and_no_list_of_calls_shows_that(tmp_path, monkeypatch):
    (tmp_path / "pod").mkdir()
    pod = local_pod(monkeypatch, tmp_path / "pod")
    ctx = worker_ctx(tmp_path, "handler")
    call = caller(mcp_over(ctx, pod.adopt(make_exec(ctx.store, "local-pod"))))
    (Path(pod.workspace) / "loot").mkdir()
    try:
        tool_text(call("job_start", command="sh crack.sh", cwd=f"{pod.workspace}/loot"))
        tool_text(call("exec", command="true", cwd=pod.workspace))
    finally:
        pod.close()
    assert [(j.command, j.cwd, j.worker) for j in ctx.store.runs.jobs()] == [
        ("sh crack.sh", f"{pod.workspace}/loot", ctx.worker_id), ("true", "", ctx.worker_id)]
    assert JOB_DIR not in {x["tool"] for x in ctx.store.runs.calls()}


@pytest.mark.parametrize("busy", ["working", "another job", "another job in turn", "since the look", "a ready row", "a review"])
def test_a_crack_goes_on_beside_other_work(run, monkeypatch, busy):
    """Another job that still runs for a session that waits is work of its, whichever of the two it saw last."""
    c, pod, waits = run
    _started(c)
    _started(c, OTHER, "curl -N https://shop.lab/export -o export.csv")
    pod.printed[OTHER], pod.live = "", {JOB, OTHER} if busy.startswith("another job") else {JOB}
    waits(None if busy == "working" else OTHER if busy == "another job" else JOB)
    if busy == "since the look":                # the session went on while the pod was asked
        status = pod.job_status
        monkeypatch.setattr(pod, "job_status", lambda jid: (waits(None), status(jid))[1])
    if busy == "a ready row":
        monkeypatch.setattr(c.ranking, "of", lambda st: ([{"scope_item": "10.0.0.6"}], []))
    if busy == "a review":
        c.effects.works["review:x"] = c.effects.works[next(iter(c.effects.works))]
    _follow(c)
    assert pod.ends == [] and c.store.runs.cracks() == {}


@pytest.mark.parametrize(("command", "says", "gap"), [
    (CRACK, DONE, None), (CRACK, CUT, "rockyou did not finish: it came to 5.94%"),
    (CRACK, FIRST_OF_TWO, "rockyou did not finish: it came to 100.00%"), (CRACK, "Token length exception\n", "rockyou did not finish"),
    (CRACK, "INFO: All hashes found as potfile and/or empty entries! Use --show to display them.\n", None),
    ("hashcat -m 22000 -a 3 wpa.hc22000 ?d?d?d?d", CUT, "?d?d?d?d did not finish: it came to 5.94%"),
    ("john --incremental web.txt", JOHN_CUT, "guesses that no list holds did not finish: it came to 12.50%"),
    ("john --wordlist=rockyou.txt web.txt", JOHN_DONE, None),
    ("john --wordlist=rockyou.txt web.txt", JOHN_CUT, "rockyou did not finish: it came to 12.50%"),
    ("hashcat --show web.txt", CUT, None)])
def test_a_run_that_ends_tells_each_crack_that_did_not_finish_by_what_its_tool_printed(run, command, says, gap):
    """One that still runs goes on past a pause, and is told only once it ended."""
    c, pod, _ = run
    _started(c, command=command)
    _follow(c, over=True)
    assert _gaps(c) == []
    pod.printed, pod.live = {JOB: says}, set()
    _follow(c, over=True)
    assert _gaps(c) == ([] if gap is None else [f"a crack with {gap}"])
    pod.printed = {}                                                       # a later run's pod is another one
    _follow(c, over=True)
    assert _gaps(c) == ([] if gap is None else [f"a crack with {gap}"])


def test_close_out_tells_what_it_cut_and_a_crack_whose_pod_is_gone(run, monkeypatch):
    c, pod, _ = run
    _started(c)
    _started(c, "20250101-000000-000000", "john --wordlist=names.lst shadow.txt")

    async def reap(why: str) -> None:
        pod.live.clear()
    monkeypatch.setattr(c, "reap_pod", reap)
    monkeypatch.setattr(c.reviews, "gated", lambda: (_ for _ in ()).throw(StopAsyncIteration))      # nothing past it matters here
    with pytest.raises((StopAsyncIteration, RuntimeError)):
        asyncio.run(CO.closeout(c))
    assert _gaps(c) == ["a crack with rockyou did not finish: it came to 5.94%", "a crack with names did not finish"]
