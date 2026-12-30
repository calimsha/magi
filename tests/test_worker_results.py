"""What a tool call returns and leaves behind: result shaping (read_file paging, grep, ANSI, the character budget),
the journal line and the turn guard's call state."""
import re
from types import SimpleNamespace

import pytest
from fixtures.pod import MemoryPod
from fixtures.worker import caller, mcp_over, refused_text, text_caller, worker_ctx
from fixtures.worker import scope_ctx as _scope_ctx

from magi.engagement.profile import DeliverableDoc, WorkProfile
from magi.mcp.results import clip_result, strip_ansi
from magi.mcp.worker import build_worker_mcp, result_budget


class _Output(MemoryPod):
    """A pod whose grep finds 200 matches and whose job j42 ends with 50k characters of ANSI-coloured output: the
    command results `MemoryPod` does not model."""

    def grep(self, pattern, path, max_lines=200, max_chars=None):
        return "".join(f"/workspace/t.java:{n}:match {n} {'y' * 40}\n" for n in range(200))

    def job_wait(self, job_id, max_seconds, worker_id=None, until=None):
        return SimpleNamespace(job_id="j42", status="done", exit_code=0, duration_s=1.0, note="", matched=None,
                               text=lambda: "\x1b[32mOK\x1b[0m\n" + "B" * 50_000)


def _numbered(n: int, pad: int = 0) -> str:
    """`n` lines `line 0000`, `line 0001`, …, each widened by `pad` characters."""
    return "".join(f"line {i:04d}{' ' + 'x' * pad if pad else ''}\n" for i in range(n))


def _tools(tmp_path, pod: MemoryPod, *, budget: int | None = None, cap: int | None = None):
    """(ctx, call): a handler over `pod` whose results are held to `budget` characters (raisable to `cap`); `call(tool,
    **arguments)` is the text of the tool's result."""
    ctx = worker_ctx(tmp_path, "handler")
    if budget:
        ctx.max_tool_result_chars = budget
    if cap:
        ctx.max_result_chars_cap = cap
    return ctx, text_caller(mcp_over(ctx, pod))


def _next_offset(result: str) -> int:
    """The offset a paged result's marker says the next page starts at."""
    return int(result.split("continue with offset=", 1)[1].split(";", 1)[0])


def test_clip_result_keeps_the_head_and_the_tail_and_the_hint_it_was_given():
    text = "".join(f"line {i:04d}\n" for i in range(1000))      # 10k chars
    assert clip_result(text, 20_000) == text and clip_result(text, 0) == text
    out = clip_result(text, 3000, "read slices")
    assert out[:2000] == text[:2000] and out[-1000:] == text[-1000:]          # ≈2/3 head, ≈1/3 tail
    assert "read slices" in out and len(out) < 3000 + 120


@pytest.mark.parametrize(("lines", "pad", "budget", "offset", "limit", "stop"), [
    (400, 90, 3_000, 1, 400, "budget"),         # the character budget cuts the page before the slice ends
    (5_000, 90, 2_000, 1, 200, "budget"),
    (5_000, 0, None, 1, 200, "limit"),          # the slice ends first and still says where the file ends
    (5_000, 0, None, 4_900, 200, "end"),        # the last page of a long file
    (3, 0, None, 1, 200, "end"),                # a short file read whole
], ids=["budget-cut", "budget-cut-inside-limit", "limit-cut", "last-page", "whole-file"])
def test_read_file_pages_whole_lines_and_names_the_next_offset(tmp_path, lines, pad, budget, offset, limit, stop):
    """A cut page names the file's total and the next offset; one that reaches the end of the file has no marker."""
    _, call = _tools(tmp_path, MemoryPod({"f.txt": _numbered(lines, pad)}), budget=budget)
    page = call("read_file", path="/workspace/f.txt", offset=offset, limit=limit)
    shown = [ln for ln in page.splitlines() if ln.startswith("line ")]
    assert shown[0].startswith(f"line {offset - 1:04d}")                      # whole lines from the start
    if stop == "end":
        assert "continue with offset=" not in page and shown[-1].startswith(f"line {lines - 1:04d}")
        return
    nxt = _next_offset(page)
    assert nxt == offset + len(shown) and page.endswith("]\n")                # the marker closes the result
    assert f"[lines {offset}-{nxt - 1} of {lines}; continue with offset={nxt};" in page
    assert (nxt == offset + limit) == (stop == "limit")                       # cut by the slice, or by the budget
    second = call("read_file", path="/workspace/f.txt", offset=nxt, limit=limit)
    assert second.startswith(f"line {nxt - 1:04d}") and second != page        # the next page starts where this ended


def test_read_file_cuts_an_over_budget_line_to_the_budget(tmp_path):
    line = "var a=1;" + "b" * 60_000
    _, call = _tools(tmp_path, MemoryPod({"minified.js": line}), budget=3_000)
    r = call("read_file", path="/workspace/minified.js")
    assert r.startswith("var a=1;") and len(r) <= 3_000 + 300 < len(line)


def test_grep_never_splits_a_match_and_reports_the_rest(tmp_path):
    _, call = _tools(tmp_path, _Output(), budget=2_000)
    r = call("grep", pattern="match", path="/workspace")
    assert r.startswith("/workspace/t.java:0:match 0")                        # whole matches
    shown = len([ln for ln in r.splitlines() if ln.startswith("/workspace")])
    more = int(r.split("[", 1)[1].split(" more", 1)[0])
    assert shown + more == 200
    assert all(len(ln) < 2_000 for ln in r.splitlines())                      # no split match


def test_max_chars_raises_up_to_the_cap_and_clamps_above_it(tmp_path):
    _, call = _tools(tmp_path, MemoryPod({"big.txt": _numbered(400, pad=90)}), budget=3_000, cap=10_000)
    assert "max_chars up to 10000" in call("read_file", path="/workspace/big.txt", offset=1, limit=400)
    raised = call("read_file", path="/workspace/big.txt", offset=1, limit=400, max_chars=8_000)
    assert 3_000 < len(raised) < 8_000 + 400                                  # the raise was honoured
    clamped = call("read_file", path="/workspace/big.txt", offset=1, limit=400, max_chars=50_000)
    assert len(raised) < len(clamped) < 10_000 + 400                          # held to the cap


def test_ansi_escapes_are_stripped_before_clipping(tmp_path):
    assert strip_ansi("\x1b[32mOK\x1b[0m \x1b[1;32mdone\x1b[0m\n\x1b]0;title\x07after") == "OK done\nafter"
    _, call = _tools(tmp_path, _Output(), budget=500)
    r = call("job_wait", job_id="j42")
    assert "\x1b" not in r and r.startswith("[job j42 done exit=0]\nOK\n")


def test_a_session_nothing_configures_clips_a_job_result_at_8000_characters_and_names_both_ways_to_read_it_whole(tmp_path):
    """The marker names the job's output file, `read_file` for slices of it and `job_tail` for its end."""
    _, call = _tools(tmp_path, _Output())
    clipped = re.fullmatch(r"(.*?)\n…\[(.*?)\]…\n(.*)", call("job_wait", job_id="j42"), re.DOTALL)
    assert clipped is not None
    head, marker, tail = clipped.groups()
    assert len(head) + len(tail) == 8_000 and marker.startswith("42025 of 50025 chars omitted")
    assert all(way in marker for way in ("/workspace/jobs/j42.out", "read_file(", "job_tail("))


def test_skills_are_never_clipped_and_never_paged(tmp_path):
    ctx = worker_ctx(tmp_path, "handler")
    ctx.max_tool_result_chars = 3_000
    call = text_caller(build_worker_mcp(ctx))
    skill, ref = ctx.skills.load("ad-methodology"), ctx.skills.ref("adcs-methodology", "adcs-enumeration")
    assert len(skill) > ctx.max_tool_result_chars and len(ref) > ctx.max_tool_result_chars
    assert call("skill_load", name="ad-methodology") == skill
    assert call("skill_ref", skill="adcs-methodology", name="adcs-enumeration") == ref


def test_a_work_file_raises_the_result_budget_and_never_lowers_it():
    report = DeliverableDoc(file="report.md", template="report-code-audit.md", audience="client")
    work = WorkProfile(description="", scope_kinds=["repo"], deliverables=[report])
    for own, budget in ((24_000, 24_000), (None, 8_000), (4_000, 8_000)):
        assert result_budget(work.model_copy(update={"max_tool_result_chars": own})) == budget, own


def test_each_magi_call_is_journaled_redacted_for_the_next_session(tmp_path):
    """A written file's content is kept as its length, a refused call as its tool and reason alone."""
    ctx = _scope_ctx(tmp_path)
    call = caller(mcp_over(ctx, MemoryPod()))
    call("write_file", path="notes.md", content="x" * 50)
    call("exec", command="sshpass -p hunter2 ssh root@10.0.0.9")
    written, refused = list(ctx.journal)
    assert written == "write_file(path=notes.md, content=<50 chars>) → /workspace/notes.md"
    assert refused.startswith("exec(…) → REFUSED: out of scope")
    assert "hunter2" not in refused


def test_the_journal_line_of_a_call_shows_its_result_with_a_secret_it_carries_redacted(tmp_path):
    """The line ends with the result's first line, redacted, though the worker read it whole."""
    secret = "Hunter" + "2xyzQ9"
    ctx = _scope_ctx(tmp_path)
    pod = MemoryPod({"notes.md": f"login password: {secret} for the panel\nsecond line\n"})
    read = text_caller(mcp_over(ctx, pod))
    assert secret in read("read_file", path="notes.md")
    [line] = ctx.journal
    assert line.startswith("read_file(path=notes.md) → login password: ") and line.endswith(" for the panel")
    assert secret not in line


def test_tool_calls_keep_the_turn_guard_state_current(tmp_path):
    ctx = worker_ctx(tmp_path, "handler")
    call = caller(build_worker_mcp(ctx))
    seen: list[int] = []
    real = ctx.skills.load
    ctx.skills.load = lambda name: seen.append(ctx.turn.calls_inflight) or real(name)   # type: ignore[method-assign]
    call("skill_load", name="web-recon")
    assert seen == [1] and ctx.turn.calls_inflight == 0 and ctx.turn.last_call_at is not None and ctx.turn.last_result == "ok"
    call("skill_load", name="nope")
    assert ctx.turn.last_result == "error" and ctx.turn.refusal_streak == 0
    for _ in range(2):                                                    # a worker acts on its own target only
        assert refused_text(call("record_attempt", scope_item="h2", facet="x"))
    assert ctx.turn.last_result == "refused" and ctx.turn.refusal_streak == 2
    call("skill_load", name="web-recon")
    assert ctx.turn.refusal_streak == 0


def test_a_hand_back_refused_for_its_length_does_not_extend_the_refusal_streak(tmp_path):
    """The streak retires a session and counts only harness refusals: a length refusal ends it."""
    from magi.mcp.handback import STAGE_MAX
    ctx = worker_ctx(tmp_path, "handler")
    call = caller(build_worker_mcp(ctx))
    for _ in range(2):
        refused_text(call("record_attempt", scope_item="h2", facet="x"))
    assert ctx.turn.refusal_streak == 2
    for _ in range(8):
        refused_text(call("handback", summary="ok", next_objective="x" * (STAGE_MAX + 1)))
        assert ctx.turn.refusal_streak == 0 and ctx.turn.last_result == "format"
    assert ctx.handbacks == []


def test_job_wait_says_when_a_running_job_started_and_reports_it_stalled_once_its_output_is_silent(monkeypatch, tmp_path):
    """Five silent minutes make it stalled; the session keeps the job, for its retirement reason, until it ends."""
    import os
    import time

    from fixtures.pod import local_pod
    from fixtures.worker import tool_text

    pod = local_pod(monkeypatch, tmp_path)
    svc = pod.exec()
    ctx = worker_ctx(tmp_path, "handler")
    call = caller(mcp_over(ctx, svc))
    try:
        jid = svc.job_start("echo started; sleep 300", cwd=pod.workspace, worker_id=ctx.worker_id)
        out = tool_text(call("job_wait", job_id=jid, max_seconds=0.3))
        assert re.match(rf"\[job {jid} running, started [01]s ago, last output [01]s ago\]\nstarted", out), out
        assert ctx.waiting_on is not None and ctx.waiting_on.startswith(f"job {jid} running, started")
        past = time.time() - 400
        for ext in ("out", "err"):
            os.utime(pod.jobs / f"{jid}.{ext}", (past, past))
        os.utime(pod.jobs / f"{jid}.pid", (past - 100, past - 100))
        out = tool_text(call("job_wait", job_id=jid, max_seconds=0.3))
        assert re.match(rf"\[job {jid} stalled, started 50[01]s ago, no output for 40[01]s\]\n", out), out
        assert "job_kill" in out and ctx.waiting_on.startswith(f"job {jid} stalled")
        assert tool_text(call("job_kill", job_id=jid)) == "killed" and ctx.waiting_on is None
        out = tool_text(call("job_wait", job_id=jid, max_seconds=5))
        assert out.startswith(f"[job {jid} done exit=") and ctx.waiting_on is None
    finally:
        pod.close()


def test_waiting_on_a_pipeline_job_is_progress_silent_or_not_and_waiting_on_any_other_job_is_not(
        monkeypatch, tmp_path):
    """A pipeline prints what it finds, not its progress, so a scout that waits on a long run is not stalled."""
    import os
    import time

    from fixtures.pod import local_pod

    from magi.mcp.recording import ran

    pod = local_pod(monkeypatch, tmp_path)
    svc = pod.exec()
    ctx = worker_ctx(tmp_path, "scout")
    progress = []
    monkeypatch.setattr(ctx.budget.stall, "progress", lambda: progress.append(1))
    call = caller(mcp_over(ctx, svc))
    try:
        mine = svc.job_start("echo go; sleep 300", cwd=pod.workspace, worker_id=ctx.worker_id)
        other = svc.job_start("echo go; sleep 300", cwd=pod.workspace, worker_id=ctx.worker_id)
        ctx.pipeline_jobs[mine] = ""                   # as `pipeline_start` registers it and records its run
        assert ran(ctx, "int-sweep", "10.0.0.0/24", "started", job=mine) is None
        call("job_wait", job_id=other, max_seconds=0.3)
        assert progress == []
        call("job_wait", job_id=mine, max_seconds=0.3)
        assert progress == [1]
        past = time.time() - 400
        for ext in ("out", "err"):
            os.utime(pod.jobs / f"{mine}.{ext}", (past, past))
        os.utime(pod.jobs / f"{mine}.pid", (past - 100, past - 100))
        call("job_wait", job_id=mine, max_seconds=0.3)       # silent for five minutes: a pipeline is never stalled
        assert progress == [1, 1]
        call("job_tail", job_id=mine)                  # a first tail of a pipeline job brings output
        call("job_tail", job_id=mine)                  # the same output again is polling
        call("job_tail", job_id=other)                 # another job's is never progress
        assert progress == [1, 1, 1]
    finally:
        pod.close()
