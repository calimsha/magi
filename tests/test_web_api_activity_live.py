"""The client's Activity live view (`web/api/stream.py`, `web/logview.py`): the live log's stream, from its last lines on
and across a rotation, the coordinator resource and the workers of the log."""
import asyncio
import json
import os

from fixtures.heartbeat import live_heartbeat
from fixtures.web import ENG, seeded_client

from magi.engagement.layout import rotated
from magi.web import logview as LV


def messages(body: str) -> list[dict]:
    """The JSON records of an SSE body, in order."""
    return [json.loads(m.removeprefix("data: ")) for m in body.split("\n\n") if m.startswith("data: ")]


async def opened(gen) -> dict:
    """What the stream `gen` begins with: the reconnect delay, then the `tail` event, whose data this is."""
    assert await anext(gen) == "retry: 2000\n\n"
    kind, data = (await anext(gen)).split("\n", 1)
    assert kind == "event: tail"
    return json.loads(data.removeprefix("data: "))


def live_view(d, worker: str | None = None) -> dict:
    """What the live log of the engagement at `d` begins with (`worker` narrows it to one worker's lines)."""
    async def begin() -> dict:
        gen = LV.sse_lines(d / "coordinator.log", worker=worker)
        tail = await opened(gen)
        await gen.aclose()
        return tail
    return asyncio.run(begin())


def test_the_log_stream_sends_each_record_as_json_with_its_display_fields(tmp_path, monkeypatch):
    c, _root, d = seeded_client(tmp_path, browser=True)
    seen = {}
    records = [{"ts": "2026-10-09T13:49:09Z", "kind": "tool_call", "worker": "handler:10.0.0.5", "text": "exec",
                "input": "{'command': 'id'}"},
               {"ts": "2026-10-09T13:49:10Z", "kind": "text", "worker": "handler:10.0.0.5",
                "text": "one\r\ntwo\n\u2028<script>alert(1)</script>"}]

    async def follow(path, *, worker=None, **_kw):
        seen.update(path=path, worker=worker)
        yield []
        yield [{**r, **LV.ev(r)} for r in records]
    monkeypatch.setattr(LV, "follow_log", follow)
    r = c.get(f"{ENG}/log/stream", params={"worker": "handler:10.0.0.5"})
    assert r.status_code == 200 and r.headers["content-type"].startswith("text/event-stream")
    assert r.headers["cache-control"] == "no-cache" and r.text.startswith("retry: 2000\n\n")
    assert seen["worker"] == "handler:10.0.0.5" and seen["path"].name == "coordinator.log" and seen["path"].parent.resolve() == d.resolve()
    got = messages(r.text)
    assert got == [{**rec, **LV.ev(rec)} for rec in records]                  # one message per record, text intact
    assert (got[0]["hm"], got[0]["who"], got[0]["k"], got[0]["cls"], got[0]["merge"]) == ("13:49:09", "handler:10.0.0.5", "⚙", "tool_call", "")
    assert got[1]["merge"] == "text" and got[1]["body"] == records[1]["text"]
    assert c.get(f"{ENG}/log/stream").status_code == 200 and seen["worker"] is None


def test_the_log_stream_follows_the_log_from_its_end_and_never_carries_reasoning(tmp_path, monkeypatch):
    """A line written at any moment while the stream starts comes once, a rotation at that moment included."""
    _c, _root, d = seeded_client(tmp_path, browser=True)
    log, place, read = d / "coordinator.log", LV._tail_place, LV.LogReader.read

    def says(text: str) -> None:
        append_log(d, {"kind": "thought", "worker": "h1", "text": "reasoning"},
                   {"kind": "log", "worker": "h2", "text": "other worker"}, {"kind": "log", "worker": "h1", "text": text})

    def placed(*args):
        at = place(*args)
        says("as its place is found")
        os.replace(log, rotated(log))
        says("in the new file")
        return at

    def read_once(self):
        got = read(self)
        if not reads:
            says("as the first lines are read")
        reads.append(got)
        return got
    reads: list = []
    monkeypatch.setattr(LV, "_tail_place", placed)
    monkeypatch.setattr(LV.LogReader, "read", read_once)
    says("before")

    async def follow() -> list[str]:
        gen = LV.sse_lines(log, worker="h1")
        got = [r["text"] for r in (await opened(gen))["lines"]]
        got.append(messages(await asyncio.wait_for(anext(gen), 5))[0]["text"])
        says("once it follows")
        got.append(messages(await asyncio.wait_for(anext(gen), 5))[0]["text"])
        await gen.aclose()
        return got
    assert asyncio.run(follow()) == ["before", "as its place is found", "in the new file", "as the first lines are read",
                                     "once it follows"]


def test_the_coordinator_resource_reports_the_run_and_the_tail_of_its_stdout(tmp_path):
    c, _root, d = seeded_client(tmp_path, browser=True)
    idle = c.get(f"{ENG}/coordinator").json()
    assert idle["co"]["alive"] is False and idle["out_tail"] is None
    live_heartbeat(d, "running", running=("10.0.0.5",), pid=7, host="core", spawns_this_run=2, resumes_this_run=1)
    (d / "coordinator.out").write_text("".join(f"out {i}\n" for i in range(1, 61)))
    run = c.get(f"{ENG}/coordinator").json()
    assert (run["co"]["alive"], run["co"]["status"], run["co"]["workers"]) == (True, "running", ["handler:10.0.0.5"])
    assert (run["co"]["pid"], run["co"]["spawns_this_run"], run["co"]["resumes_this_run"]) == (7, 2, 1)
    assert run["out_tail"].splitlines() == [f"out {i}" for i in range(21, 61)]


def test_a_working_session_reads_stale_without_a_live_coordinator(tmp_path):
    c, _root, d = seeded_client(tmp_path, browser=True)

    def handler() -> dict:
        return next(r for r in c.get(f"{ENG}/frags/sessions").json()["rows"] if r["worker_id"] == "handler-1")
    row = handler()
    assert (row["role"], row["binding"], row["scope_item"], row["status"]) == ("handler", "glm", "10.0.0.5", "working")
    assert row["label"][1] is True
    live_heartbeat(d, "running", running=("10.0.0.5",))
    assert handler()["label"][1] is False


def append_log(d, *records: dict) -> None:
    with (d / "coordinator.log").open("a") as fh:
        fh.writelines(json.dumps(r) + "\n" for r in records)


# ---------------------------------------------------------------- the live view's lines and workers
def test_the_live_view_folds_a_tool_result_to_its_text(tmp_path):
    _c, _root, d = seeded_client(tmp_path, browser=True)
    envelope = repr({"type": "success", "content": [{"type": "text", "text": "uid=0(root) gid=0(root)\n" + "x" * 300}],
                     "_meta": {"approval": {}}})
    append_log(d, {"ts": "2026-10-09T13:49:09Z", "kind": "tool_result", "worker": "handler:10.0.0.5", "text": envelope})
    page = live_view(d)
    assert "hello log" in [x["text"] for x in page["lines"]]
    line = next(x for x in page["lines"] if x["kind"] == "tool_result")
    assert (line["hm"], line["who"], line["fold"], line["cls"]) == ("13:49:09", "handler:10.0.0.5", True, "tool_result")
    assert line["body"] == "uid=0(root) gid=0(root)\n" + "x" * 300 and "'type'" not in line["body"]       # the envelope is unwrapped
    assert line["summary"] == ("uid=0(root) gid=0(root) " + "x" * 300)[:LV.FOLD_AT] + "…"


def test_the_live_view_lists_every_worker_of_the_log_and_filters_by_worker(tmp_path):
    _c, _root, d = seeded_client(tmp_path, browser=True)
    append_log(d, {"ts": "2026-10-09T13:49:09Z", "kind": "tool_result", "worker": "handler:10.0.0.5", "text": "ok"},
               {"ts": "2026-10-09T13:49:10Z", "kind": "text", "worker": "reviewer:F1", "text": "looks right"})
    page = live_view(d)
    assert page["workers"] == ["handler:10.0.0.5", "reviewer:F1"]                  # ended ones included
    one = live_view(d, worker="reviewer:F1")
    assert [x["text"] for x in one["lines"]] == ["looks right"]
    assert one["workers"] == page["workers"]                                       # the filter keeps every worker selectable
    assert live_view(d, worker="handler:old")["lines"] == []


def test_each_kind_of_log_record_reads_with_the_display_fields_the_stream_sends(tmp_path):
    _c, _root, d = seeded_client(tmp_path, browser=True)
    (d / "coordinator.log").write_text("")
    error = repr({"type": "error", "content": [{"type": "text", "text": "denied"}]})
    cut = repr({"type": "success", "content": [{"type": "text", "text": "drwx 1 root .\n" + "z" * 600}]})[:120]
    structured = repr({"type": "success", "content": [], "structured_content": {"seconds": 30}})
    append_log(d, {"kind": "text", "text": "a"}, {"ts": "t", "kind": "tool_call", "text": "exec", "input": "{'command': 'id'}"},
               {"kind": "tool_result", "worker": "w", "text": error}, {"kind": "tool_result", "text": cut},
               {"kind": "tool_result", "text": structured}, {"kind": "tool_result", "text": "{not a literal"},
               {"kind": "tool_result", "text": "__import__('os')"}, {"text": "no kind"}, {"kind": "error", "text": "e"},
               {"kind": "status", "text": "s"}, {"kind": "log", "text": "l"})
    text, call, denied, truncated, structured_line, literal, evaluated, bare, err, status, plain = live_view(d)["lines"]
    assert text["merge"] == "text" and text["who"] == "coordinator"
    assert [x["merge"] for x in (call, denied, truncated, bare, err, status, plain)] == [""] * 7     # only text fragments join
    assert (call["hm"], call["who"], call["cls"], call["fold"]) == ("t", "coordinator", "tool_call", False)
    assert call["body"] == call["summary"] == "exec {'command': 'id'}"
    assert denied["body"] == "denied" and denied["fold"] and "error" in denied["cls"] and denied["who"] == "w"
    assert truncated["body"] == "drwx 1 root .\n" + "z" * cut.count("z") + "…" and "error" not in truncated["cls"]   # cut by the log cap
    assert structured_line["body"] == '{"seconds": 30}'
    assert literal["body"] == "{not a literal" and evaluated["body"] == "__import__('os')"       # parsed as a literal only, never run
    assert bare["cls"] == "log" and err["cls"] == "error" and status["k"] == "●"
    append_log(d, {"kind": "tool_call", "text": "exec", "input": "x" * 400})
    assert live_view(d)["lines"][-1]["fold"] is True                                             # a long call folds


HOSTILE = ("<script>alert(1)</script>", '"><img src=x onerror=1>')


def test_the_live_view_joins_a_workers_message_fragments_and_hands_the_client_the_text_as_written(tmp_path):
    _c, _root, d = seeded_client(tmp_path, browser=True)
    append_log(d, {"ts": "2026-10-09T13:49:09Z", "kind": "text", "worker": "reviewer:F1", "text": "looks "},
               {"ts": "2026-10-09T13:49:10Z", "kind": "text", "worker": "reviewer:F1", "text": "right"},
               {"ts": "2026-10-09T13:49:11Z", "kind": "text", "worker": "handler:10.0.0.5", "text": HOSTILE[0]},
               {"ts": "2026-10-09T13:49:12Z", "kind": "tool_call", "worker": "w" + HOSTILE[1], "text": HOSTILE[1], "input": ""})
    lines = live_view(d)["lines"]
    assert len(lines) == 5                                                       # the two reviewer fragments are one line
    merged, hostile_text, hostile_call = lines[2:]
    assert (merged["text"], merged["hm"], merged["merge"]) == ("looks right", "13:49:09", "text")
    assert merged["ts"] == "2026-10-09T13:49:09Z" and merged["who"] == "reviewer:F1"     # stamped with the first fragment's time
    assert hostile_text["text"] == hostile_text["body"] == HOSTILE[0]              # text, never markup: the client prints it as such
    assert hostile_call["who"] == "w" + HOSTILE[1] and hostile_call["body"] == HOSTILE[1]
    assert [x["worker"] for x in lines[2:]] == ["reviewer:F1", "handler:10.0.0.5", "w" + HOSTILE[1]]


def test_the_live_view_reads_only_the_end_of_the_log_hides_reasoning_and_coalesces_messages(tmp_path):
    _c, _root, d = seeded_client(tmp_path, browser=True)
    log = d / "coordinator.log"
    filler = json.dumps({"ts": "t0", "kind": "log", "text": "x" * 200}) + "\n"
    tail = [{"ts": "t1", "kind": "tool_call", "worker": "h1", "text": "exec", "input": "id"},
            {"ts": "t2", "kind": "text", "worker": "h1", "text": "I "},
            {"ts": "t3", "kind": "thought", "worker": "h1", "text": "secret chain of thought"},
            {"ts": "t3", "kind": "text", "worker": "h1", "text": "think "},
            {"ts": "t4", "kind": "text", "worker": "h2", "text": "other worker"},
            {"ts": "t5", "kind": "text", "worker": "h1", "text": "again"},
            {"ts": "t6", "kind": "text", "worker": "h1", "text": " so"},
            {"ts": "t7", "kind": "log", "text": "done"}]
    with log.open("w") as fh:
        fh.write(filler * 400)                                                 # more than the 300-line window
        fh.writelines(json.dumps(r) + "\n" for r in tail)
    lines = live_view(d)["lines"]
    assert len(lines) == 300 and "chain of thought" not in json.dumps(lines)
    assert [(x["kind"], x.get("worker"), x["text"], x["ts"]) for x in lines[-5:]] == [
        ("tool_call", "h1", "exec", "t1"), ("text", "h1", "I think ", "t2"), ("text", "h2", "other worker", "t4"),
        ("text", "h1", "again so", "t5"), ("log", None, "done", "t7")]


def test_the_live_view_reads_only_the_end_of_the_log(tmp_path):
    log = tmp_path / "coordinator.log"
    filler = json.dumps({"ts": "t0", "kind": "log", "text": "x" * 200}) + "\n"
    with log.open("w") as fh:
        fh.write(filler * 40_000)                                              # ~8.5 MB of history
        fh.writelines(json.dumps(r) + "\n" for r in ({"ts": "t1", "kind": "tool_call", "worker": "h1", "text": "exec", "input": "id"},
                                                     {"ts": "t2", "kind": "log", "text": "done"}))
    read = [0]

    class Counting:
        def __init__(self, fh):
            self.fh, self.fileno = fh, fh.fileno

        def read(self, n=-1):
            b = self.fh.read(n)
            read[0] += len(b)
            return b

        def seek(self, *a):
            return self.fh.seek(*a)

        def __enter__(self):
            return self

        def __exit__(self, *a):
            self.fh.close()

    class CountingPath(type(log)):
        def open(self, *a, **k):  # pyright: ignore[reportIncompatibleMethodOverride]
            return Counting(super().open(*a, **k))
    assert [r["text"] for r in LV.LogReader(CountingPath(log), 2, None).read()] == ["exec", "done"]
    assert read[0] <= 128 * 1024, f"read {read[0]} bytes of a {log.stat().st_size}-byte log"   # never the whole log


def test_the_live_view_continues_into_the_rotated_log_and_the_stream_follows_a_rotation(tmp_path):
    _c, _root, d = seeded_client(tmp_path, browser=True)
    log = d / "coordinator.log"
    rotated(log).write_text("".join(json.dumps({"ts": f"o{i}", "kind": "log", "text": f"old {i}"}) + "\n" for i in range(3)))
    log.write_text(json.dumps({"ts": "n0", "kind": "log", "text": "new 0"}) + "\n")
    assert [x["text"] for x in live_view(d)["lines"]] == ["old 0", "old 1", "old 2", "new 0"]

    async def follow() -> list[str]:
        gen = LV.sse_lines(log)
        await opened(gen)
        with log.open("a") as fh:
            fh.write(json.dumps({"kind": "log", "text": "before rotation"}) + "\n")
        os.replace(log, rotated(log))                                          # rotated before the follower read it
        log.write_text(json.dumps({"kind": "log", "text": "after rotation"}) + "\n")
        got = [messages(await asyncio.wait_for(anext(gen), 3))[0]["text"], messages(await asyncio.wait_for(anext(gen), 3))[0]["text"]]
        await gen.aclose()
        return got
    assert asyncio.run(follow()) == ["before rotation", "after rotation"]


def test_a_jobs_file_opens_selected_and_a_command_file_reads_from_its_top(tmp_path):
    c, _root, _d = seeded_client(tmp_path, browser=True)

    def files(**params) -> dict:
        return c.get(f"{ENG}/tabs/activity", params={"sub": "files", **params}).json()
    assert (files()["sel"], files()["sel_tail"]) == (None, False)                          # nothing selected
    out = files(id="/workspace/jobs/x.out")
    assert (out["sel"], out["sel_tail"]) == ("/workspace/jobs/x.out", True)               # a job's output opens at its end
    sh = files(id="/workspace/jobs/x.sh")
    assert (sh["sel"], sh["sel_tail"]) == ("/workspace/jobs/x.sh", False)                 # its command reads from the top
