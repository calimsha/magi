"""Cheap reloads of the web's reads: a tagged read answers 304 to its tag until a part of the ledger it reads, or an
input it was built from, moves; each tag names its query; a response is of one version of the ledger whatever is written
while it is built; and the change stream names a burst of writes once, with the parts of the ledger it touched."""
import asyncio
import json
import sqlite3
from collections.abc import AsyncGenerator
from typing import Any, cast

import pytest
from fixtures.content import own_tables
from fixtures.engyaml import new_engagement, set_scope
from fixtures.heartbeat import live_heartbeat
from fixtures.ledger_seed import seed
from fixtures.web import ENG, archived, pod_running, seeded_client

import magi.web.api.reads as R
import magi.web.api.stream as S
from magi.config.paths import harness_path
from magi.coordinator.lock import CoordinatorLock
from magi.state import EventStore
from magi.web.context import WebContext
from magi.web.tabs import SUBTABS

NOTE = {"kind": "journal", "category": "operator", "text": "a note"}
UNRELATED = {"kind": "journal", "category": "run", "text": "a line of the run's own"}       # a line of no page but the notes
FINDING = {"kind": "finding.add", "id": "F9", "title": "another", "severity": "high", "artifact": "findings/F9.md",
           "scope_item": "10.0.0.5"}
FINDINGS = (f"{ENG}/tabs/findings", {"sub": "findings"})
HOSTS = (f"{ENG}/tabs/targets", {"sub": "hosts"})
CREDS = (f"{ENG}/tabs/intel", {"sub": "creds"})
ARTIFACTS = (f"{ENG}/tabs/intel", {"sub": "artifacts"})
CONSOLE = (f"{ENG}/tabs/console", {})
INBOX = ("/api/inbox", {})
TAGGED = [CONSOLE, INBOX, FINDINGS, *((FINDINGS[0], {"sub": sub}) for sub in ("leads", "dead-ends", "debrief")),
          (f"{ENG}/tabs/activity", {"sub": "events"}),
          HOSTS, *((CREDS[0], {"sub": sub}) for sub in SUBTABS["intel"]),
          *((f"{ENG}/frags/{name}", {}) for name, fragment in R.FRAGMENTS.items() if fragment.reads is not None)]


def tag_of(c, read) -> str:
    r = c.get(read[0], params=read[1])
    assert r.status_code == 200 and r.headers["etag"].startswith('W/"') and r.headers["cache-control"] == "no-store"
    return r.headers["etag"]


def revalidate(c, read, tag: str):
    return c.get(read[0], params=read[1], headers={"If-None-Match": tag})


def write(d, event=NOTE) -> None:
    with EventStore(d) as st:
        st.apply(event)


# ---------------------------------------------------------------- 304 on an unchanged read

def statuses(c, reads, tags) -> list[int]:
    return [revalidate(c, r, t).status_code for r, t in zip(reads, tags, strict=True)]


def test_a_tab_read_answers_304_to_its_tag_until_a_part_it_reads_moves(tmp_path):
    c, _root, d = seeded_client(tmp_path, browser=True)
    tag = tag_of(c, FINDINGS)
    again = revalidate(c, FINDINGS, tag)
    assert (again.status_code, again.content, again.headers["etag"]) == (304, b"", tag)
    assert tag_of(c, FINDINGS) == tag                                                  # a plain read tags the same
    write(d)
    assert revalidate(c, FINDINGS, tag).status_code == 304
    write(d, FINDING)
    moved = revalidate(c, FINDINGS, tag)
    assert moved.status_code == 200 and moved.headers["etag"] != tag
    assert "F9" in {x["id"] for g in moved.json()["groups"] for x in g["rows"]} and revalidate(c, FINDINGS, moved.headers["etag"]).status_code == 304


def test_a_tag_is_held_as_the_standard_spells_it(tmp_path):
    c, _root, _d = seeded_client(tmp_path, browser=True)
    tag = tag_of(c, FINDINGS)
    for held in (tag, tag.removeprefix("W/"), f'"x", {tag}', "*"):
        assert revalidate(c, FINDINGS, held).status_code == 304, held
    assert revalidate(c, FINDINGS, '"x"').status_code == 200


def test_each_query_string_has_a_tag_of_its_own(tmp_path):
    c, _root, _d = seeded_client(tmp_path, browser=True)
    reads = [FINDINGS, (FINDINGS[0], {"sub": "findings", "status": "accept"}),
             (FINDINGS[0], {"sub": "findings", "q": "weak"}), (FINDINGS[0], {"sub": "findings", "group": "low", "page": "2"}),
             (FINDINGS[0], {"sub": "debrief"}), HOSTS, (HOSTS[0], {"sub": "hosts", "q": "10."})]
    tags = [tag_of(c, r) for r in reads]
    assert len(set(tags)) == len(reads)
    assert statuses(c, reads, tags) == [304] * len(reads)
    assert revalidate(c, reads[0], tags[1]).status_code == 200                         # another query's tag is no tag of this


def test_a_write_moves_the_reads_of_the_parts_it_touches_alone(tmp_path):
    """The run's own journal entry moves the events and notes reads, the operator's the Overview too, a finding all but
    the notes."""
    c, _root, d = seeded_client(tmp_path, browser=True)
    still = [CONSOLE, INBOX, (f"{ENG}/frags/counts", {}), (f"{ENG}/frags/findings", {}), (f"{ENG}/frags/chain", {"findings": "low"})]
    told = [(f"{ENG}/frags/events", {"kind": "finding.add"}), (f"{ENG}/tabs/activity", {"sub": "events"}),
            (f"{ENG}/tabs/intel", {"sub": "notes"}), (f"{ENG}/frags/notes", {})]
    tags, noted = [tag_of(c, r) for r in still], [tag_of(c, r) for r in told]
    assert statuses(c, still, tags) == [304] * len(still) and statuses(c, told, noted) == [304] * len(told)
    write(d, UNRELATED)
    assert statuses(c, still, tags) == [304] * len(still) and statuses(c, told, noted) == [200] * len(told)
    write(d)
    assert statuses(c, still, tags) == [200, 304, 304, 304, 304]
    tags, notes = [tag_of(c, r) for r in still], tag_of(c, told[-1])
    write(d, FINDING)
    assert statuses(c, still, tags) == [200] * len(still) and revalidate(c, told[-1], notes).status_code == 304


def test_a_rebuilt_snapshot_moves_every_tag(tmp_path):
    c, _root, d = seeded_client(tmp_path, browser=True)
    tags = [tag_of(c, r) for r in TAGGED]
    assert len(set(tags)) == len(TAGGED) and statuses(c, TAGGED, tags) == [304] * len(TAGGED)
    with EventStore(d) as st:
        st.rebuild()
    assert statuses(c, TAGGED, tags) == [200] * len(TAGGED)


def test_a_ledger_whose_feed_a_writer_left_behind_is_tagged_by_its_head(tmp_path):
    """A writer that keeps no feed appended: what its events touched is in no position, so every event moves every tag,
    until a writer that keeps the feed starts it again."""
    c, _root, d = seeded_client(tmp_path, browser=True)
    with EventStore(d) as st, sqlite3.connect(d / "magi.db") as conn:
        st.apply(UNRELATED)
        conn.execute("UPDATE meta SET value = CAST(value AS INTEGER) - 1 WHERE key = 'changes_through'")
    tag = tag_of(c, FINDINGS)
    assert revalidate(c, FINDINGS, tag).status_code == 304
    write(d, UNRELATED)
    assert revalidate(c, FINDINGS, tag).status_code == 304 and tag_of(c, FINDINGS) == tag     # the feed restarts at that head
    write(d, FINDING)
    assert revalidate(c, FINDINGS, tag).status_code == 200


def test_an_archived_engagement_answers_304_too(tmp_path):
    c, root, d = seeded_client(tmp_path, browser=True)
    base = f"/api/e/labs/{archived(root, d).name}"
    for read in ((f"{base}/tabs/intel", {"sub": "creds"}), (f"{base}/tabs/targets", {"sub": "hosts"}), (f"{base}/frags/host", {"host": "10.0.0.5"})):
        assert revalidate(c, read, tag_of(c, read)).status_code == 304, read


# ---------------------------------------------------------------- what a tag names besides the ledger

def test_an_edit_of_the_settings_files_moves_the_tag_of_the_reads_that_depend_on_them_only(tmp_path):
    c, _root, d = seeded_client(tmp_path, browser=True)
    reads = [HOSTS, ARTIFACTS, CONSOLE, INBOX, FINDINGS, CREDS]                      # the first four read the settings
    tags = [tag_of(c, r) for r in reads]
    set_scope(d, "10.0.0.5", "10.0.0.6")                                               # engagement.yaml, past the ledger
    assert statuses(c, reads, tags) == [200] * 4 + [304] * 2


def test_an_edit_of_the_order_of_the_hosts_moves_the_tag_of_the_list_and_of_the_debrief(tmp_path, monkeypatch):
    """`content/rank.yaml` is read again when it changes, no restart needed."""
    c, _root, _d = seeded_client(tmp_path, browser=True)
    content = tmp_path / "content"
    own_tables(monkeypatch, content)
    reads = [HOSTS, (FINDINGS[0], {"sub": "debrief"}), CREDS]
    tags = [tag_of(c, r) for r in reads]
    with (content / "rank.yaml").open("a") as f:
        f.write("# the operator's note\n")
    assert statuses(c, reads, tags) == [200, 200, 304]


def test_the_console_tab_is_tagged_with_the_run_it_shows(tmp_path):
    c, _root, d = seeded_client(tmp_path, browser=True)
    tag = tag_of(c, CONSOLE)
    assert revalidate(c, CONSOLE, tag).status_code == 304
    live_heartbeat(d, "running", pid=1, host="h", started_ts="2026-10-08T00:00:00Z")      # the coordinator's status moved
    assert revalidate(c, CONSOLE, tag).status_code == 200
    tag = tag_of(c, CONSOLE)
    live_heartbeat(d, "running", pid=1, host="h", phase="settling", phase_why="goals met")
    assert revalidate(c, CONSOLE, tag).status_code == 200


def test_the_inbox_is_tagged_with_each_engagement_that_has_something_in_it(tmp_path):
    """A write that changes nothing in the inbox keeps the tag; a run, a gate or an unreadable ledger moves it."""
    c, root, d = seeded_client(tmp_path, browser=True)
    other = new_engagement(root / "labs" / "box2", "box2", "lab")
    seed(other, "10.0.0.9").close()
    tag = tag_of(c, INBOX)
    write(other, FINDING | {"scope_item": "10.0.0.9"})
    assert revalidate(c, INBOX, tag).status_code == 304
    live_heartbeat(d, "running", pid=1, host="h")
    held = revalidate(c, INBOX, tag)
    assert held.status_code == 200 and [g["holds_run"] for g in held.json()["gates"]] == [True]
    write(other, {"kind": "gate.open", "scope_item": "10.0.0.9", "gate_kind": "noise", "next_step": "a scan"})
    both = revalidate(c, INBOX, held.headers["etag"])
    assert both.status_code == 200 and [g["engagement"]["slug"] for g in both.json()["gates"]] == ["box1", "box2"]
    write(other, {"kind": "gate.close", "scope_item": "10.0.0.9", "next_step": "a scan"})
    assert revalidate(c, INBOX, both.headers["etag"]).status_code == 200 and tag_of(c, INBOX) == held.headers["etag"]
    with sqlite3.connect(other / "magi.db") as conn:             # a ledger below the floor
        conn.execute("update meta set value = '1' where key = 'schema_version'")
    lost = revalidate(c, INBOX, held.headers["etag"])
    assert lost.status_code == 200 and [x["slug"] for x in lost.json()["unreadable"]] == ["box2"]
    assert revalidate(c, INBOX, lost.headers["etag"]).status_code == 304


def test_an_inbox_whose_ledger_failed_as_it_was_built_is_not_tagged(tmp_path, monkeypatch):
    """The failure is no part of the version: a tagged answer would be handed out again once the ledger reads."""
    c, _root, _d = seeded_client(tmp_path, browser=True)

    def failing(*_a):
        raise sqlite3.OperationalError("disk I/O error")
    with monkeypatch.context() as mp:
        mp.setattr(R, "pending_gates", failing)
        r = c.get(INBOX[0])
    assert r.json()["gates"] == [] and len(r.json()["unreadable"]) == 1 and "etag" not in r.headers
    assert tag_of(c, INBOX) and len(c.get(INBOX[0]).json()["gates"]) == 1


@pytest.mark.parametrize("read", [(f"{ENG}/tabs/findings", {"sub": "deliverables"}),
                                  (f"{ENG}/tabs/activity", {"sub": "live"}), (f"{ENG}/frags/sessions", {}),
                                  (ENG, {}), (f"{ENG}/targets", {}), (f"{ENG}/actions", {})])
def test_a_read_of_what_has_no_version_is_built_every_time_and_tagged_never(tmp_path, monkeypatch, read):
    c, _root, _d = seeded_client(tmp_path, browser=True)
    pod_running(monkeypatch, jobs=[])
    first = c.get(read[0], params=read[1])
    assert first.status_code == 200 and "etag" not in first.headers
    assert c.get(read[0], params=read[1], headers={"If-None-Match": "*"}).status_code == 200


# ---------------------------------------------------------------- one version of the ledger per response


def test_a_frame_header_is_of_the_version_the_request_found_though_the_spend_moves_while_it_is_built(tmp_path, monkeypatch):
    c, _root, d = seeded_client(tmp_path, browser=True)
    pod_running(monkeypatch)
    before = c.get(ENG).json()["status"]
    real = R.pod_job

    def pod_job_after_a_call(ctx, d_):
        with EventStore(d) as st:
            st.runs.record_usage(worker_id="handler-1", role="handler", binding="glm", input_tokens=1, output_tokens=1,
                                 cost_usd=7.0)
        return real(ctx, d_)
    monkeypatch.setattr(R, "pod_job", pod_job_after_a_call)
    during = c.get(ENG).json()["status"]
    assert (during["cost"], during["by_model"]) == (before["cost"], before["by_model"])
    monkeypatch.setattr(R, "pod_job", real)
    assert c.get(ENG).json()["status"]["cost"] == before["cost"] + 7.0


# ---------------------------------------------------------------- the change stream

def test_the_stream_names_a_change_once_at_the_sample_that_sees_it_and_a_quiet_ledger_not_at_all(monkeypatch):
    monkeypatch.setattr(S, "SAMPLE_S", 0.01)
    samples = iter(["before", "before", "after", "after"])

    class Listening:
        async def is_disconnected(self) -> bool:
            return False

    async def events(n: int) -> list[str]:
        out = []
        gen = cast(AsyncGenerator[str, None], S.changes(cast(Any, Listening()), lambda: {"labs/box1": next(samples)},
                                                        tick=False))
        for _ in range(n):
            out.append(await anext(gen))
        await gen.aclose()
        return out
    first, quiet, change, after = asyncio.run(events(4))
    named = [json.loads(e.split("data: ")[1])["changed"] if "data: " in e else None for e in (first, quiet, change, after)]
    assert named == [["labs/box1"], None, ["labs/box1"], None] and quiet == after == ": idle\n\n"


def test_a_burst_of_real_writes_between_two_samples_is_one_change(tmp_path):
    c, root, d = seeded_client(tmp_path, browser=True)
    ctx = WebContext(root, harness_path())

    def sample() -> dict[str, str]:
        return {**S.all_engagements(ctx), **S.engagement_sources(ctx, "labs", "box1")}
    before = sample()
    with EventStore(d) as st:
        st.apply_many([NOTE] * 25)
    noted = sample()
    assert S.changed(before, noted) == ["labs/box1", "journal", "lines", "notes"]
    write(d, UNRELATED)
    unlisted = sample()
    assert S.changed(noted, unlisted) == ["labs/box1", "journal", "notes"]
    write(d, FINDING)
    found = sample()
    named = {*S.changed(unlisted, found)}
    assert {"findings", "finding.add", "lines"} <= named
    assert not {"coverage", "gates", "journal", "ledger", "run"} & named
    assert S.changed(sample(), sample()) == []
    making = CoordinatorLock(d, runs=False, doing="the pod is still being made ready")
    making.acquire()
    held = sample()
    making.release()
    assert S.changed(found, held) == S.changed(held, sample()) == ["labs/box1"]         # so the index offers Start again
    live_heartbeat(d, "running", running=["10.0.0.5"], phase="settling")
    ran = sample()
    assert S.changed(found, ran) == ["labs/box1", "run"]
    set_scope(d, "10.0.0.5", "10.0.0.6")                                               # engagement.yaml, past the ledger
    edited = sample()
    assert S.changed(ran, edited) == ["labs/box1"]                                     # so the inbox is asked for again
    with harness_path().open("a") as f:
        f.write("# the operator's note\n")
    assert S.changed(edited, sample()) == ["labs/box1"]
    with EventStore(d) as st:
        st.rebuild()
    assert "ledger" in S.changed(ran, sample())
    c.close()
