"""The coordinator's heartbeat file (`coordinator.state.json`) as a coordinator writes it, and the coordinator and turn
locks held as a run and a planner's turn hold them."""
import contextlib
import fcntl
import json
import os
from datetime import UTC, datetime, timedelta
from pathlib import Path

from magi.coordinator.lock import CoordinatorLock
from magi.engagement.layout import STATE_FILE, turn_lock_path


def worker_status(**fields) -> dict:
    """A worker's `worker_status` record as the heartbeat carries it: a first turn running, 3 of 150 tool calls made,
    no refusals; `fields` replace what a test varies."""
    return {"running": True, "tool_calls": 3, "max_tool_calls": 150, "refusal_streak": 0, "last_result": "ok",
            "last_magi_call_age_s": 4.0, "turn_age_s": 4.0, "turn_no": 1} | fields


def live_heartbeat(d, status="starting", *, running=(), worker_status=None, age_s=0.0, **extra):
    """`d`'s heartbeat, last ticked `age_s` seconds ago. Each of the `running` targets has the worker key
    `handler:<target>`."""
    hb: dict = {"status": status, "last_tick_ts": (datetime.now(UTC) - timedelta(seconds=age_s)).isoformat()}
    if running:
        hb |= {"running": list(running), "workers": [f"handler:{t}" for t in running]}
    if worker_status is not None:
        hb["worker_status"] = worker_status
    d.mkdir(parents=True, exist_ok=True)
    (d / STATE_FILE).write_text(json.dumps(hb | extra))


def heartbeat_of(d) -> dict:
    """`d`'s heartbeat as written; `layout.read_heartbeat` adds to it and calls an old one stale."""
    return json.loads((Path(d) / STATE_FILE).read_text())


@contextlib.contextmanager
def held_lock(*dirs):
    """This process holds the coordinator lock of each engagement directory of `dirs` for the block."""
    locks = [CoordinatorLock(d) for d in dirs]
    try:
        for lock in locks:
            lock.acquire()
        yield
    finally:
        for lock in locks:
            lock.release()


@contextlib.contextmanager
def held_turn(d):
    """The turn lock of `d` held on a descriptor of its own, as another process would: a turn of this process finds it
    held."""
    fd = os.open(turn_lock_path(d), os.O_RDWR | os.O_CREAT, 0o644)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield
    finally:
        os.close(fd)
