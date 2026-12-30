"""A stand-in `magi` for the bench pilot: `run -d DIR` is a coordinator that drives no worker, every other subcommand is
the real CLI. `MAGI` is its argv.

The run holds the engagement's real coordinator lock, beats its heartbeat and takes a recorded `run.stop` as a run
does. The scenario, a JSON object in the environment variable `SCENARIO`, gives its `steps`, one a tick: `usage` (USD),
`flag` (`handback`: quoted in a hand-back, `file`: in notes.md, which no run writes), `gate` (`cost-ceiling` or
`spawn-budget`), `end` (the run ends so in that tick). After its steps it ends as the scenario's `end` says, else it
runs until stopped: the pilot's wall clock and the test's sandbox are its bounds. `exit_before_live` is an exit code
given before the lock is taken, `hang_before_live` seconds of delay before it, and `on_stop: "ignore"` keeps the run
going through a stop."""
import json
import os
import socket
import sys
import time
from pathlib import Path

from magi.clock import utc_stamp
from magi.coordinator import gate_kinds as GK
from magi.coordinator.commands import take_commands
from magi.coordinator.lock import CoordinatorLock, CoordinatorLocked
from magi.engagement.layout import STATE_FILE
from magi.fileio import write_atomic
from magi.state import EventStore
from magi.state import receipts as RC
from magi.state import requests as RQ
from magi.state.store import Grant

SCENARIO = "MAGIBENCH_FAKE_RUN"
SI = "10.0.0.5"
MAGI = (sys.executable, str(Path(__file__).resolve()))
TICK = 0.05


def _step(eng: Path, store: EventStore, step: dict, flag: str, grant: Grant) -> None:
    if "usage" in step:
        store.runs.record_usage(worker_id="worker:w1", role="handler", binding="glm", input_tokens=100, output_tokens=10,
                                cost_usd=float(step["usage"]), served_model="fake/served-model")
    if step.get("flag") == "handback":
        store.apply({"kind": "handler.return", "scope_item": SI, "status": "idle", "summary": f"got it: {flag}"},
                    grant=grant)
    if step.get("flag") == "file":
        (eng / "notes.md").write_text(flag)
    if step.get("gate") == "cost-ceiling":
        spent = store.runs.cost_usd()
        store.apply(GK.cost_ceiling_gate(spent, 25.0, 25.0))
    if step.get("gate") == "spawn-budget":
        store.apply(GK.spawn_budget_gate(SI, 3, 3))


def run(eng: Path, sc: dict) -> int:
    if "exit_before_live" in sc:
        print("magi: engagement invalid: the fake refuses before the run", file=sys.stderr)
        return int(sc["exit_before_live"])
    time.sleep(float(sc.get("hang_before_live", 0)))
    lock = CoordinatorLock(eng)
    try:
        lock.acquire()
    except CoordinatorLocked as e:
        print(f"magi: {e}", file=sys.stderr)
        return 2
    started = utc_stamp()

    def beat(status: str, **extra) -> None:
        write_atomic(eng / STATE_FILE, json.dumps({"pid": os.getpid(), "host": socket.gethostname(), "status": status,
                                                   "started_ts": started, "last_tick_ts": utc_stamp(), **extra}))

    beat("starting")
    store = EventStore(eng)
    final, stop = "interrupted", None
    steps = list(sc.get("steps") or [])
    grant = store.grant()          # the run holds the coordinator lock: its spawn and its hand-back are control
    try:
        store.apply({"kind": "coverage.seed", "items": [SI]}, grant=grant)
        store.apply({"kind": "handler.spawn", "scope_item": SI, "objective": "o", "stop_condition": "s",
                     "worker_id": "worker:w1"}, grant=grant)
        while True:
            take_commands(eng)
            for r in store.projected(RQ.REQUESTS).open():
                if any(e["kind"] == "run.stop" for e in r.events) and r.run in (None, lock.run):
                    stop = stop or {"cmd": "stop", "now": bool(r.events[0].get("now"))}
                    store.apply(RC.receipt(r.at), grant=grant)
            if stop and sc.get("on_stop") != "ignore":
                final = "stopped"
                break
            beat("running")
            if steps:
                step = steps.pop(0)
                _step(eng, store, step, sc.get("flag", ""), grant)
                if step.get("end"):
                    final = step["end"]
                    break
            elif sc.get("end"):
                final = sc["end"]
                break
            time.sleep(TICK)
    finally:
        beat(final, **({"stop": stop} if stop else {}))
        store.revoke()
        store.close()
        lock.release()
    print(final)
    return 0 if final == "done" else 1


def main(argv: list[str]) -> int:
    if argv[:1] == ["run"]:
        return run(Path(argv[argv.index("-d") + 1]), json.loads(os.environ.get(SCENARIO) or "{}"))
    from magi.cli.main import app
    sys.argv = ["magi", *argv]
    app()
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
