"""What a pod's gateway writes in an engagement's directory, written by hand, with times near the clock's: a reader
that asks whether the gateway is alive finds it fresh."""
import json
import os
import time
from pathlib import Path


def says(d: Path, name: str, text: str, how: str = "w") -> None:
    """Write `text` in the gateway's file `name`, or append it with `how` at `a`."""
    (d / "gateway/out").mkdir(parents=True, exist_ok=True)
    with open(d / "gateway/out" / name, how) as f:
        f.write(text)


def standing(d: Path, applied: int, mode: str = "enforce", *, started: float = 0.0, at: float | None = None) -> None:
    """The gateway up since `started` with the rules of ledger position `applied` loaded. Its state is fresh for the
    test's length unless `at` gives its time."""
    says(d, "state.json", json.dumps({"v": 1, "time": time.time() + 300 if at is None else at, "started": started, "applied": applied, "mode": mode}))


def noted(d: Path) -> None:
    """The gateway has read the kernel's contacts later than anything the test did."""
    says(d, "contacts.jsonl", "", "a")
    os.utime(d / "gateway/out/contacts.jsonl", (time.time() + 60, time.time() + 60))


def refuses(d: Path, *names: str, at: float | None = None, reason: str = "not in scope", verdict: str = "refused", dst: str = "192.0.2.9",
            port: int = 443, way: str = "out") -> None:
    """A contact of the record toward an address that bears `names`, refused unless told otherwise."""
    says(d, "contacts.jsonl", json.dumps({"t": time.time() if at is None else at, "dir": way, "verdict": verdict, "reason": reason,
                                          "dst": dst, "proto": "tcp", "port": port, "names": [*names]}) + "\n", "a")


def judges(d: Path, name: str, reason: str, *, at: float | None = None, verdict: str = "refused", dst: str = "104.16.1.1") -> None:
    """A line of the web log: a session toward `dst` that bears `name`, refused for `reason` unless told otherwise."""
    says(d, "web.log", json.dumps({"id": "1-1", "t": time.time() if at is None else at, "ms": 0, "verdict": verdict, "reason": reason,
                                   "how": "splice", "method": "", "status": 0, "sent": 0, "got": 0, "type": "", "name": name, "addr": dst,
                                   "port": 443, "sport": 40112, "path": ""}) + "\n", "a")
