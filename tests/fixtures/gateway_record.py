"""What a pod's gateway leaves in `gateway/out/`: contacts and the web log written by hand, exchanges written by its
real recorder. Times are seconds after `T0`."""
import json
from datetime import UTC, datetime
from pathlib import Path

from fixtures.gateway_keeper import recorder

from magi.state import EventStore

T0 = datetime(2026, 1, 10, 9, 0, tzinfo=UTC).timestamp()
WHOLE = {"record": {"complete": True, "since": 0.0, "missed": 0}, "names": {"count": 3, "capped": False}}
SEED = "example.com"


def contact(t, dst="192.0.2.9", port=8443, names=(), *, verdict="would refuse", reason="not in scope", way="out") -> dict:
    return {"t": T0 + t, "dir": way, "verdict": verdict, "reason": reason, "dst": dst, "proto": "tcp", "port": port, "names": list(names)}


def request(t, name="shop.example.com", path="", *, verdict="open", reason="", how="splice", status=0) -> dict:
    return {"id": f"{T0 + t:.0f}-1", "t": T0 + t, "ms": 35, "verdict": verdict, "reason": reason, "how": how, "method": "", "status": status,
            "sent": 812, "got": 5120, "type": "", "name": name, "addr": "198.51.100.7", "port": 443, "sport": 40112, "path": path}


def wrote(d, *contacts, web=(), state=WHOLE) -> None:
    out = d / "gateway" / "out"
    out.mkdir(parents=True, exist_ok=True)
    (out / "state.json").write_text(json.dumps(state))
    for name, lines in (("contacts.jsonl", contacts), ("web.log", web)):
        (out / name).write_text("".join(json.dumps(x) + "\n" for x in lines))


def ran(d, job, start, end, command="nmap -p8443 x.example.net", pipeline=None) -> None:
    """Job `job` ran from `start` to `end`, as a run of `pipeline` when it names one; `end` None: nobody saw it
    end."""
    with EventStore(d) as s:
        at = {"worker_id": "w1", "path": f"/workspace/jobs/{job}", "duration_ms": 1}
        s.runs.record_transcript(ts=T0 + start + 1, tool="job_start", summary=command[:200], exit_code=None, command=command,
                                 started_ns=int((T0 + start) * 1e9), **at)
        s.runs.record_transcript(ts=T0 + start + 1, tool="job_wait", summary=job, exit_code=None, **at)      # it still ran
        if end is not None:
            s.runs.record_transcript(ts=T0 + end, tool="job_wait", summary=job, exit_code=0, digest="a b", **at)
        if pipeline:
            s.apply({"kind": "pipeline.run", "scope_item": SEED, "pipeline": pipeline, "seed": SEED, "status": "started", "job": job})


def exchange(d, ident, t, answer: tuple[str, bytes] | None, *, ask="GET https://shop.acme.test/orders/1041 HTTP/1.1", heads=(), sent=b"",
             status="200 OK") -> Path:
    """The file of exchange `ident`: `ask` with its `heads` and body, sent at `t`, and the `answer`, its headers and
    its body, which ended a second later. None is a request with no answer."""
    store = recorder.Store(d / "gateway" / "out" / "web")
    store.root.mkdir(parents=True, exist_ok=True)
    said = [(t, "\r\n".join((ask, "Host: shop.acme.test", *heads, "", "")).encode(), sent)]
    if answer is not None:
        said.append((t + 1, f"HTTP/1.1 {status}\r\n{answer[0]}\r\n\r\n".encode(), answer[1]))
    for n, (at, head, raw) in enumerate(said):
        body = recorder.Body(store, recorder.is_text(head))
        body.add(raw)
        store.write(ident, n == 0, [recorder.entry(body, head, True, T0 + at), head, *body.kept, b"\n"])
    return store.root / ident.replace("-", "/")
