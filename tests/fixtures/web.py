"""The web app over a seeded engagement: `labs/box1` (`seed_engagement`), the bug bounty `bugbounty/prog` with its
report set (`seed_bounty`), a bare lab, a supervised lab for the planner's thread, and `client/acme`, which gates
secrets.

A client holds a session made without the sign-in page (`signed_in`), unless the test gives the app a `token` to sign
in with; a `BrowserClient` sends `Origin` as a browser does. `pod_running`, `stub_runner_page` and `Containers` say
what the app sees of the pods and the runners. See `docs/architecture/web.md`."""
import json
import shutil
import threading
from collections.abc import Callable, Iterator, Mapping
from contextlib import contextmanager
from pathlib import Path
from typing import Any

from docker.errors import NotFound
from fastapi.testclient import TestClient
from fixtures.engyaml import amend_engagement, new_engagement, saved_anew, set_scope
from fixtures.fake_docker import ByName
from fixtures.heartbeat import live_heartbeat, worker_status
from fixtures.ledger_seed import as_worker, ledger_digest, seed, spawn
from fixtures.perms import read_only_copy, tree_digests
from fixtures.pod import host_exec, write_tree
from fixtures.web_shell import SID

import magi.runtime.health as BH
import magi.web.api as client_api
from magi.runtime import updates as U
from magi.runtime import worker_run as WR
from magi.state import DB_NAME, EventStore
from magi.state import receipts as RC
from magi.state import requests as RQ
from magi.web import context as WC
from magi.web.app import create_app
from magi.web.pods import pod_read, pod_tail

ENG = "/api/e/labs/box1"      # the engagement `seed_engagement` builds, as the API addresses it
PLANNER_ENG = "/api/e/labs/box"      # the engagement `planner_lab` builds, as the API addresses it
GATED = "/api/e/client/acme"  # the secret-gated engagement `gated_client` builds, as the API addresses it
HOSTILE_MARKUP = '"><img src=x onerror=alert(1)><script>alert(1)</script>'      # what a worker may write into a name or a title


def target_pane(c, si: str) -> dict[str, Any]:
    """What the pane of target `si` of the lab says of it: its row and its card."""
    d = c.get(f"{ENG}/targets/{si.replace('#', '%23')}").json()
    return {**d["x"], **d["card"]}


def index_lines(c, **q: str) -> dict[str, dict[str, Any]]:
    """The lines of the engagements' index under the query `q`, by slug, in their order."""
    return {x["slug"]: x for g in c.get("/api/engagements", params=q).json()["groups"] for x in g["rows"]}


def seed_engagement(tmp_path, env=None):
    """(engagements root, directory) of the lab `labs/box1`; `env`, a monkeypatch, sets `MAGI_ENGAGEMENTS_ROOT` to the
    root."""
    root = tmp_path / "engagements"
    d = new_engagement(root / "labs" / "box1", "box1", "lab")
    set_scope(d, "10.0.0.5")
    s = EventStore(d)
    seed(s, "10.0.0.5")
    spawn(s, "10.0.0.5", "map the surface", "mapped", binding="glm", session_id="sess-1", worker_id="worker:handler-1")
    s.apply({"kind": "map.upsert_host", "host": "10.0.0.5", "ports": ["22/tcp:ssh:OpenSSH:9.6"], "facts": ["os=linux|banner"]})
    s.apply({"kind": "gate.open", "scope_item": "10.0.0.5", "gate_kind": "state-change", "next_step": "write marker"})
    s.apply({"kind": "finding.add", "id": "F1", "title": "weak config", "severity": "low", "artifact": "findings/F1.md", "scope_item": "10.0.0.5"})
    as_worker(s, {"kind": "cleanup.add", "id": "c1", "what": "marker file", "where": "/tmp/x", "cleanup_kind": "artifact",
                  "owner": "us"}, "worker:handler-1")
    s.runs.record_usage(worker_id="handler-1", role="handler", binding="glm", input_tokens=100, output_tokens=10)
    s.close()
    (d / "findings").mkdir(exist_ok=True)
    (d / "findings" / "F1.md").write_text("# Weak config\n\nEvidence: `evidence/x.txt`\n")
    (d / "writeup.md").write_text("# Writeup\n\n| a | b |\n|---|---|\n| 1 | 2 |\n")
    (d / "coordinator.log").write_text(json.dumps({"ts": "t", "kind": "log", "text": "hello log"}) + "\n"
                                       + json.dumps({"ts": "t", "kind": "tool_call", "worker": "handler:10.0.0.5", "text": "exec", "input": "{'command': 'id'}"}) + "\n")
    live_heartbeat(d, "paused", pid=1, host="h", started_ts="2026-10-08T00:00:00Z", last_tick_ts="2026-10-08T00:00:10Z")
    if env is not None:
        env.setenv("MAGI_ENGAGEMENTS_ROOT", str(root))
    return root, d


def seeded_client(tmp_path, *, browser: bool = False, env=None, **app: Any) -> tuple[TestClient, Path, Path]:
    """(client, engagements root, engagement directory) over `seed_engagement`'s lab, signed in unless the test gives
    its `token`; a plain `TestClient` unless `browser`."""
    root, d = seed_engagement(tmp_path, env)
    client = BrowserClient if browser else TestClient
    return client(create_app(root, **app)) if "token" in app else signed_in(root, client=client, **app), root, d


def empty_client(tmp_path) -> tuple[TestClient, Path, str]:
    """(client, directory, API base) of the lab `labs/box2`, scaffolded with no rows."""
    root = tmp_path / "engagements"
    d = new_engagement(root / "labs" / "box2", "box2", "lab")
    return signed_in(root), d, "/api/e/labs/box2"


def planner_lab(tmp_path, *hosts: str) -> tuple[Path, Path, EventStore]:
    """(engagements root, directory, open ledger) of the supervised lab `labs/box`: a gate there waits for the
    operator."""
    root = tmp_path / "engagements"
    d = new_engagement(root / "labs" / "box", "box", "lab", mode="supervised")
    set_scope(d, *hosts)
    return root, d, EventStore(d)


def actions(c, base: str = ENG) -> dict[str, dict]:
    """The registry's availability records of the engagement at `base`, by command slug."""
    return {a["slug"]: a for a in c.get(f"{base}/actions").json()["commands"]}


def command(c, slug: str, /, **args):
    """The response of the API command `slug` of labs/box1, posted with `args` as its JSON body."""
    return c.post(f"{ENG}/commands/{slug}", json=args)


def stream_events(c, url: str) -> list[tuple[str, dict]]:
    """The events of the server-sent stream at `url`, read to its end: (kind, the JSON object each carries)."""
    with c.stream("GET", url) as r:
        body = "".join(r.iter_text())
    out = []
    for block in body.split("\n\n"):
        lines = block.splitlines()
        kind = next((ln[7:] for ln in lines if ln.startswith("event: ")), None)
        if kind:
            out.append((kind, json.loads("\n".join(ln[6:] for ln in lines if ln.startswith("data: ")))))
    return out


def archived(root: Path, d: Path, stamp: str = "20261009T000000Z", *, copy: bool = False) -> Path:
    """The archive `root/_archive/labs/<slug>@<stamp>` of the engagement directory `d`, moved there unless `copy`."""
    arc = root / "_archive" / "labs" / f"{d.name}@{stamp}"
    arc.parent.mkdir(parents=True)
    if copy:
        shutil.copytree(d, arc)
    else:
        d.rename(arc)
    return arc


def built_client(parent: Path, monkeypatch) -> Path:
    """A fake build of the web client at `parent/dist`: an `index.html` titled MAGI and one hashed asset."""
    dist = parent / "dist"
    (dist / "assets").mkdir(parents=True)
    (dist / "index.html").write_text("<!doctype html><title>MAGI</title>")
    (dist / "assets" / "index-abc123.js").write_text("console.log('client')")
    monkeypatch.setattr(client_api, "CLIENT", dist)
    return dist


# the findings of `seed_bounty`: (id, severity, title, review verdict). F-001, F-002 and F-005 are candidates for a report
# at the default min_severity (listed highest severity first), F-003 is below it (the index appendix), F-004 is not accepted
BOUNTY_FINDINGS = (("F-001", "high", "SQL injection in the login form", "accept"),
                   ("F-002", "medium", "Reflected XSS in the search page", "accept"),
                   ("F-003", "info", "Server banner names its version", "accept"),
                   ("F-004", "critical", "Unauthenticated admin API", "pending"),
                   ("F-005", "low", "Verbose error pages", "accept"))
# the deliverable reviews of `seed_bounty`, oldest first: (document, round, verdict, note)
BOUNTY_REVIEWS = (("analysis.md", 1, "accept", None),
                  ("deliverables/index.md", 1, "accept", None),
                  ("deliverables/F-001.md", 1, "revise", "no CVSS vector"),
                  ("deliverables/F-002.md", 1, "revise", "the steps do not reproduce the evidence"),
                  ("deliverables/F-001.md", 2, "accept", None))
# what `seed_bounty` promotes to the engagement dir (F-005's report is not written yet)
BOUNTY_PROMOTED = {"analysis.md": "# Analysis\n",
                   "deliverables/index.md": "# Index\n\n| id | title |\n|---|---|\n| F-001 | SQL injection |\n",
                   "deliverables/F-001.md": "# SQL injection in the login form\n\n| field | value |\n|---|---|\n| CVSS | 8.1 |\n",
                   "deliverables/F-002.md": "# Reflected XSS in the search page\n"}


def seed_bounty(tmp_path, deliverable: dict | None = None):
    """(engagements root, directory) of the bug bounty `bugbounty/prog`: its findings, its deliverables' reviews as
    the close-out records them, and the documents promoted to its directory."""
    root = tmp_path / "engagements"
    d = new_engagement(root / "bugbounty" / "prog", "prog", "bugbounty")
    set_scope(d, "10.0.0.5")
    if deliverable:
        amend_engagement(d, deliverable=deliverable)
    s = EventStore(d)
    seed(s, "10.0.0.5")
    for fid, severity, title, verdict in BOUNTY_FINDINGS:
        s.apply({"kind": "finding.add", "id": fid, "title": title, "severity": severity, "artifact": f"evidence/{fid}.txt",
                 "scope_item": "10.0.0.5"})
        if verdict != "pending":
            s.apply({"kind": "finding.review", "id": fid, "verdict": verdict})
    for name, round_, verdict, note in BOUNTY_REVIEWS:
        s.apply({"kind": "deliverable.review", "artifact": f"/workspace/{name}", "round": round_, "verdict": verdict,
                 "note": note, "author": "glm", "reviewer": "opus"})
    s.close()
    for name, text in BOUNTY_PROMOTED.items():
        (d / name).parent.mkdir(exist_ok=True)
        (d / name).write_text(text)
    return root, d


def bounty_client(tmp_path, *, browser: bool = False, deliverable: dict | None = None) -> tuple[TestClient, Path, Path]:
    """(client, engagements root, engagement directory) of `seed_bounty`'s bug bounty."""
    root, d = seed_bounty(tmp_path, deliverable)
    return signed_in(root, client=BrowserClient if browser else TestClient), root, d


STUCK_HANDLER = worker_status(tool_calls=150, refusal_streak=3, last_result="refused", last_magi_call_age_s=540.0,
                              turn_age_s=560.0, turn_no=7)     # a handler's `worker_status` record


def live_handler(d, target="10.0.0.5", **status):
    """`d`'s heartbeat with a live coordinator running a handler on `target`, whose `worker_status` record is
    `status`."""
    live_heartbeat(d, "running", running=(target,), worker_status={f"handler:{target}": status})


def pod_status_is(monkeypatch, record: dict) -> dict:
    """Every pod status the web reads is a copy of `record`, which the caller may change later."""
    monkeypatch.setattr("magi.commands.pods.pod_status", lambda *_a, **_k: dict(record))
    return record


def pod_running(monkeypatch, files: Mapping[str, Any] | None = None, *, tail: Any = None, jobs: list[dict] | None = None) -> None:
    """The pod reads as running and serves `files` (pod path → what `pod_read` returns); a path not in it is missing,
    and a `defaultdict` serves every path."""

    def pod_read(_container, path, **_kw):
        try:
            return (files if files is not None else {})[path]
        except KeyError:
            raise FileNotFoundError(path) from None
    pod_status_is(monkeypatch, {"status": "running"})
    for module in ("magi.web.pods", "magi.web.tabs.activity"):
        monkeypatch.setattr(f"{module}.pod_read", pod_read)
    if tail is not None:
        monkeypatch.setattr("magi.web.tabs.activity.pod_tail", lambda *_a, **_k: tail)
    if jobs is not None:
        monkeypatch.setattr("magi.web.tabs.activity.pod_jobs", lambda *_a, **_k: jobs)


def gated_client(tmp_path, monkeypatch, files, **pod):
    """(client, root) of the lab `labs/box1` and the secret-gated `client/acme`, the pod running and serving
    `files`."""
    root, _d = seed_engagement(tmp_path)
    new_engagement(root / "client" / "acme", "acme", "client")
    pod_running(monkeypatch, files, **pod)
    return signed_in(root), root


def evidence_client(tmp_path, monkeypatch, files):
    """(client, root, tree) of `gated_client` whose pod reader is the exec service's own over the real files under
    tree, its scripts run as processes of this host."""
    tree = tmp_path / "pod"
    write_tree(tree, files)
    svc = host_exec(tree)
    c, root = gated_client(tmp_path, monkeypatch, {})
    monkeypatch.setattr("magi.web.pods._reader", lambda container, cfg, docker: svc)
    for target, read in (("magi.web.pods.pod_read", pod_read), ("magi.web.tabs.activity.pod_read", pod_read),
                         ("magi.web.tabs.activity.pod_tail", pod_tail)):     # not gated_client's file map
        monkeypatch.setattr(target, read)
    return c, root, tree


def stub_runner_page(monkeypatch, *, versions=None, auth=None, health=None) -> None:
    """The System page reads no docker. `versions` is a list, kept as given so a test may change it later, or a
    function in place of `updates.versions`; no runner has a session."""
    monkeypatch.setattr(U, "versions", versions if callable(versions)
                        else lambda client, cfg, check_latest=True: [] if versions is None else versions)
    monkeypatch.setattr(U, "runner_sessions", lambda client, rcfg: [])
    monkeypatch.setattr(WR, "Runtime", type("R", (), {"__init__": lambda self, *a, **kw: None,
                                                      "check_runners": lambda self: dict(auth or {})}))
    monkeypatch.setattr(BH, "read_runners", lambda client, cfg: BH.Records(health or {}))


def ledger_mark(d) -> tuple[str, int]:
    """The ledger file's content digest and mtime."""
    return ledger_digest(d), (d / DB_NAME).stat().st_mtime_ns


def setting_events(d, after: int) -> list[str]:
    """The keys of the `setting.set` events recorded after ledger sequence `after`, in order."""
    s = EventStore(d)
    try:
        return [e["key"] for e in s.log.events(after) if e["kind"] == "setting.set"]
    finally:
        s.close()


def login(c: TestClient, token: str = "s3cret"):
    """POST the login form with `token`; the response is the redirect, not followed."""
    return c.post("/login", data={"token": token, "next": "/app/"}, follow_redirects=False)


def _consumed(d, named: bool) -> list[tuple[RQ.Row, dict]]:
    """The open requests of `d`'s ledger, each with its record: the named asks and the stops (`named`), else those for
    events. Each is receipted applied, as the pass does, but its events are not written."""
    if not (d / DB_NAME).exists():
        return []
    with EventStore(d) as st:
        rows = [r for r in st.projected(RQ.REQUESTS).open()
                if named == (not r.events or any(e["kind"] == "run.stop" for e in r.events))]
        if rows:
            st.apply_many([RC.receipt(r.at) for r in rows])
        recs = {e["seq"]: e for e in st.log.recorded_at([r.at for r in rows])}
    return [(r, recs[r.at]) for r in rows]


def taken(d) -> list[dict]:
    """The named asks and the stops recorded in `d`'s ledger and not settled, as the coordinator runs them. Reading
    them settles them."""
    return [{"cmd": "stop", "now": bool(r.events[0].get("now"))} if r.events else
            {k: rec[k] for k in ("cmd", "target", "note", "add") if rec.get(k) is not None}
            | ({"spawn": r.spawn} if r.spawn is not None else {}) for r, rec in _consumed(d, True)]


def asked(d) -> list[dict]:
    """The requests for events (`/steer!`, `/handback`, `/retire`) recorded in `d`'s ledger and not settled, with the
    session each is bound to. Reading them settles them."""
    return [{"word": r.word, "events": r.events, "spawn": r.spawn} for r, _ in _consumed(d, False)]


def answered_while_stuck(c: TestClient, stuck: Callable[[], int], entered: threading.Event, release: threading.Event,
                         other: str = "/api/e/labs/box1/frags/brief") -> int:
    """`other` is answered while `stuck()`, a request that sets `entered` and blocks until `release` is set, is in
    flight. Returns what `stuck()` returned."""
    results: dict[str, int] = {}
    slow = threading.Thread(target=lambda: results.__setitem__("stuck", stuck()))
    slow.start()
    try:
        assert entered.wait(5), "the request never reached the call that blocks"
        fast = threading.Thread(target=lambda: results.__setitem__("other", c.get(other).status_code))
        fast.start()
        fast.join(5)
        assert results.get("other") == 200 and "stuck" not in results       # answered while the call is stuck
    finally:
        release.set()
        slow.join(10)
    return results["stuck"]


class Containers:
    """A docker client for the web: a name it lacks is built by `make` and kept, or is NotFound. `error` makes every
    `get` raise it, as an unreachable daemon does."""

    def __init__(self, by_name: dict | None = None, *, make: Callable[[str], Any] | None = None,
                 error: BaseException | None = None):
        self.by_name: dict[str, Any] = dict(by_name or {})
        self.make, self.error = make, error
        self.containers = self
        self.api = ByName(self.get)

    def get(self, name: str):
        if self.error is not None:
            raise self.error
        if name not in self.by_name:
            if self.make is None:
                raise NotFound(name)
            self.by_name[name] = self.make(name)
        return self.by_name[name]


class BrowserClient(TestClient):
    """A TestClient that sends `Origin`: the web refuses a state-changing request with neither Origin nor a
    same-origin Referer. A test of that refusal uses the plain `TestClient`."""

    def __init__(self, app, *args, headers=None, **kw):
        origin = str(kw.get("base_url", "http://testserver")).rstrip("/")
        super().__init__(app, *args, headers={"Origin": origin, **(headers or {})}, **kw)


def signed_in(root: Path, *, client: type[TestClient] = BrowserClient, raise_server_exceptions: bool = True,
              **app: Any) -> TestClient:
    """A `client` of `create_app(root, **app)` that holds a session of it, made without the sign-in page."""
    web = create_app(root, token="s3cret", **app)
    return client(web, cookies={SID: web.state.sessions.new()}, raise_server_exceptions=raise_server_exceptions)


@contextmanager
def read_only_client(root: Path, d: Path) -> Iterator[TestClient]:
    """A `BrowserClient` over `root` while a copy of `d`, as `ro`, and one as the archive `box1@20261010T000000Z` have
    every write bit off. Server errors come back as responses."""
    arc = archived(root, d, copy=True)
    with read_only_copy(d, "ro"), read_only_copy(arc, "box1@20261010T000000Z"):
        yield signed_in(root, raise_server_exceptions=False)


class ArchiveWatch:
    """What the web does to the archive `arc` from here on. SQLite's -wal and -shm files are left out of what
    `unchanged` compares; `read_only` needs at least one store opened."""

    def __init__(self, arc: Path, monkeypatch):
        self.arc = arc
        self.before = tree_digests(arc, skip=("-wal", "-shm"))
        self.opened: list[dict] = []
        real = WC.EventStore

        def spy(*a, **kw):
            self.opened.append(kw)
            return real(*a, **kw)
        monkeypatch.setattr(WC, "EventStore", spy)

    def unchanged(self) -> bool:
        return tree_digests(self.arc, skip=("-wal", "-shm")) == self.before

    def read_only(self) -> bool:
        return bool(self.opened) and all(kw.get("readonly") is True for kw in self.opened)


def in_shadow(harness: Path) -> None:
    """The planner's session in shadow in the app's harness.yaml, so that its thread takes the operator's messages.
    Saved anew, so an app that read the file reads it again."""
    with saved_anew(harness) as doc:
        doc.setdefault("coordinator", {})["planner_session"] = "shadow"
