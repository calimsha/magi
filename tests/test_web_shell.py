"""Web shell tests: the login guard, the websockets and the terminal's shell, the redirects into the client, the closed
OpenAPI schema, the markdown sanitiser and the CSP and security headers of every response."""
import re
import shutil
from collections import defaultdict
from typing import Any, cast

import pytest
from fastapi import FastAPI
from fastapi.routing import APIRoute
from fastapi.testclient import TestClient as PlainTestClient
from fixtures.agent import FakeAgent
from fixtures.audit import audit_lines as _audit_lines
from fixtures.engyaml import amend_engagement, new_engagement
from fixtures.fake_docker import Client, ExecApi
from fixtures.perms import tree_digests
from fixtures.wait import until
from fixtures.web import (
    ENG,
    Containers,
    built_client,
    login,
    seed_bounty,
    seed_engagement,
    seeded_client,
    signed_in,
)
from fixtures.web import BrowserClient as TestClient
from fixtures.web_shell import SID, _routes, _signed_in
from starlette.responses import Response
from starlette.routing import Match, Route, WebSocketRoute
from starlette.websockets import WebSocketDisconnect

from magi.engagement import threads as TH
from magi.state import EventStore
from magi.web.api import stream as ST
from magi.web.api.reads import BUILDERS, FRAGMENTS
from magi.web.app import create_app
from magi.web.render import md
from magi.web.tabs import SUBTABS


def test_token_protects_everything_with_login_and_ws_guard(tmp_path, monkeypatch):
    built_client(tmp_path / "site", monkeypatch)
    root, _ = seed_engagement(tmp_path)
    with pytest.raises(TypeError, match="token"):                                  # no web without a sign-in
        cast(Any, create_app)(root)
    c = TestClient(create_app(root, token="s3cret"))
    r = c.get("/app/", follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"].startswith("/login")      # the client is protected too
    r = c.get(f"{ENG}/frags/brief", follow_redirects=False)
    assert r.status_code == 401 and "error" in r.json()                              # an API read is a 401, not a redirect
    assert c.get("/login").status_code == 200
    bad = c.post("/login", data={"token": "nope", "next": "/app/"}, follow_redirects=False)
    assert bad.status_code == 303 and "bad=1" in bad.headers["location"] and SID not in c.cookies
    ok = c.post("/login", data={"token": "s3cret", "next": "/app/e/labs/box1"}, follow_redirects=False)
    assert ok.status_code == 303 and ok.headers["location"] == "/app/e/labs/box1" and c.cookies.get(SID)
    assert c.cookies.get(SID) != "s3cret"                                          # derived, not the raw token
    assert c.get("/app/").status_code == 200 and c.get(f"{ENG}/frags/brief").status_code == 200
    # cross-origin state change is refused even with the cookie
    r = c.post(f"{ENG}/commands/steer", json={"target": "*", "text": "x"}, headers={"Origin": "http://evil.example"})
    assert r.status_code == 403
    c.post("/logout", follow_redirects=False)
    assert c.get("/app/", follow_redirects=False).status_code == 303 and not _signed_in(c)
    # the sign-in page is the one page an unauthenticated browser sees: no script, nothing to sign out of
    page = c.get("/login").text
    assert "<script" not in page and "/logout" not in page


def test_every_websocket_route_refuses_anonymous_connects(tmp_path):
    """Websockets bypass the HTTP auth middleware, so each route guards itself; one that forgets fails here."""
    root, _d = seed_engagement(tmp_path)
    app = create_app(root, token="s3cret")
    paths = sorted(r.path for r in _routes(app.router.routes, WebSocketRoute))
    assert paths, "the app must register websocket routes"

    anon = TestClient(app)
    for p in paths:
        url = p.format(container="magi-runner-pi", t="labs", s="box1")
        with pytest.raises(WebSocketDisconnect) as e, anon.websocket_connect(url):
            pass
        assert e.value.code == 4401, (url, e.value.code)


def test_websocket_rejects_cross_origin_and_infra_containers(tmp_path):
    """An infra container, an unconfigured runner and an unused pod are refused (4404), even one an engagement.yaml
    names."""
    root, _d = seed_engagement(tmp_path)
    for slug, name in (("core", "magi-core"), ("ghost", "magi-runner-ghost")):
        d = new_engagement(root / "labs" / slug, slug, "lab")
        amend_engagement(d, pod={"container": name})
    c = TestClient(create_app(root, token="s3cret"))
    with c:
        login(c)
        with pytest.raises(WebSocketDisconnect) as e, c.websocket_connect("/ws/term/magi-runner-pi",
                                                                           headers={"Origin": "http://evil.example"}):
            pass
        assert e.value.code == 4403
        with pytest.raises(WebSocketDisconnect) as e, c.websocket_connect("/ws/term/magi-core"):
            pass
        assert e.value.code == 4404
        for name in ("magi-runner-ghost", "exegol-nobody"):
            with pytest.raises(WebSocketDisconnect) as e, c.websocket_connect(f"/ws/term/{name}"):
                pass
            assert e.value.code == 4404, name


def test_an_engagement_naming_a_configured_runner_as_its_pod_gets_no_shell_in_it(tmp_path):
    """An engagement's terminal is `exegol-<slug>`'s whatever its engagement.yaml names; the runner's own stays."""
    root, _d = seed_engagement(tmp_path)
    d = new_engagement(root / "labs" / "box2", "box2", "lab")
    amend_engagement(d, pod={"mode": "wrapper", "container": "magi-runner-pi"})
    c = signed_in(root, docker_client=Containers())
    assert c.get("/api/e/labs/box2/terminal").json()["pod"] == "exegol-box2"
    assert c.get("/api/e/labs/box1/terminal").json()["pod"] == "exegol-box1"
    assert c.get("/api/term/magi-runner-pi").status_code == 200
    with c.websocket_connect("/ws/term/magi-runner-pi") as ws:
        assert ws.receive_text()


class _LocalTtyExec(ExecApi):
    """Docker's exec API served by this host for container `name` (`ctmp` is its /tmp). As with Docker's pty, stdin
    stays open after the socket closes, so a process outlives a detach unless something ends it."""

    def __init__(self, name: str, ctmp: str, spawn: str, answer):
        super().__init__()
        self.name, self.ctmp, self.spawn, self.answer = name, ctmp, spawn, answer
        self.codes: dict[str, int] = {}
        self.procs: dict[str, Any] = {}

    def local(self, cmd) -> list[str]:
        return [a.replace("/tmp/", self.ctmp + "/").replace("/.exegol/spawn.sh", self.spawn) for a in cmd]

    def exec_create(self, container, cmd, **kw):
        assert container == self.name                   # by name: magi-web's proxy takes no container id
        return super().exec_create(container, cmd, **kw)

    def exec_start(self, eid, tty=False, socket=False, demux=False):
        import contextlib
        import os
        import socket as sk
        import subprocess
        import threading
        cmd, kw = self.execs[eid]
        if not socket:
            self.codes[eid], out = self.answer(cmd, kw.get("user", ""))
            return out
        ours, theirs = sk.socketpair()
        p = subprocess.Popen(self.local(cmd), stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        self.procs[eid] = p
        assert p.stdin is not None and p.stdout is not None
        stdin, stdout = p.stdin, p.stdout
        out = stdout.fileno()

        def pump_in():
            with contextlib.suppress(OSError):
                for chunk in iter(lambda: theirs.recv(4096), b""):
                    stdin.write(chunk)
                    stdin.flush()

        def pump_out():
            with contextlib.suppress(OSError):
                for chunk in iter(lambda: os.read(out, 4096), b""):
                    theirs.sendall(chunk)
        pumps = [threading.Thread(target=pump_in, daemon=True), threading.Thread(target=pump_out, daemon=True)]

        def close_when_pumped():
            for t in pumps:
                t.join()
            with contextlib.suppress(OSError):
                stdin.close()
            stdout.close()
            theirs.close()
        for t in (*pumps, threading.Thread(target=close_when_pumped, daemon=True)):
            t.start()
        return ours

    def exec_inspect(self, eid):
        if eid in self.codes:
            return {"Running": False, "ExitCode": self.codes[eid]}
        return {"Running": self.procs[eid].poll() is None}


def test_closing_a_terminal_ends_its_shell_in_the_container(tmp_path, monkeypatch):
    """The shell's pid is recorded; on disconnect a second exec signals it as the shell's user, HUP and then KILL."""
    import subprocess
    from pathlib import Path
    from types import SimpleNamespace

    from magi.web import terminal_routes
    monkeypatch.setattr(terminal_routes, "_HANGUP_TRIES", 1)          # the HUP grace before KILL: 0.1 s
    ctmp = tmp_path / "ctmp"
    ctmp.mkdir()
    deaf = tmp_path / "spawn.sh"                     # a shell that ignores HUP: only the KILL fallback ends it
    deaf.write_text("#!/bin/sh\ntrap '' HUP TERM\nexec cat\n")
    deaf.chmod(0o755)
    exegol = {"spawn": False}
    ends: list[tuple[list[str], str]] = []

    def answer(cmd, user):
        if cmd[0] == "test":
            return 0 if exegol["spawn"] else 1, b""
        if cmd[0] == "id":
            return 0, b"1000\n"
        ends.append((list(cmd), user))
        r = subprocess.run(api.local(cmd), capture_output=True, timeout=10, check=False)
        return r.returncode, r.stdout
    api = _LocalTtyExec("magi-runner-pi", str(ctmp), str(deaf), answer)
    client = Client(lambda name: SimpleNamespace(), api=api)
    c, _root, _d = seeded_client(tmp_path, browser=True, token="s3cret", docker_client=client)
    login(c)
    try:
        for spawn, shell in ((False, "/bin/bash"), (True, "/.exegol/spawn.sh")):
            exegol["spawn"] = spawn
            with c.websocket_connect("/ws/term/magi-runner-pi") as ws:
                ws.send_bytes(b"echo hi\n")
                assert b"hi" in ws.receive_bytes()
                eid = list(api.procs)[-1]                                    # the attached shell's exec
                (cmd, kw), proc = api.execs[eid], api.procs[eid]
                assert cmd[:2] == ["sh", "-c"] and cmd[5] == shell
                assert kw["user"] == "runner" and kw["environment"] == {"TERM": "xterm-256color"} and kw["tty"]
                pidfile = cmd[4]
                assert re.fullmatch(r"/tmp/magi-term-[0-9a-f]{16}\.pid", pidfile)
                local_pidfile = Path(api.local([pidfile])[0])
                assert int(local_pidfile.read_text()) == proc.pid      # the wrapper exec'd the shell in its own pid
            assert until(lambda proc=proc: proc.poll() is not None), shell   # the end runs in its own thread after the disconnect
            assert until(lambda f=local_pidfile: not f.exists(), 5)
            end, user = ends[-1]
            assert end[:2] == ["sh", "-c"] and end[-1] == pidfile and user == "runner"
    finally:
        for p in api.procs.values():
            p.kill()


def test_login_next_refuses_protocol_relative_and_external_targets(tmp_path):
    c, _root, _d = seeded_client(tmp_path, browser=True, token="s3cret")
    page = c.get("/login", params={"next": "//evil.example"}).text
    assert 'name="next" value="/"' in page
    for target in ("//evil.example", "https://evil.example", "/\\evil.example"):
        r = c.post("/login", data={"token": "s3cret", "next": target}, follow_redirects=False)
        assert r.status_code == 303 and r.headers["location"] == "/", target
    r = c.post("/login", data={"token": "s3cret", "next": "/app/e/labs/box1"}, follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == "/app/e/labs/box1"


def test_the_root_and_an_old_engagement_url_lead_into_the_client_and_a_sign_in_without_next_lands_there(tmp_path):
    root, _d = seed_engagement(tmp_path)
    app = create_app(root, token="s3cret")
    c = TestClient(app)
    r = c.get("/", follow_redirects=False)                                            # signed out: sign in first
    assert r.status_code == 303 and r.headers["location"].startswith("/login")
    r = c.get("/e/labs/box1/tab/x?y=1", follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == "/login?next=/e/labs/box1/tab/x"
    assert 'name="next" value="/app/"' in c.get("/login").text                        # the sign-in page's `next` is the client
    r = c.post("/login", data={"token": "s3cret"}, follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == "/app/" and c.cookies.get(SID)
    r = c.get("/", follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == "/app/"
    for old, new in (("/e/labs/box1", "/app/e/labs/box1"), ("/e/labs/box1/tab/x?y=1", "/app/e/labs/box1/tab/x?y=1"),
                     ("/e/labs/box1?tab=findings&id=F%201", "/app/e/labs/box1?tab=findings&id=F%201"),
                     ("/e/labs/a%20b@1/target?id=10.0.0.5", "/app/e/labs/a%20b@1/target?id=10.0.0.5")):
        r = c.get(old, follow_redirects=False)
        assert r.status_code == 303 and r.headers["location"] == new, old
    for hostile in ("/e/labs/box1//evil.example", "/e/labs/box1/%2f%2fevil.example", "/e/labs/box1/..%2f..%2f..%2fx"):
        r = c.get(hostile, follow_redirects=False)
        assert r.status_code == 303 and r.headers["location"].startswith("/app/e/labs/box1"), hostile   # never off the client


def test_openapi_schema_is_disabled(tmp_path):
    c, _root, _d = seeded_client(tmp_path, browser=True, token="s3cret")
    r = c.get("/openapi.json", follow_redirects=False)      # unauthenticated: 303 to /login, not the schema
    assert r.status_code == 303 and r.headers["location"].startswith("/login")
    login(c)
    assert c.get("/openapi.json").status_code == 404        # authenticated: no schema route at all
    for path in ("/docs", "/docs/oauth2-redirect", "/redoc"):
        assert c.get(path).status_code == 404, path
    # nor at another path: FastAPI adds the schema and its pages as plain routes, and the app has none
    assert [r.path for r in cast(FastAPI, c.app).router.routes if type(r) is Route] == []


@pytest.mark.security
def test_a_get_never_reaches_a_route_that_changes_state(tmp_path, monkeypatch):
    """Reads never change state: a URL that only a route with a change answers is a 405 to a GET, and no GET route records
    or runs what its address holds."""
    root, d = seed_engagement(tmp_path)
    app = create_app(root, token="s3cret")
    c = TestClient(app)
    login(c)
    before = (d / "engagement.yaml").read_text()
    routes = list(_routes(app.router.routes, APIRoute))
    seen = 0
    for route in routes:
        url = re.sub(r"\{[^}]+\}", "x", route.path_format)
        if any(r.matches({"type": "http", "path": url, "method": "GET"})[0] == Match.FULL for r in routes):
            continue                                  # a read route answers there too (`/login`, `/threads`, `/settings/raw`)
        assert c.get(url).status_code == 405, url
        seen += 1
    assert seen > 5, seen
    assert d.exists() and (d / "engagement.yaml").read_text() == before and _audit_lines(root, "cmd.delete") == []

    monkeypatch.setattr(ST, "MAX_S", 0.0)                                       # each stream ends after its first event
    monkeypatch.setattr(ST, "sse_log", lambda *_a, **_kw: Response())
    agent, dk = FakeAgent(), Containers()
    app = create_app(root, token="s3cret", agent_factory=agent, docker_client=dk)
    c = TestClient(app)
    login(c)

    def held() -> tuple:
        return (tree_digests(d, skip=("magi.db", "-wal", "-shm")), EventStore(d, readonly=True).state["last_seq"],
                len(_audit_lines(root)), agent.calls)
    fill = {"t": "labs", "s": "box1", "name": "findings", "slug": "steer", "tid": TH.PLANNER, "section": "roles", "fid": "F1",
            "target": "10.0.0.5", "container": "exegol-box1"}
    line = {"ask": "/steer * go", "text": "/steer * go", "line": "/steer * go", "command": "steer", "confirm": "yes", "which": "brief",
            "path": "/workspace/x", "tab": "findings"}
    was, answered = held(), 0
    for route in _routes(app.router.routes, APIRoute):
        if "GET" in (route.methods or ()):
            url = route.path_format.format_map(defaultdict(lambda: "x", fill))
            answered += c.get(url, params=line, follow_redirects=False).status_code == 200
            assert held() == was, url
    assert answered > 25, answered


def test_markdown_keeps_only_images_that_hold_their_own_bytes():
    """Tables, code and plain links still render, and nothing rendered runs script."""
    html = str(md("# Title\n\n<script>alert(1)</script>\n\n<img src=x onerror=alert(2)>\n\n"
                  "[bad](javascript:alert(3)) and [ok](http://e.com)\n\n"
                  "| a | b |\n|---|---|\n| 1 | 2 |\n\n```python\nx = 1\n```\n"))
    assert "<h1>Title</h1>" in html and "<table>" in html and "<code" in html
    assert 'href="http://e.com"' in html and 'rel="noopener noreferrer"' in html
    assert "<script" not in html and "onerror" not in html and "javascript:" not in html
    remote = ["![a](https://evil.example/x.png)", "![a](//evil.example/x.png)", "![a](/\\evil.example/x.png)",
              "<img src='HTTPS://evil.example/x'>", "<img src='&#104;ttps://evil.example/x'>", "<img src=' https://evil.example/x'>",
              "<img src='ftp://evil.example/x'>", "<img src='\\\\evil.example/x'>", "<img src='data:image/svg+xml;base64,PHN2Zy8+'>",
              "<img src='javascript:alert(1)'>", "<img srcset='https://evil.example/x 1x' src='a.png'>",
              "![shot](evidence/shot.png)", "![x](/api/e/labs/box1/file?path=evidence/x.png)"]
    for text in remote:
        html = str(md(text))
        assert "<img" in html and re.findall(r'<img[^>]*\ssrcs?e?t?="([^"]*)"', html) == [], (text, html)
    assert 'src="data:image/png;base64,iVBORw0KGgo="' in str(md("<img src='data:image/png;base64,iVBORw0KGgo='>"))
    assert "href" not in str(md("[x](data:text/html,hi)"))          # data: only ever for images
    assert 'href="https://e.com"' in str(md("[ok](https://e.com)"))   # links (navigation, not a fetch) stay


def test_every_response_carries_the_csp_and_the_login_page_runs_no_script_or_style(tmp_path, monkeypatch):
    """Errors and signed-out answers included; the sign-in page has no script or style the CSP would refuse."""
    built_client(tmp_path / "site", monkeypatch)
    root, d = seed_engagement(tmp_path)
    seed_bounty(tmp_path)                                                         # a bug bounty beside the lab: its set
    arc = "box1@20261009T000000Z"                                                 # an archived copy for its view
    shutil.copytree(d, root / "_archive" / "labs" / arc)
    c = TestClient(create_app(root, token="s3cret"))
    anon = PlainTestClient(c.app)
    login_page = c.get("/login")
    login(c)
    reads = ["/api/engagements", "/api/archive", "/api/inbox", "/api/audit", ENG, f"{ENG}/actions", f"{ENG}/findings/F1",
             f"{ENG}/targets", f"{ENG}/targets/10.0.0.5", f"{ENG}/settings", f"{ENG}/docs/writeup.md",
             *(f"{ENG}/tabs/{t}" for t in BUILDERS), *(f"{ENG}/tabs/{t}?sub={s}" for t in BUILDERS for s in SUBTABS.get(t, {})),
             *(f"{ENG}/frags/{f}" for f in FRAGMENTS),
             f"/api/e/labs/{arc}", f"/api/e/labs/{arc}/tabs/findings", f"/api/e/labs/{arc}/frags/events",
             "/api/e/bugbounty/prog", "/api/e/bugbounty/prog/tabs/findings?sub=deliverables",
             "/api/e/bugbounty/prog/docs/deliverables/F-002.md", "/api/e/bugbounty/prog/settings"]
    pages = {path: c.get(path) for path in reads}
    pages["/login"] = login_page
    for path in ("/app", "/app/", "/app/e/labs/box1/findings", "/app/assets/index-abc123.js", "/healthz", "/static/login.css",
                 "/static/img/favicon.svg"):
        pages[path] = c.get(path)

    def broken(_ctx):
        raise RuntimeError("the read failed")
    monkeypatch.setattr("magi.web.api.reads.inbox", broken)                     # the inbox read raises from here on
    crashed = PlainTestClient(c.app, raise_server_exceptions=False, cookies=c.cookies).get("/api/inbox")
    assert crashed.status_code == 500
    others = [c.get("/", follow_redirects=False), c.get("/e/labs/box1/tab/console?x=1", follow_redirects=False),   # redirects
              c.get("/app/assets/gone.js"), c.get("/static/gone.css"), c.get("/nope"),                  # not found
              c.get("/api/e/labs/nope/tabs/console"), c.get(f"{ENG}/tabs/nope"),
              c.get(f"{ENG}/commands/steer"),                                                     # a verb the route lacks
              c.post(f"{ENG}/commands/steer", json={"target": "*", "text": "x"}, headers={"Origin": "http://evil.example"}),
              c.post("/logout", follow_redirects=False),
              anon.get("/app/", follow_redirects=False), anon.get("/api/inbox"), anon.get("/login"),   # not signed in
              anon.post("/api/commands/restore", json={}), crashed]
    for name, r in [*pages.items(), *(("other", r) for r in others)]:
        csp = r.headers.get("content-security-policy", "")
        directives = dict((p.strip().split(" ", 1) + [""])[:2] for p in csp.split(";") if p.strip())
        assert directives.get("script-src") == "'self'", (name, csp)
        assert directives.get("frame-ancestors") == "'none'" and directives.get("default-src") == "'self'", (name, csp)
        assert directives.get("img-src") == "'self' data:", (name, csp)
        assert directives.get("style-src") == "'self'", (name, csp)                     # no 'unsafe-inline'
        assert r.headers.get("x-content-type-options") == "nosniff", name
        # never no-referrer: it makes browsers send `Origin: null` on same-origin POSTs, which the origin check refuses
        assert r.headers.get("referrer-policy") == "same-origin", name
    for path, r in pages.items():
        assert r.status_code == 200, path
    assert c.get("/static/login.css").headers.get("cache-control") == "no-cache"           # a deploy shows at once
    page = login_page.text                                                                 # the login page, as the browser gets it
    assert not re.search(r"<script", page, re.IGNORECASE)                                  # no script at all
    assert not re.search(r"\son[a-z]+\s*=", page) and "javascript:" not in page          # no inline handlers
    assert not re.search(r"\sstyle\s*=|<style", page, re.IGNORECASE)                       # no style the CSP refuses
    links = re.findall(r'<link[^>]*\bhref="([^"]+)"', page)
    assert links and all(href.startswith("/static/") and c.get(href).status_code == 200 for href in links)
