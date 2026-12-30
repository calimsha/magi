"""Web shell tests: the audit middleware and what it keeps of a request, the same-origin rule, and the one directory
rule by which every engagement route and socket resolves its engagement."""
import contextlib
import json
import re
from collections import defaultdict
from types import SimpleNamespace

import pytest
from docker.errors import NotFound
from fastapi.routing import APIRoute
from fastapi.testclient import TestClient as PlainTestClient
from fixtures.audit import audit_lines as _audit_lines
from fixtures.engyaml import new_engagement
from fixtures.manual_pod import closed_with
from fixtures.perms import tree_digests
from fixtures.web import ENG, Containers, login, seed_engagement, seeded_client
from fixtures.web import BrowserClient as TestClient
from fixtures.web_shell import _routes, _signed_in
from starlette.routing import WebSocketRoute
from starlette.websockets import WebSocketDisconnect

from magi.state import EventStore
from magi.web.app import create_app
from magi.web.audit import _NOTES, MAX_VALUE, note, redact_form
from magi.web.auth import PUBLIC
from magi.web.urls import ENGAGEMENT_COMMAND, ROOT_COMMAND


@pytest.mark.security
def test_every_mutating_request_and_terminal_open_is_audited_without_secrets(tmp_path):
    c, root, _d = seeded_client(tmp_path, browser=True, token="s3cret", docker_client=Containers())
    login(c, "wrong-token")
    login(c)
    r = c.post(f"{ENG}/commands/cred-add", json={"creds": "admin:hunter2"})
    assert r.status_code == 200
    c.post(f"{ENG}/commands/set", json={"key": "budgets.max_concurrent_handlers", "value": "2"})
    with c.websocket_connect("/ws/term/magi-runner-pi") as ws:
        assert ws.receive_text()
    lines = _audit_lines(root)
    trail = json.dumps(lines)
    assert "hunter2" not in trail and "s3cret" not in trail and "wrong-token" not in trail
    failed, ok = [x for x in lines if x["path"] == "/login"]
    assert failed["action"] == "login.failed" and failed["outcome"] == "refused" and failed["form"]["token"].startswith("[redacted")
    assert ok["action"] == "login" and ok["outcome"] == "ok"
    creds = next(x for x in lines if x["path"] == f"{ENG}/commands/cred-add")
    assert creds["method"] == "POST" and creds["engagement"] == "labs/box1" and creds["status"] == 200
    assert creds["form"]["creds"].startswith("[redacted") and creds["authed"] is True and creds["ts"]
    ctl = next(x for x in lines if x["path"] == f"{ENG}/commands/set")
    assert ctl["action"] == "cmd.set" and ctl["outcome"] == "ok" and ctl["form"]["value"] == "2"
    assert "budgets.max_concurrent_handlers" in ctl["detail"]                 # the registry's audit line names the setting
    term = next(x for x in lines if x["action"] == "terminal.open")
    assert term["outcome"] == "open" and term["detail"] == "magi-runner-pi" and term["authed"] is True
    # an anonymous socket is refused before accept, and that is on record too
    anon = TestClient(create_app(root, token="s3cret"))
    with pytest.raises(WebSocketDisconnect), anon.websocket_connect("/ws/term/magi-runner-pi") as ws:
        ws.receive_text()
    refused = [x for x in _audit_lines(root) if x["action"] == "terminal.open"][-1]
    assert refused["outcome"] == "refused" and refused["status"] == 4401 and refused["authed"] is False


def test_a_command_route_audits_only_the_fields_the_command_declares_plain(tmp_path):
    """A field whose name does not look like a secret is redacted too."""
    root, _d = seed_engagement(tmp_path)
    c = TestClient(create_app(root, token="s3cret"))
    login(c)
    c.post("/api/commands/restore", json={"name": "labs/box1", "payload": "sk-live-9f8e7d"})
    c.post("/api/settings/budgets", json={"fields": {"note2": "visible-on-other-routes"}})
    lines = _audit_lines(root)
    assert next(x for x in lines if x["path"] == "/api/commands/restore")["form"]["payload"].startswith("[redacted")
    assert next(x for x in lines if x["path"] == "/api/settings/budgets")["form"]["fields.note2"] == "visible-on-other-routes"
    assert redact_form([("anything", "v")], f"{ENG}/commands/no-such-command") == {"anything": "[redacted 1 chars]"}
    raw = (root / ".audit.jsonl").read_text()
    assert "sk-live-9f8e7d" not in raw


def test_an_audit_line_keeps_a_plain_value_as_the_console_records_it_and_a_long_one_by_its_length():
    """A secret-named field of a route that is no command's is kept as its length too."""
    typed = "/cred add admin:hunter2"
    for path in (f"{ENG}/commands/steer", "/api/settings/budgets"):
        form = redact_form([("text", typed)], path)
        assert form["text"].startswith("/cred add [redacted") and "hunter2" not in form["text"]
    form = redact_form([("edge", "y" * MAX_VALUE), ("long", "x" * (MAX_VALUE + 1)), ("api_key", "sk-live-abc")], "/api/settings/budgets")
    assert form == {"edge": "y" * MAX_VALUE, "long": f"[{MAX_VALUE + 1} chars]", "api_key": "[redacted 11 chars]"}
    assert redact_form([("text", "y" * (MAX_VALUE + 1))], f"{ENG}/commands/steer") == {"text": f"[{MAX_VALUE + 1} chars]"}


def test_a_route_detail_s_secret_that_straddles_the_cut_is_redacted_whole():
    """The detector reads the detail whole: cut first, the token's head would not be recognised."""
    token = "Zx9qL2mV8tR4wY7pK1sD6fH3jN5bC0aE"
    request = SimpleNamespace(scope={})
    note(request, "probe", "w " * 195 + token)
    (kept,) = request.scope["state"][_NOTES]
    assert kept["detail"] == ("w " * 195 + "[secret: redacted]")[:400] and token[:10] not in kept["detail"]


def test_an_audit_line_s_user_agent_path_and_field_names_pass_the_secret_detector_before_the_cut(tmp_path):
    """A token across the user agent's 80-character cut leaves no prefix; a real pod terminal's path is kept as sent."""
    token = "Zx9qL2mV8tR4wY7pK1sD6fH3jN5bC0aE"
    c, root, _d = seeded_client(tmp_path, browser=True, token="s3cret", docker_client=Containers())
    login(c)
    agent = {"user-agent": "probe " * 12 + token}
    c.post("/api/settings/budgets", json={"fields": {token: "1", "note2": "kept"}}, headers=agent)
    c.post(f"{ENG}/jobs/{token}/stop", headers=agent)
    c.post(f"/api/e/labs/{token}/jobs/x/stop", headers=agent)          # a token in the engagement part of the path
    for name in ("exegol-box1", "exegol-magi-client-acme-shop-0a1b2c"):
        with contextlib.suppress(WebSocketDisconnect), c.websocket_connect(f"/ws/term/{name}"):
            pass
    lines = _audit_lines(root)
    assert token[:8] not in json.dumps(lines)
    saved = next(x for x in lines if x["path"] == "/api/settings/budgets")
    assert saved["ua"] == ("probe " * 12 + "[secret: redacted]")[:80]
    assert saved["form"]["fields.note2"] == "kept" and "[secret: redacted]" in json.dumps(saved["form"])
    assert any(x["method"] == "POST" and x["path"] == "[secret: redacted]" for x in lines)
    terms = [x["path"] for x in lines if x["action"] == "terminal.open"]
    assert terms == ["/ws/term/exegol-box1", "[secret: redacted]"]


def test_a_state_changing_request_needs_an_origin_or_a_same_origin_referer(tmp_path):
    """Browsers send Origin on every POST; a client that sends none must send a Referer of this origin. A read needs
    neither."""
    root, d = seed_engagement(tmp_path)
    c = PlainTestClient(create_app(root, token="s3cret"))
    here = {"Origin": "http://testserver"}
    assert login(c).status_code == 403
    assert c.post("/login", data={"token": "s3cret", "next": "/app/"}, headers=here, follow_redirects=False).status_code == 303
    steer = {"target": "*", "text": "x"}
    assert c.get(f"{ENG}/frags/brief").status_code == 200                           # no Origin, no Referer: a read
    r = c.post(f"{ENG}/commands/steer", json=steer)
    assert r.status_code == 403 and EventStore(d).state.get("steers", []) == []
    r = c.post(f"{ENG}/commands/steer", json=steer, headers={"Referer": "http://evil.example/e/labs/box1"})
    assert r.status_code == 403 and EventStore(d).state.get("steers", []) == []
    r = c.post(f"{ENG}/commands/steer", json=steer, headers={"Referer": "not a url"})
    assert r.status_code == 403
    r = c.post(f"{ENG}/commands/steer", json=steer, headers={"Referer": "http://testserver/app/e/labs/box1"})
    assert r.status_code == 200 and len(EventStore(d).state["steers"]) == 1
    r = c.post(f"{ENG}/commands/steer", json=steer, headers={"Origin": "http://evil.example", "Referer": "http://testserver/"})
    assert r.status_code == 403                                                     # an Origin that is present decides
    r = c.post(f"{ENG}/commands/steer", json=steer, headers={"Origin": "http://testserver", "Host": ""})
    assert r.status_code == 403 and len(EventStore(d).state["steers"]) == 1         # no Host to match the Origin against
    r = c.post(f"{ENG}/commands/steer", json=steer, headers=here)
    assert r.status_code == 200 and len(EventStore(d).state["steers"]) == 2


@pytest.mark.security
def test_only_login_healthz_and_static_answer_without_a_session(tmp_path):
    """A page redirects to the login page and an `/api` route answers 401; the sockets have a test of their own."""
    root, _d = seed_engagement(tmp_path)
    app = create_app(root, token="s3cret")
    anon = TestClient(app)
    seen = 0
    for route in _routes(app.router.routes, APIRoute):
        if route.path in PUBLIC:
            continue
        url = re.sub(r"\{[^}]+\}", "x", route.path_format)
        for method in sorted(route.methods or ()):
            r = anon.request(method, url, follow_redirects=False)
            if url.startswith("/api/"):
                assert r.status_code == 401, (method, url, r.status_code)
            else:
                assert r.status_code == 303 and r.headers["location"].startswith("/login"), (method, url, r.status_code)
            seen += 1
    assert seen > 50, seen
    assert {r.path for r in _routes(app.router.routes, APIRoute)} >= set(PUBLIC)
    assert anon.get("/login").status_code == 200 and anon.get("/healthz").status_code == 200
    assert anon.get("/static/login.css").status_code == 200 and anon.get("/static/img/favicon.svg").status_code == 200


@pytest.mark.security
def test_every_mutating_route_refuses_a_cross_origin_request_and_runs_nothing(tmp_path):
    """It walks the router, so a route added later is covered."""
    root, d = seed_engagement(tmp_path)
    app = create_app(root, token="s3cret")
    plain = PlainTestClient(app)
    plain.post("/login", data={"token": "s3cret", "next": "/"}, headers={"Origin": "http://testserver"})
    assert _signed_in(plain)
    before = ((d / "engagement.yaml").read_text(), EventStore(d).state["last_seq"])
    seen = set()
    for route in _routes(app.router.routes, APIRoute):
        url = re.sub(r"\{[^}]+\}", "x", route.path_format)
        for method in sorted((route.methods or set()) & {"POST", "PUT", "PATCH", "DELETE"}):
            for headers in ({"Origin": "http://evil.example"}, {}):
                r = plain.request(method, url, json={}, headers=headers, follow_redirects=False)
                assert r.status_code == 403 and "cross-origin request refused" in r.text, (method, url, headers, r.status_code)
            seen.add(route.path_format)
    assert seen >= {ENGAGEMENT_COMMAND, ROOT_COMMAND} and len(seen) > 10, seen
    assert ((d / "engagement.yaml").read_text(), EventStore(d).state["last_seq"]) == before and d.exists()


def test_a_put_a_patch_and_a_delete_are_mutations_to_the_same_origin_rule_and_the_audit_trail(tmp_path):
    """The app routes POST alone, yet these are mutations too: 403 cross-origin, 405 from this origin, each audited
    refused."""
    root, d = seed_engagement(tmp_path)
    app = create_app(root, token="s3cret")
    plain = PlainTestClient(app)
    plain.post("/login", data={"token": "s3cret", "next": "/"}, headers={"Origin": "http://testserver"})
    assert _signed_in(plain)
    before = ((d / "engagement.yaml").read_text(), EventStore(d).state["last_seq"])
    sent = []
    for route in _routes(app.router.routes, APIRoute):
        if not (route.methods or set()) & {"POST", "PUT", "PATCH", "DELETE"}:
            continue
        url = re.sub(r"\{[^}]+\}", "x", route.path_format)
        for method in ("PUT", "PATCH", "DELETE"):
            for headers, status in (({"Origin": "http://evil.example"}, 403), ({}, 403),
                                    ({"Origin": "http://testserver"}, 405)):
                r = plain.request(method, url, json={}, headers=headers, follow_redirects=False)
                assert r.status_code == status, (method, url, headers, r.status_code)
                sent.append((method, url, status))
    assert sent
    lines = [x for x in _audit_lines(root) if x["method"] != "POST"]
    assert [(x["method"], x["path"], x["status"]) for x in lines] == sent
    assert {x["outcome"] for x in lines} == {"refused"}
    assert ((d / "engagement.yaml").read_text(), EventStore(d).state["last_seq"]) == before and d.exists()


@pytest.mark.security
def test_every_engagement_route_and_socket_resolves_it_by_the_one_directory_rule(tmp_path):
    """`..`, a symlink out of the root and a part starting with `.` or `_` are a 404, with no file or docker access.
    Each such engagement names a pod the root uses, so only this rule refuses its socket."""
    root, _d = seed_engagement(tmp_path)
    for slug in ("far", "link", "hidden", "box", "ghost"):
        new_engagement(root / "own" / slug, slug, "flag-hunt/own")
    beyond = {"far": tmp_path / "far", "link": tmp_path / "elsewhere" / "labs" / "link",
              "hidden": root / "labs" / ".hidden", "box": root / "_lab" / "box"}
    for slug, path in beyond.items():
        d = new_engagement(path, slug, "lab")
        (d / "brief.md").write_text("BEYOND-THE-RULE\n")
    (root / "labs" / "link").symlink_to(beyond["link"], target_is_directory=True)
    names = (("%2e%2e", "far"), ("labs", "%2e%2e"), ("labs", "link"), ("labs", ".hidden"), ("_lab", "box"),
             ("labs", "ghost"))
    digests = {slug: tree_digests(path) for slug, path in beyond.items()}
    asked: list[str] = []

    def docker_get(name: str):
        asked.append(name)
        raise NotFound(name)
    app = create_app(root, token="s3cret", docker_client=Containers(make=docker_get))
    c = TestClient(app)
    login(c)
    fill = {"name": "findings", "slug": "steer", "which": "brief"}       # a tab and a fragment, a command, an editor
    seen = 0
    for route in _routes(app.router.routes, APIRoute):
        if not route.path.startswith("/api/e/{t}/{s}"):
            continue
        for method in sorted(route.methods or ()):
            for t, s in names:
                url = route.path_format.format_map(defaultdict(lambda: "x", {**fill, "t": t, "s": s}))
                r = c.request(method, url, params={"path": "/workspace/x"},
                              json={"target": "*", "text": "x"} if method == "POST" else None)
                assert r.status_code == 404 and "no engagement" in r.json()["detail"], (method, url, r.status_code)
                assert "BEYOND-THE-RULE" not in r.text, (method, url)
                seen += 1
    assert seen > 150, seen
    sockets = [r.path for r in _routes(app.router.routes, WebSocketRoute) if "{t}" in r.path]
    assert sockets == ["/ws/{t}/{s}/terminal"]
    for t, s in names:
        assert closed_with(c, f"/ws/{t}/{s}/terminal") == 4404, (t, s)
    assert asked == [] and {slug: tree_digests(path) for slug, path in beyond.items()} == digests
