"""Web shell tests: the session and device cookies, the sessions' expiry, the failed-login back-off, and the sessions
file that survives a restart."""
import json
import os
import socket
import subprocess
import sys
from pathlib import Path

import httpx
import pytest
from fixtures.audit import audit_lines as _audit_lines
from fixtures.wait import until
from fixtures.web import BrowserClient as TestClient
from fixtures.web import login, seed_engagement
from fixtures.web_shell import SID, _signed_in
from starlette.websockets import WebSocketDisconnect

from magi.throttle import FailureThrottle
from magi.web.app import create_app


def test_the_session_and_device_cookies_are_httponly_and_samesite_strict(tmp_path):
    root, _d = seed_engagement(tmp_path)
    app = create_app(root, token="s3cret")

    def flags(client):
        cookies = [c for c in login(client).headers.get_list("set-cookie") if not c.startswith("magi_theme=")]
        assert sorted(c.split("=", 1)[0].split("_")[1] for c in cookies) == ["device", "session"]
        return [{a.strip().lower() for a in c.split(";")[1:]} for c in cookies]

    for attrs in flags(TestClient(app)):
        assert {"httponly", "samesite=strict"} <= attrs


def test_a_sign_in_starts_a_browser_without_a_scheme_on_harness_yaml_s_and_keeps_a_browser_s_own_pick(tmp_path):
    root, _d = seed_engagement(tmp_path)
    app = create_app(root, token="s3cret")
    first = TestClient(app)
    assert first.cookies.get("magi_theme") is None
    login(first)
    assert first.cookies.get("magi_theme") == "magi"                  # the fixture's web.theme falls back to MAGI
    picked = TestClient(app, cookies={"magi_theme": "eva02"})
    assert "magi_theme=" not in "".join(login(picked).headers.get_list("set-cookie"))
    stale = TestClient(app, cookies={"magi_theme": "default"})       # a scheme that no longer exists is replaced
    assert "magi_theme=magi;" in "".join(login(stale).headers.get_list("set-cookie"))


def test_each_login_gets_its_own_random_session_and_logout_kills_it(tmp_path):
    root, _ = seed_engagement(tmp_path)
    app = create_app(root, token="s3cret")
    a, b = TestClient(app), TestClient(app)
    ra, rb = login(a), login(b)
    sa, sb = a.cookies.get(SID), b.cookies.get(SID)
    assert sa and sb and sa != sb and "s3cret" not in (sa + sb)
    cookie = ra.headers["set-cookie"].lower()
    assert "httponly" in cookie and "samesite=strict" in cookie
    assert _signed_in(a) and _signed_in(b)
    a.post("/logout", follow_redirects=False)
    replay = TestClient(app, cookies={SID: sa})          # the logged-out id, replayed from a copy
    assert not _signed_in(replay)
    assert _signed_in(b)                                 # the other login is untouched
    forged = TestClient(app, cookies={SID: "0" * 43})
    assert not _signed_in(forged)
    assert rb.status_code == 303


def test_two_webs_on_one_host_keep_their_own_sessions(tmp_path):
    """The session cookie is named after the web's port, so both logins live in one cookie jar."""
    root, _ = seed_engagement(tmp_path)
    one, two = create_app(root, token="s3cret"), create_app(root, token="s3cret")
    a = TestClient(one, base_url="http://127.0.0.1:8781")
    b = TestClient(two, base_url="http://127.0.0.1:8791")
    assert login(a).status_code == 303 and login(b).status_code == 303
    own = {"magi_session_8781", "magi_device_8781"}, {"magi_session_8791", "magi_device_8791"}
    assert set(a.cookies) - {"magi_theme"} == own[0] and set(b.cookies) - {"magi_theme"} == own[1]
    jar = {k: v for k, v in {**dict(a.cookies), **dict(b.cookies)}.items() if k != "magi_theme"}   # the browser's one jar
    for app, base in ((one, "http://127.0.0.1:8781"), (two, "http://127.0.0.1:8791")):
        assert _signed_in(TestClient(app, base_url=base, cookies=jar)), base
    # each instance reads only its own name: the other's id is not a session here
    swapped = {"magi_session_8781": jar["magi_session_8791"]}
    assert not _signed_in(TestClient(one, base_url="http://127.0.0.1:8781", cookies=swapped))
    https = TestClient(one, base_url="https://magi.example")                # default ports name the cookie too
    assert "magi_session_443=" in login(https).headers["set-cookie"]


def test_sessions_expire_after_the_absolute_ttl_and_after_idling(tmp_path):
    root, _ = seed_engagement(tmp_path)
    app = create_app(root, token="s3cret")
    now = [1000.0]
    app.state.sessions.clock = lambda: now[0]
    sess = app.state.sessions
    c = TestClient(app)
    login(c)
    now[0] += sess.idle - 5
    assert _signed_in(c)                                            # used before the idle limit: still valid
    now[0] += sess.idle + 1
    assert not _signed_in(c)                                        # idle too long
    with pytest.raises(WebSocketDisconnect) as e, c.websocket_connect("/ws/term/magi-runner-pi"):
        pass
    assert e.value.code == 4401                                     # the websocket guard sees the same verdict
    login(c)
    start = now[0]
    while now[0] - start < sess.ttl - sess.idle:                    # kept busy: idle never trips …
        now[0] += sess.idle / 2
        assert _signed_in(c)
    now[0] = start + sess.ttl + 1                                   # … but the absolute lifetime does
    assert not _signed_in(c)


@pytest.mark.security
def test_failed_logins_back_off_per_source_and_are_audited(tmp_path):
    root, _ = seed_engagement(tmp_path)
    app = create_app(root, token="s3cret")
    now = [0.0]
    app.state.login_throttle.clock = lambda: now[0]
    c = TestClient(app)
    for _ in range(app.state.login_throttle.free):
        r = login(c, "wrong")
        assert r.status_code == 303 and "bad=1" in r.headers["location"]
    login(c, "wrong")                                              # one more: this source is now locked
    locked = login(c)                                              # even the right token is refused while locked
    assert locked.status_code == 429 and int(locked.headers["retry-after"]) >= 1
    assert "too many failed attempts" in locked.text.lower() and SID not in c.cookies
    other = TestClient(app, client=("10.9.9.9", 50000))             # another source is not affected
    assert login(other).status_code == 303 and other.cookies.get(SID)
    now[0] += 3                                                      # past the first lock (2 s)
    login(c, "wrong")
    first = int(login(c).headers["retry-after"])
    now[0] += first + 1
    login(c, "wrong")
    assert int(login(c).headers["retry-after"]) > first             # each further failure doubles the lock
    now[0] += 3600
    ok = login(c)
    assert ok.status_code == 303 and c.cookies.get(SID)
    actions = [x["action"] for x in _audit_lines(root) if x["path"] == "/login"]
    assert "login.throttled" in actions and actions.count("login.failed") >= app.state.login_throttle.free
    throttled = [x for x in _audit_lines(root) if x["action"] == "login.throttled"]
    assert all(x["outcome"] == "refused" and x["status"] == 429 for x in throttled)


def test_failed_logins_from_another_client_at_the_operators_address_never_lock_out_a_known_browser(tmp_path):
    """A host-network pod shares the operator's address, so a known browser is throttled by its device id, rotated at
    each login, and not by its address."""
    root, _ = seed_engagement(tmp_path)
    app = create_app(root, token="s3cret")
    now = [0.0]
    app.state.login_throttle.clock = app.state.login_devices.clock = lambda: now[0]
    dev = "magi_device_80"
    operator, pod = TestClient(app), TestClient(app)                  # one source address, two clients
    assert login(operator).status_code == 303 and operator.cookies.get(dev)
    first = operator.cookies.get(dev) or ""
    for _ in range(app.state.login_throttle.free + 1):
        login(pod, "wrong")
    assert login(pod).status_code == 429                            # the address is locked …
    pod.cookies.set(dev, "forged")
    assert login(pod).status_code == 429                            # … for a cookie the server never issued too
    ok = login(operator)                                            # … but not for the browser that logged in before
    assert ok.status_code == 303 and operator.cookies.get(SID) and operator.cookies.get(dev) not in (None, first)
    pod.cookies.set(dev, first)
    assert login(pod).status_code == 429                            # a rotated-out id is no longer known
    for _ in range(app.state.login_throttle.free + 1):
        login(operator, "wrong")
    locked = login(operator)
    assert locked.status_code == 429 and int(locked.headers["retry-after"]) >= 1
    throttled = [x for x in _audit_lines(root) if x["action"] == "login.throttled"]
    assert any("known browser" in x["detail"] for x in throttled) and any("known browser" not in x["detail"] for x in throttled)
    now[0] += app.state.login_devices.ttl + 3600                     # an id expires with the device cookie
    for _ in range(app.state.login_throttle.free + 1):
        login(pod, "wrong")
    assert login(operator).status_code == 429


def _store(root, token="s3cret"):
    from magi.web.sessions import SESSION_FILE, SessionFile
    return SessionFile(root / SESSION_FILE, token)


SESSION_A = "08ba4af92f678368cf092d93676bb1f3abe410686a8301ea08d8193e612c917f"


SESSION_B = "1e80d021bc68fb7008fa5213270beb3389389a86f2ce463c08f33817b17f6baa"


DEVICE = "f4b8094e714af4244ef14ede22507986270078d15082ad8f815273ec3c72777b"


WRITTEN_BY_AN_EARLIER_RELEASE = (        # token "s3cret": sessions created at 1000 and 1500, a device issued at 1500
    '{"token_hmac":"a258c41ba505dbafdf28e6a5d7bba403c69b88c78998874359b1468ad49a8736",'
    f'"sessions":{{"{SESSION_A}":[1000.0,1000.0],"{SESSION_B}":[1500.0,1500.0]}},"devices":{{"{DEVICE}":[1500.0]}}}}')


def test_a_sessions_file_written_by_an_earlier_release_loads_and_expires_per_entry(tmp_path):
    from magi.web.sessions import SESSION_FILE, KnownDevices, Sessions

    path = tmp_path / SESSION_FILE
    path.write_text(WRITTEN_BY_AN_EARLIER_RELEASE)
    now = [8200.0]                                                          # session A idle for exactly its idle limit
    store = _store(tmp_path)
    Sessions(store=store, clock=lambda: now[0])
    KnownDevices(store=store, clock=lambda: now[0])
    doc = json.loads(path.read_text())
    assert doc["sessions"] == {SESSION_B: [1500.0, 1500.0]} and doc["devices"] == {DEVICE: [1500.0]}
    now[0] = 1500.0 + KnownDevices().ttl
    KnownDevices(store=_store(tmp_path), clock=lambda: now[0])
    assert json.loads(path.read_text())["devices"] == {}


def test_sessions_survive_a_restart_and_logout_removes_them_from_the_file(tmp_path):
    import stat

    from magi.config.paths import repo_root
    from magi.web.sessions import SESSION_FILE, id_digest

    root, _ = seed_engagement(tmp_path)
    c = TestClient(create_app(root, token="s3cret"))
    login(c)
    sid = c.cookies.get(SID)
    path = root / SESSION_FILE
    raw = path.read_text()
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert sid and sid not in raw and "s3cret" not in raw and id_digest(sid) in raw
    assert id_digest("s3cret") not in raw                                   # the fingerprint is keyed, not a plain hash
    assert [p.name for p in root.iterdir() if p.name.startswith(SESSION_FILE)] == [SESSION_FILE]   # no temp left behind
    assert "engagements/*" in (repo_root() / ".gitignore").read_text().splitlines()     # never committed, as all under the root
    restarted = create_app(root, token="s3cret")                            # a web restart over the same root
    again = TestClient(restarted, cookies={SID: sid})
    assert _signed_in(again)
    again.post("/logout", follow_redirects=False)
    assert id_digest(sid) not in path.read_text()
    assert not _signed_in(TestClient(create_app(root, token="s3cret"), cookies={SID: sid}))


def test_sessions_keep_idle_and_absolute_expiry_across_a_restart(tmp_path):
    from magi.web.sessions import Sessions

    now = [1_000_000.0]
    start = now[0]

    def fresh():
        return Sessions(store=_store(tmp_path), clock=lambda: now[0])

    s = fresh()
    idle_sid, busy_sid = s.new(), s.new()
    now[0] += s.idle - 5
    assert fresh().check(busy_sid)                                          # used just before the idle limit, after a restart
    now[0] += 10
    assert not fresh().check(idle_sid)                                      # idle too long, restart or not
    while now[0] < start + s.ttl - s.idle:                                  # kept busy through restarts: idle never trips …
        now[0] += s.idle / 2
        assert fresh().check(busy_sid)
    now[0] = start + s.ttl + 1                                              # … but the absolute lifetime does
    assert not fresh().check(busy_sid)
    assert '"sessions":{}' in (tmp_path / ".web-sessions.json").read_text()  # expiry is written at once


def test_sessions_persist_last_use_at_most_once_a_minute(tmp_path):
    from magi.web.sessions import Sessions

    now = [1_000_000.0]
    writes = []
    store = _store(tmp_path)
    real = store.write
    store.write = lambda section, data: (writes.append(section), real(section, data))   # type: ignore[method-assign]
    s = Sessions(store=store, clock=lambda: now[0])
    sid = s.new()
    assert writes == ["sessions"]                                           # the login, at once
    for _ in range(5):
        now[0] += 10
        assert s.check(sid)
    assert writes == ["sessions"]                                           # 50 s of use: nothing written
    now[0] += 10
    assert s.check(sid) and writes == ["sessions", "sessions"]              # 60 s since the last write
    s.drop(sid)
    assert len(writes) == 3                                                 # logout, at once


def test_sessions_are_all_dropped_when_the_token_changes_or_the_file_is_corrupt(tmp_path, caplog):
    from magi.web.sessions import SESSION_FILE

    root, _ = seed_engagement(tmp_path)
    c = TestClient(create_app(root, token="s3cret"))
    login(c)
    sid, dev = c.cookies.get(SID), c.cookies.get("magi_device_80")
    rotated = create_app(root, token="n3w-s3cret")
    assert not _signed_in(TestClient(rotated, cookies={SID: sid}))
    assert not rotated.state.login_devices.known(dev)                       # known browsers go with the sessions
    assert "another MAGI_WEB_TOKEN" in caplog.text
    assert not _signed_in(TestClient(create_app(root, token="s3cret"), cookies={SID: sid}))
    c2 = TestClient(create_app(root, token="s3cret"))
    login(c2)
    (root / SESSION_FILE).write_text("{not json")
    caplog.clear()
    after = create_app(root, token="s3cret")
    assert not _signed_in(TestClient(after, cookies={SID: c2.cookies.get(SID)}))
    assert "corrupt" in caplog.text and json.loads((root / SESSION_FILE).read_text())["sessions"] == {}


def test_failed_logins_still_reach_a_known_browser_after_a_restart(tmp_path):
    """The device cookie is remembered across a restart (as a digest); the failure counters are not."""
    from magi.web.sessions import SESSION_FILE, id_digest

    root, _ = seed_engagement(tmp_path)
    dev = "magi_device_80"
    operator = TestClient(create_app(root, token="s3cret"))
    login(operator)
    first = operator.cookies.get(dev)
    assert first and first not in (root / SESSION_FILE).read_text() and id_digest(first) in (root / SESSION_FILE).read_text()
    app = create_app(root, token="s3cret")
    assert app.state.login_devices.known(first)
    pod = TestClient(app)
    for _ in range(app.state.login_throttle.free + 1):
        login(pod, "wrong")
    assert login(pod).status_code == 429                                   # the shared address is locked …
    operator = TestClient(app, cookies={dev: first})
    assert login(operator).status_code == 303                              # … not the browser known from before the restart
    assert not create_app(root, token="s3cret").state.login_devices.known(first)   # rotated out, and that is persisted


@pytest.mark.security
def test_failed_logins_on_the_served_listener_lock_the_peer_whatever_source_its_header_names(tmp_path):
    """`magi web` in its own process: a client writing another `X-Forwarded-For` at each guess is still one source."""
    root, _ = seed_engagement(tmp_path)
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    env = {k: v for k, v in os.environ.items() if k != "FORWARDED_ALLOW_IPS"} | {"MAGI_WEB_TOKEN": "s3cret"}
    web = subprocess.Popen([sys.executable, "-c", "from magi.cli.main import app; app()", "web", "--port", str(port),
                            "--root", str(root), "--harness", str(Path(__file__).parent / "fixtures" / "harness.yaml")],
                           env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)

    def listening() -> bool:
        with socket.socket() as t:
            return t.connect_ex(("127.0.0.1", port)) == 0
    try:
        assert until(lambda: web.poll() is not None or listening(), timeout=60) and web.poll() is None
        base = f"http://127.0.0.1:{port}"
        codes = [httpx.post(f"{base}/login", data={"token": "wrong"}, trust_env=False,
                            headers={"Origin": base, "X-Forwarded-For": f"10.9.9.{n}"}).status_code
                 for n in range(FailureThrottle().free + 2)]
    finally:
        web.terminate()
        out = web.communicate(timeout=30)[0]
    assert codes == [303] * (len(codes) - 1) + [429], out
