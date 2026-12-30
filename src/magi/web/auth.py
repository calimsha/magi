"""Who may call a route of magi-web, and from which origin (docs/architecture/web.md, Access).

A sign-in with the shared token MAGI_WEB_TOKEN creates a session on the server, and the cookie carries only its id.
Every route except PUBLIC and `/static` needs a session, a websocket included. A request that changes state must come
from this origin (`mutation_origin_ok`), and so must a websocket that sends an Origin. Failed sign-ins are throttled
by source address, or by browser for one that signed in before, so another client at the operator's address cannot
lock the operator out."""
import hmac
import logging
import math
from pathlib import Path
from urllib.parse import quote, urlparse

from fastapi import FastAPI, Form, Request, WebSocket
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse
from fastapi.templating import Jinja2Templates
from starlette.requests import HTTPConnection

from magi.throttle import FailureThrottle

from . import audit as AU
from . import themes as TH
from .sessions import SESSION_FILE, KnownDevices, SessionFile, Sessions

log = logging.getLogger("magi.web")

TEMPLATES = Jinja2Templates(directory=Path(__file__).parent / "templates")   # the sign-in page's
HOME = "/app/"                            # the client: where `/` and a sign-in without `next` lead
PUBLIC = ("/login", "/healthz")          # reachable without a session, as `/static` is; everything else needs one
SESSION_COOKIE = "magi_session"         # name prefix; session_cookie() appends the port the browser used
DEVICE_COOKIE = "magi_device"           # name prefix of the known browser's id, likewise
_AUTHED = "magi_authed"                  # per-connection auth verdict in the ASGI scope state


def local_path(n: str) -> str:
    """`n` as a redirect target, `/` unless it is a local path: browsers read `//host` and `/\\host` as another host."""
    return n if n.startswith("/") and n[1:2] not in ("/", "\\") else "/"


def session_cookie(conn: HTTPConnection) -> str:
    """The session cookie's name for the port the browser used: a cookie belongs to a host whatever the port, so two
    magi-webs on one host would replace each other's."""
    return f"{SESSION_COOKIE}_{_port(conn)}"


def device_cookie(conn: HTTPConnection) -> str:
    """The device cookie's name, per port like the session cookie's."""
    return f"{DEVICE_COOKIE}_{_port(conn)}"


def _port(conn: HTTPConnection) -> int:
    return conn.url.port or (443 if conn.url.scheme in ("https", "wss") else 80)


def same_origin(request_or_ws) -> bool:
    """Whether the Origin, when one is sent, names the Host; a missing Host matches no Origin."""
    origin = request_or_ws.headers.get("origin")
    host = request_or_ws.headers.get("host")
    if not origin:
        return True
    return bool(host) and origin.split("://", 1)[-1].rstrip("/") == host


def mutation_origin_ok(request: Request) -> bool:
    """Whether a request that changes state comes from this origin. Browsers send an Origin with each, so one without it
    is a script's and needs a Referer of this origin."""
    if request.headers.get("origin"):
        return same_origin(request)
    host = request.headers.get("host")
    referer = urlparse(request.headers.get("referer", ""))
    return bool(host and referer.scheme and referer.netloc == host)


class Auth:
    """The sessions, known browsers and login throttle of one app, and the checks made with them."""

    def __init__(self, root: Path, token: str):
        self.token = token
        store = SessionFile(root / SESSION_FILE, token)
        self.sessions = Sessions(store=store)
        self.throttle = FailureThrottle()
        self.devices = KnownDevices(store=store)

    def install(self, app: FastAPI) -> None:
        """Put the HTTP check on `app`, and the sessions, throttle and known browsers in its state."""
        app.state.sessions, app.state.login_throttle, app.state.login_devices = self.sessions, self.throttle, self.devices
        app.middleware("http")(self.auth)

    def authed(self, conn: HTTPConnection) -> bool:
        """Whether `conn` has a session, asked once per connection: a logout's audit line then records the session the
        request arrived with."""
        state = conn.scope.setdefault("state", {})
        if _AUTHED not in state:
            state[_AUTHED] = self.sessions.check(conn.cookies.get(session_cookie(conn)) or "")
        return state[_AUTHED]

    async def auth(self, request: Request, call_next):
        """The HTTP middleware. A request it refuses, for want of a session or for its origin, reaches no route."""
        path = request.url.path
        api = path.startswith("/api/")
        if path not in PUBLIC and not path.startswith("/static") and not self.authed(request):
            if api:
                return JSONResponse({"error": "login required"}, status_code=401)
            return RedirectResponse(f"/login?next={quote(str(request.url.path))}", status_code=303)
        if request.method in ("POST", "PUT", "PATCH", "DELETE") and not mutation_origin_ok(request):
            if api:
                return JSONResponse({"error": "cross-origin request refused"}, status_code=403)
            return HTMLResponse("cross-origin request refused", status_code=403)
        return await call_next(request)

    async def ws_guard(self, ws: WebSocket) -> bool:
        """Whether `ws` may be accepted, else it is closed. A websocket never passes the HTTP middleware, so each socket
        route asks this first."""
        if not self.authed(ws):
            await ws.close(code=4401)
            return False
        if not same_origin(ws):
            await ws.close(code=4403)
            return False
        return True


def login_form(request: Request, ctx, next: str, *, bad: bool = False, wait: int = 0) -> HTMLResponse:
    """The sign-in page; `wait` is the seconds the source is still locked out."""
    return TEMPLATES.TemplateResponse(request, "login.html", {
        "next": local_path(next), "bad": bad, "wait": wait, "theme": TH.pick(request.cookies.get(TH.COOKIE), ctx.cfg)})


def sign_in_routes(app: FastAPI, gate: Auth, ctx) -> None:
    @app.get("/login", response_class=HTMLResponse)
    async def login_page(request: Request, next: str = HOME, bad: int = 0):
        return login_form(request, ctx, next, bad=bool(bad))

    @app.post("/login")
    async def login(request: Request, token_in: str = Form("", alias="token"), next: str = Form(HOME)):
        source = request.client.host if request.client else "?"
        dev = request.cookies.get(device_cookie(request)) or ""
        known = gate.devices.known(dev)
        key, who = (f"device:{dev}", f"{source} (known browser)") if known else (source, source)
        wait = gate.throttle.retry_after(key)
        if wait:
            # refused before the token is compared: a right guess during the lock proves nothing
            AU.note(request, "login.throttled", f"{who}: locked for {wait:.0f}s more")
            resp = login_form(request, ctx, next, wait=math.ceil(wait))
            resp.status_code = 429
            resp.headers["Retry-After"] = str(math.ceil(wait))
            return resp
        if not hmac.compare_digest(token_in.strip().encode(), gate.token.encode()):
            n, lock = gate.throttle.fail(key)
            AU.note(request, "login.failed", f"bad token from {who} (failure {n}" + (f", locked {lock:.0f}s)" if lock else ")"))
            log.warning("failed login from %s (failure %d, lock %.0fs)", who, n, lock)
            return RedirectResponse(f"/login?bad=1&next={quote(next, safe='')}", status_code=303)
        gate.throttle.ok(key)
        resp = RedirectResponse(local_path(next), status_code=303)
        resp.set_cookie(session_cookie(request), gate.sessions.new(), httponly=True, samesite="strict",
                        max_age=int(gate.sessions.ttl))
        resp.set_cookie(device_cookie(request), gate.devices.issue(replaces=dev if known else ""), httponly=True,
                        samesite="strict", max_age=int(gate.devices.ttl))
        if request.cookies.get(TH.COOKIE) not in TH.THEMES:   # a browser without a scheme starts on harness.yaml's
            resp.set_cookie(TH.COOKIE, TH.pick(None, ctx.cfg), max_age=365 * 24 * 3600, samesite="lax")
        AU.note(request, "login", "ok")
        return resp

    @app.post("/logout")
    async def logout(request: Request):
        gate.sessions.drop(request.cookies.get(session_cookie(request)) or "")
        resp = RedirectResponse("/login", status_code=303)
        resp.delete_cookie(session_cookie(request), httponly=True, samesite="strict")
        return resp
