"""The web app: its factory, which puts every request through the audit and the session check and gives every response
the security headers, and the start of the server. Who may call a route is `web/auth.py`'s to say, and
docs/architecture/web.md tells the whole."""
import logging
import os
from collections.abc import AsyncIterator, Callable
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any
from urllib.parse import quote

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse, PlainTextResponse, RedirectResponse, Response
from fastapi.staticfiles import StaticFiles
from starlette.requests import HTTPConnection

from magi.commands.runs import RunManager
from magi.config.paths import harness_path

from . import audit as AU
from .auth import HOME, PUBLIC, Auth, sign_in_routes
from .context import WebContext
from .urls import ENGAGEMENT

log = logging.getLogger("magi.web")

HERE = Path(__file__).parent

# No inline script or style and no eval. The terminal therefore draws with xterm's WebGL renderer, since its other one
# makes <style> elements. Images come from this origin or `data:`, so rendered content cannot call another host.
CSP = ("default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
       "connect-src 'self'; font-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'; "
       "frame-ancestors 'none'")
# Referrer-Policy same-origin, not no-referrer: under no-referrer browsers send `Origin: null` on same-origin form
# POSTs, and the same-origin check refuses those.
SECURITY_HEADERS = {"Content-Security-Policy": CSP, "X-Content-Type-Options": "nosniff", "Referrer-Policy": "same-origin",
                    "X-Frame-Options": "DENY", "Cross-Origin-Opener-Policy": "same-origin"}


class SecurityHeaders:
    """Pure ASGI: adds each of SECURITY_HEADERS that an HTTP response does not set itself."""

    _RAW = tuple((k.lower().encode("latin-1"), v.encode("latin-1")) for k, v in SECURITY_HEADERS.items())

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        async def with_headers(msg):
            if msg["type"] == "http.response.start":
                have = {k.lower() for k, _ in msg.get("headers") or []}
                msg["headers"] = [*(msg.get("headers") or []), *((k, v) for k, v in self._RAW if k not in have)]
            await send(msg)

        await self.app(scope, receive, with_headers)


class RevalidatedStatic(StaticFiles):
    """Static files that a browser checks by their ETag on every load, so a deploy takes effect at once."""

    def file_response(self, *args: Any, **kwargs: Any) -> Response:
        response = super().file_response(*args, **kwargs)
        response.headers["Cache-Control"] = "no-cache"
        return response


class BuiltFonts(RevalidatedStatic):
    """The `fonts/` of the built client; a 404 for all of it before a build."""

    async def check_config(self) -> None:
        """No check: an unbuilt client has no `fonts/` directory."""


def _default_root() -> Path:
    """The repo's engagements dir: the only root that may silently share the repo's harness.yaml."""
    from magi.config.paths import repo_root
    return (repo_root() / "engagements").resolve()


def create_app(root: Path, *, token: str, runs: RunManager | None = None, harness: Path | str | None = None,
               agent_factory: Callable[[], Any] | None = None, docker_client: Any = None) -> FastAPI:
    """The web over the engagements root `root`, signed in to with `token`. `harness` pins the one config file the app
    reads and writes; None takes the harness.yaml in force."""
    from . import terminal_routes
    from .api import CLIENT
    from .api import build as client_routes
    root = Path(root).resolve()
    ctx = WebContext(root, Path(harness).resolve() if harness is not None else harness_path(),
                     runs=runs, agent_factory=agent_factory, docker_client=docker_client)

    @asynccontextmanager
    async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
        yield
        ctx.close()

    app = FastAPI(title="MAGI (magi)", docs_url=None, redoc_url=None, openapi_url=None, lifespan=lifespan)
    # the sign-in page uses the client's fonts, so they answer without a session; mounted ahead of the rest of /static
    app.mount("/static/fonts", BuiltFonts(directory=CLIENT / "fonts", check_dir=False), name="fonts")
    app.mount("/static", RevalidatedStatic(directory=HERE / "static"), name="static")
    gate = Auth(root, token)
    gate.install(app)
    sign_in_routes(app, gate, ctx)
    shell_routes(app)
    # outside the session check, so that the requests it refuses are audited too
    app.add_middleware(AU.AuditMiddleware, root=root, authed=lambda scope: gate.authed(HTTPConnection(scope)), public=PUBLIC)
    # added last, so redirects and refusals carry the headers too; the answer to an unhandled error sets them itself
    app.add_middleware(SecurityHeaders)
    app.include_router(client_routes(ctx))
    app.include_router(terminal_routes.build(ctx, gate.ws_guard))
    return app


def shell_routes(app: FastAPI) -> None:
    """The routes of `app` that are neither the client's nor the API's, and the answer to an unhandled error."""

    @app.get("/")
    async def home():
        return RedirectResponse(HOME, status_code=303)

    @app.get(ENGAGEMENT + "{rest:path}")
    async def engagement_url(request: Request):
        """An engagement URL without the client's `/app` before it leads to the client's page, path and query kept."""
        query = request.url.query
        return RedirectResponse("/app" + quote(request.url.path, safe="/@") + (f"?{query}" if query else ""),
                                status_code=303)

    @app.get("/healthz")
    async def healthz():
        """Liveness, without a session: it reveals nothing."""
        return JSONResponse({"ok": True})

    @app.exception_handler(Exception)
    async def unhandled(request: Request, exc: Exception):
        log.error("unhandled error on %s %s", request.method, request.url.path, exc_info=exc)
        return PlainTextResponse("internal error", status_code=500, headers=SECURITY_HEADERS)


def run(root: Path, host: str = "127.0.0.1", port: int = 8781, harness: Path | str | None = None) -> None:
    import uvicorn

    token = os.environ.get("MAGI_WEB_TOKEN")
    if not token:
        raise SystemExit("magi web: set MAGI_WEB_TOKEN (login for the UI) — refusing to start without a token")
    root = Path(root).resolve()
    if harness is None and not os.environ.get("MAGI_HARNESS_YAML") and root != _default_root():
        raise SystemExit(f"magi web: --root {root} is not the repo's engagements dir and no config is pinned: "
                         "pass --harness PATH (or set MAGI_HARNESS_YAML) so this instance cannot write the live harness.yaml")
    harness = Path(harness or os.environ["MAGI_HARNESS_YAML"]).resolve() if (harness or os.environ.get("MAGI_HARNESS_YAML")) else None
    if harness is not None:
        # a run started as a child of this process reads the variable: it must see the same pinned config
        os.environ["MAGI_HARNESS_YAML"] = str(harness)
    from . import logs
    logs.configure()
    log.info("magi web on http://%s:%s/  root=%s  harness.yaml=%s", host, port, root, harness or harness_path())
    # no proxy's header is believed: a source is its peer's address, never what the peer wrote
    uvicorn.run(create_app(root, token=token, harness=harness), host=host, port=port, log_config=None, access_log=False,
                proxy_headers=False)
