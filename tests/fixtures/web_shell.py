"""Fixtures shared by the web shell's test files (`tests/test_web_shell*.py`)."""
from starlette.routing import Router

SID = "magi_session_80"         # the session cookie of TestClient's origin, http://testserver (port 80)


def _routes(routes, kind):
    """The routes of type `kind` among `routes`, the included routers' too."""
    for r in routes:
        if isinstance(r, kind):
            yield r
        elif isinstance(r, Router):
            yield from _routes(r.routes, kind)
        elif hasattr(r, "original_router"):
            yield from _routes(r.original_router.routes, kind)


def _signed_in(client) -> bool:
    """Whether the app takes the client's session: an API read is answered with it and is a 401 without."""
    r = client.get("/api/inbox")
    assert r.status_code in (200, 401), r.status_code
    return r.status_code == 200
