"""The shape of the web's URLs, for the routes that serve them and the audit that reads an engagement or a container
back from a path. In every path `{t}` is the target owner's directory and `{s}` the slug.

A route that posts a document's text must stand in DOCUMENT_ROUTES: the audit then records its fields by their length
alone, and as any other field otherwise."""
from __future__ import annotations

import re
from urllib.parse import quote

ENGAGEMENT = "/e/{t}/{s}"
API = "/api"
API_ENGAGEMENT = API + ENGAGEMENT
ENGAGEMENT_WS = "/ws/{t}/{s}"
TERMINAL_WS = "/ws/term/{container}"
EDITOR = API_ENGAGEMENT + "/edit/{which}"     # an engagement's engagement.yaml or brief.md, read and saved whole
HARNESS_RAW = API + "/settings/raw"           # the whole harness.yaml, saved by the raw editor
DOCUMENT_ROUTES = (EDITOR, HARNESS_RAW)
ENGAGEMENT_COMMAND = API_ENGAGEMENT + "/commands/{slug}"
ROOT_COMMAND = API + "/commands/{slug}"                   # a command that names no engagement
_ROOTS = tuple(p.split("/")[1] for p in (ENGAGEMENT, ENGAGEMENT_WS))
_NOT_A_TYPE = ("term", "")              # the first part after a root that is no directory: `/ws/term/<container>`
# each `{part}` of a route is one path segment; a trailing slash matches too, since the router redirects it
_DOCUMENT_PATH = re.compile("|".join(
    "(?:" + "".join("[^/]+" if p.startswith("{") else re.escape(p) for p in re.split(r"(\{\w+\})", r)) + ")/?"
    for r in DOCUMENT_ROUTES))


def engagement_ws(t: str, s: str, /, *path: str) -> str:
    """The websocket path of engagement `t/s` at `path`. Each part is quoted, so text from the ledger or a request stays
    one segment."""
    return "/".join([ENGAGEMENT_WS.format(t=quote(t, safe="@"), s=quote(s, safe="@")), *(quote(p, safe="@") for p in path)])


def terminal_ws(container: str) -> str:
    return TERMINAL_WS.format(container=quote(container, safe="@"))


def terminal_of(path: str) -> str | None:
    """The container a decoded path under `TERMINAL_WS` names; None for any other path."""
    head = TERMINAL_WS.partition("{")[0]
    return path[len(head):] or None if path.startswith(head) else None


def engagement_of(path: str) -> str | None:
    """The engagement a path names, as `<directory>/<slug>`; None for a path that names none."""
    parts = (path[len(API):] if path.startswith(API + "/") else path).split("/")
    return f"{parts[2]}/{parts[3]}" if len(parts) > 3 and parts[1] in _ROOTS and parts[2] not in _NOT_A_TYPE else None


def posts_document(path: str) -> bool:
    """Whether a decoded request path is one of DOCUMENT_ROUTES."""
    return _DOCUMENT_PATH.fullmatch(path) is not None
