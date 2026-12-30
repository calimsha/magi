"""Conditional reads (docs/architecture/web.md, Versions and tags). An answer whose model has a version carries an ETag
over that version and the request, and a request that holds the tag gets `304` with nothing built. The browser stores no
tagged answer: the client keeps them itself."""
from __future__ import annotations

import hashlib
import secrets
from collections.abc import Callable
from typing import Any

from fastapi import Request
from fastapi.responses import Response

from .encode import respond

# also on `index.html`: a page kept alive in the back-forward cache would hold some of the few connections to one origin
NO_STORE = {"Cache-Control": "no-store"}
BOOT = secrets.token_hex(8)     # in every tag: a restart can change the code and content a model is built from


def etag(request: Request, version: str) -> str:
    """The tag of the answer to `request` while its model is at `version`."""
    h = hashlib.blake2s(digest_size=12)
    for part in (BOOT, request.url.path, request.url.query, version):
        h.update(part.encode())
        h.update(b"\0")
    return f'W/"{h.hexdigest()}"'


def holds(request: Request, tag: str) -> bool:
    """Whether the request's `If-None-Match` names `tag`, by the weak comparison that ignores `W/`, or is `*`."""
    wanted = request.headers.get("if-none-match")
    if wanted is None:
        return False
    names = {x.strip().removeprefix("W/") for x in wanted.split(",")}
    return "*" in names or tag.removeprefix("W/") in names


def answer(request: Request, version: str | None, build: Callable[[], Any]) -> Response:
    """The model of `build` as JSON, tagged with `version`, which is read before it. None is for a model that reads
    something without a version: it is built on every request and not tagged."""
    if version is None:
        return respond(build())
    tag = etag(request, version)
    if holds(request, tag):
        return Response(status_code=304, headers={"ETag": tag, **NO_STORE})
    out = respond(build())
    out.headers.update({"ETag": tag, **NO_STORE})
    return out
