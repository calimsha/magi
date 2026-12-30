"""The built client under `/app` and its API under `/api` (ADR-0018). The API answers JSON, except for its server-sent
streams. Both need a session, like every route `web/auth.py` does not name public."""
from __future__ import annotations

from pathlib import Path

from fastapi import APIRouter, HTTPException
from fastapi.responses import FileResponse

from . import commands, console, reads, settings, stream, system
from .revalidate import NO_STORE

CLIENT = Path(__file__).resolve().parent.parent / "client" / "dist"
IMMUTABLE = {"Cache-Control": "public, max-age=31536000, immutable"}   # content-hashed names under assets/ never change
REVALIDATE = {"Cache-Control": "no-cache"}      # the other files, index.html apart: always asked again


def built_file(path: str) -> Path | None:
    """The file of the built client that `path` names; None when there is none or it lies outside the build."""
    root = CLIENT.resolve()
    try:
        f = (root / path).resolve()
        return f if path and f.is_relative_to(root) and f.is_file() else None
    except ValueError:                                  # an embedded NUL byte
        return None


def build(ctx) -> APIRouter:
    router = APIRouter()
    for part in (reads, commands, stream, settings, system, console):
        router.include_router(part.build(ctx))

    @router.get("/app")
    @router.get("/app/{path:path}")
    def client(path: str = "") -> FileResponse:
        """The built file `path` names, else `index.html`, whose router reads the path. What is missing under `assets/`
        is a 404, as is every path without a file before a build."""
        f = built_file(path)
        index = CLIENT / "index.html"
        if f is not None and f != index.resolve():
            return FileResponse(f, headers=IMMUTABLE if f.is_relative_to(CLIENT.resolve() / "assets") else REVALIDATE)
        if path.startswith("assets/") or not index.is_file():
            raise HTTPException(404, "the client is not built" if not index.is_file() else "no such asset")
        return FileResponse(index, headers=NO_STORE)

    return router
