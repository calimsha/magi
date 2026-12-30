"""The registry's commands over HTTP: one route for those of an engagement, one for the others
(docs/architecture/web.md, Actions). The registry checks, confirms and audits each, as it does for the console and the
CLI. Commands run in a worker thread, since one may wait on Docker, the host agent or a lock."""
from __future__ import annotations

import asyncio
import contextlib
from typing import Any

from fastapi import APIRouter, HTTPException, Request
from starlette.datastructures import UploadFile

from magi.commands import REGISTRY
from magi.commands.core import MAX_UPLOAD, Outcome, Redirect, Upload, run_command

from ..urls import ENGAGEMENT_COMMAND, ROOT_COMMAND
from .encode import respond


async def read_input(request: Request, slug: str = "") -> dict[str, Any]:
    """The raw arguments of a JSON object or a form. A file is read up to one byte past what command `slug` takes, which
    is enough for the registry to refuse a larger one."""
    if (request.headers.get("content-type") or "").startswith("application/json"):
        with contextlib.suppress(ValueError):
            if isinstance(body := await request.json(), dict):
                return body
        raise HTTPException(400, "a JSON object is expected")
    out: dict[str, Any] = {}
    caps = {p.name: p.cap for p in REGISTRY[slug].params} if slug in REGISTRY else {}
    async with request.form() as form:                              # closes the uploaded files' temporary storage
        for k, v in form.items():
            if isinstance(v, str):
                out[k] = v
            elif isinstance(v, UploadFile) and v.filename:
                out[k] = Upload(v.filename, await v.read(caps.get(k, MAX_UPLOAD) + 1))
    return out


async def run_request(ctx, request: Request, slug: str, t: str | None, s: str | None,
                      raw: dict[str, Any]) -> Outcome:
    """Run command `slug`, a root one when `t` and `s` are None. A request that names a `ledger`, null included, is a
    gate card's and decides its `opening` in that ledger alone. Without one, `opening` is the command's argument."""
    cmd = REGISTRY.get(slug)
    if cmd is None or cmd.root != (t is None):
        raise HTTPException(404, f"unknown command {slug}")
    confirm = raw.pop("confirm", None)
    card = "ledger" in raw
    if card and "opening" in raw and type(raw["opening"]) is not int:
        return Outcome("opening: the ledger position of a gate opening, an integer", 400)
    if raw.get("ledger") is not None and type(raw["ledger"]) is not str:
        return Outcome("ledger: the id of the ledger a gate opening was read in, a string", 400)
    c = ctx.cmd_ctx(request, t, s)
    if card:
        c.opening, c.ledger = raw.pop("opening", None), raw.pop("ledger")
    return await asyncio.to_thread(run_command, c, slug, raw, None if confirm is None else str(confirm))


def where(r: Redirect | None) -> dict[str, Any] | None:
    if r is None:
        return None
    if r.engagement:
        t, s = r.engagement
        return {"engagement": {"type": t, "slug": s}, "tab": r.tab}
    return {"page": r.page}


def build(ctx) -> APIRouter:
    router = APIRouter()

    async def answer(request: Request, slug: str, t: str | None, s: str | None):
        raw = await read_input(request, slug)
        r = await run_request(ctx, request, slug, t, s, raw)
        if not r.ok:
            return respond({"ok": False, "error": ctx.worded(r)}, r.status)
        return respond({"ok": True, "message": r.message, "incomplete": r.incomplete, "redirect": where(r.redirect)})

    @router.post(ENGAGEMENT_COMMAND)
    async def engagement_command(request: Request, t: str, s: str, slug: str):
        return await answer(request, slug, t, s)

    @router.post(ROOT_COMMAND)
    async def root_command(request: Request, slug: str):
        return await answer(request, slug, None, None)

    return router
