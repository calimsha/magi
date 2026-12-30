"""The settings pages: an engagement's Settings tab with the raw editors of engagement.yaml and brief.md, and the
sections of harness.yaml with their saves. Every other change to an engagement's settings is a registry command.

Each write calls the function that holds its rules (`web/harness_settings.py`, `web/editors.py`), and the route adds the
audit note. A refused save answers 422 with its problems, 409 when the file changed since it was read, and 428 for a
deletion that was not confirmed."""
from __future__ import annotations

from collections.abc import Sequence
from typing import Any

from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import JSONResponse
from starlette.concurrency import run_in_threadpool

from magi.engagement.briefmarks import marked

from .. import audit as AU
from .. import editors as ED
from .. import harness_forms as H
from .. import harness_settings as HS
from ..tabs import TabView
from ..tabs import settings as settings_tab
from ..urls import API, EDITOR, HARNESS_RAW
from ..urls import API_ENGAGEMENT as ENG
from .encode import respond

EDITED = {"engagement": "engagement.yaml", "brief": "brief.md"}


async def body(request: Request) -> dict[str, Any]:
    try:
        data = await request.json()
    except ValueError:
        raise HTTPException(400, "a JSON object is expected") from None
    if not isinstance(data, dict):
        raise HTTPException(400, "a JSON object is expected")
    return data


def text_of(data: dict[str, Any], key: str) -> str:
    v = data.get(key)
    if not isinstance(v, str):
        raise HTTPException(400, f"{key}: text expected")
    return v


def values_of(data: dict[str, Any]) -> dict[str, Any]:
    """A form's `fields`, input name → value. An input is named by a key path, which never starts with `_`."""
    raw = data.get("fields", {})
    if not isinstance(raw, dict):
        raise HTTPException(400, "fields: an object of input name → value expected")
    if bad := next((k for k in raw if k.startswith("_")), None):
        raise HTTPException(400, f"fields: {bad} is not an input name")
    return raw


def key_path(raw: Any, key: str) -> tuple[str, ...]:
    """`raw` as a key path of harness.yaml, a list of names that is not empty."""
    if not isinstance(raw, list) or not raw or not all(isinstance(p, str) and p for p in raw):
        raise HTTPException(400, f"{key}: a key path (a list of names) is expected")
    return tuple(raw)


def reason(headline: str, problems: Sequence[str]) -> str:
    """A refusal's `error`: the headline, then a line per problem. The client's `ApiError` carries this text alone, not
    the list in `problems`."""
    return "\n".join([headline, *(" ".join(p.split()) for p in problems)])


def version_now(ctx) -> str:
    """The version of harness.yaml on disk now, which the next save must name."""
    return HS.file_version(HS.read_text(ctx.hpath))


def note_saved(request: Request, saved: HS.Saved) -> None:
    if saved.audit:
        AU.note(request, *saved.audit)


def refused(ctx, request: Request, saved: HS.Saved, error: str) -> JSONResponse:
    """The answer to a refused write: 409 when the file changed since it was read, else 422."""
    note_saved(request, saved)
    return respond({"ok": False, "error": HS.STALE if saved.stale else error, "problems": list(saved.problems),
                    "stale": saved.stale, "version": version_now(ctx)}, 409 if saved.stale else 422)


def unreadable(ctx, saved: HS.Saved, what: str) -> JSONResponse:
    return respond({"ok": False, "error": f"{what}: {saved.problems[0]}", "problems": list(saved.problems),
                    "stale": False, "version": version_now(ctx)}, 422)


def build(ctx) -> APIRouter:
    router = APIRouter()
    for routes in (section_routes, entry_routes, engagement_routes):
        routes(ctx, router)
    return router


def section_routes(ctx, router: APIRouter) -> None:
    @router.get(API + "/settings/{section}")
    def get_section(section: str):
        """A section of harness.yaml; those of the roles and the bindings ask Docker for the conform results."""
        return respond(HS.section_model(ctx, section))

    @router.post(HARNESS_RAW)
    async def post_raw(request: Request):
        """Replace the whole harness.yaml with `text`, comments included; a refused one writes nothing."""
        data = await body(request)
        saved = await run_in_threadpool(HS.replace_raw, ctx.hpath, text_of(data, "text"), text_of(data, "version"))
        if saved.status == HS.REFUSED:
            return refused(ctx, request, saved, reason("harness.yaml not saved", saved.problems))
        note_saved(request, saved)
        return respond({"ok": True, "message": "harness.yaml saved", "version": version_now(ctx)})

    @router.post(API + "/settings/{section}")
    async def post_section(request: Request, section: str):
        """Save the inputs in `fields` whose value differs from the file's, in one validated write; null removes the
        key. A name that is not an input of the section is a 400."""
        data = await body(request)
        saved = await run_in_threadpool(HS.save_section, ctx.hpath, section, values_of(data), text_of(data, "version"))
        if saved.status == HS.UNREADABLE:
            return unreadable(ctx, saved, "not saved")
        if saved.status == HS.REFUSED:
            return refused(
                ctx, request, saved,
                reason(f"{H.TITLES[section]} not saved: {len(saved.problems)} problem(s)", saved.problems))
        note_saved(request, saved)
        if saved.status == HS.UNCHANGED:
            return respond({"ok": True, "changed": False, "lines": [], "version": version_now(ctx),
                            "message": "nothing to save: no value differs from harness.yaml"})
        return respond({"ok": True, "changed": True, "lines": list(saved.lines), "version": version_now(ctx),
                        "message": HS.saved_message(saved.lines)})


def entry_routes(ctx, router: APIRouter) -> None:
    @router.post(API + "/settings/{section}/add")
    async def post_add(request: Request, section: str):
        """Add entry `name` to the collection at key path `in`; an input of `fields` is named by its path in the
        entry."""
        data = await body(request)
        path, name = key_path(data.get("in"), "in"), text_of(data, "name")
        saved = await run_in_threadpool(HS.add_entry, ctx.hpath, section, path, name, values_of(data),
                                        text_of(data, "version"))
        where = ".".join(path)
        if saved.status == HS.UNREADABLE:
            return unreadable(ctx, saved, "not added")
        if saved.status == HS.REFUSED:
            return refused(ctx, request, saved,
                           reason(f"{where}.{name.strip() or '<new>'} not saved: {len(saved.problems)} problem(s)",
                                  saved.problems))
        note_saved(request, saved)
        return respond({"ok": True, "message": f"added {where}.{name.strip()} — {HS.APPLIES}", "version": version_now(ctx)})

    @router.post(API + "/settings/{section}/delete")
    async def post_delete(request: Request, section: str):
        """Remove the collection entry at key path `path`. A binding that a role names, or a runner that a binding
        names, is refused with the schema's problem."""
        data = await body(request)
        path = key_path(data.get("path"), "path")
        confirm = data.get("confirm")
        if confirm is not None and not isinstance(confirm, str):
            raise HTTPException(400, "confirm: text expected")
        saved = await run_in_threadpool(HS.delete_entry, ctx.hpath, section, path, confirm,
                                        text_of(data, "version"))
        where = ".".join(path)
        if saved.status == HS.UNREADABLE:
            return unreadable(ctx, saved, "not deleted")
        if saved.status == HS.CONFIRM:
            return respond({"ok": False, "error": saved.problems[0], "problems": [], "stale": False,
                            "version": version_now(ctx)}, 428)
        if saved.status == HS.REFUSED:
            return refused(ctx, request, saved, reason(f"{where} not deleted", saved.problems))
        note_saved(request, saved)
        return respond({"ok": True, "message": f"deleted {where}", "version": version_now(ctx)})


def engagement_routes(ctx, router: APIRouter) -> None:
    @router.get(ENG + "/settings")
    def get_settings(t: str, s: str):
        """The whole Settings tab, from one read of the ledger; an archived engagement has none."""
        with ctx.reading(t, s) as st:
            return respond({"type": t, "slug": s, **settings_tab.page_model(TabView(ctx, t, s, ctx.eng_dir(t, s), st))})

    @router.get(ENG + "/settings/brief")
    def get_brief(t: str, s: str):
        """The brief sentence by sentence, each with where it went; an archived engagement has none."""
        with ctx.reading(t, s) as st:
            return respond(marked(ctx.eng_dir(t, s), ctx.effective(st).eng, st))

    @router.get(EDITOR)
    def get_editor(t: str, s: str, which: str):
        """The text of engagement.yaml or brief.md, as `which` (`engagement`, `brief`) names it."""
        return respond({"which": which, "text": ED.read_editor(ctx, t, s, which)})

    @router.post(EDITOR)
    async def post_editor(request: Request, t: str, s: str, which: str):
        """Save engagement.yaml, validated and recorded in the ledger, or brief.md, replaced whole. The first needs
        `base`, the text the editor read, and is a 409 when the file holds another by then."""
        data = await body(request)
        base = text_of(data, "base") if "base" in data else None
        res = await run_in_threadpool(ED.save_editor, ctx, t, s, which, text_of(data, "text"), base)
        if res.audit:
            AU.note(request, *res.audit)
        if res.problems:
            return respond({"ok": False, "problems": res.problems, "text": res.text,
                            "stale": res.stale, "error": reason(f"{EDITED[which]} not saved: {len(res.problems)} problem(s)", res.problems)}, 409 if res.stale else 422)
        return respond({"ok": True, "message": f"{EDITED[which]} saved" + (f": {'; '.join(res.deltas)}" if res.deltas else ""),
                        "deltas": res.deltas, "text": res.text})
