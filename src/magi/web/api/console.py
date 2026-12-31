"""The routes of the Planner tab, and the entries to a pod's terminal and desktop (docs/architecture/web.md, The
planner's thread and Manual entry). Each route calls the function that holds its checks, in `web/assistant.py`,
`web/console.py` or `web/terminal_routes.py`, and decides nothing itself."""
from __future__ import annotations

import json
from collections.abc import AsyncIterator, Callable
from typing import Any

from fastapi import APIRouter, Query, Request
from starlette.concurrency import run_in_threadpool

from magi.coordinator import turns as TU
from magi.engagement import threads as TH

from .. import assistant as WA
from ..console import run_typed
from ..logview import event_stream
from ..terminal_routes import desktop_model, desktop_redirects, pod_target, stack_target, terminal_model
from ..urls import API, engagement_ws, terminal_ws
from ..urls import API_ENGAGEMENT as ENG
from .commands import read_input, where
from .encode import plain, respond
from .revalidate import answer

# what each event of a record's stream carries as its JSON data
EVENT: dict[str, Callable[[Any], Any]] = {
    "text": lambda text: {"text": text},             # the text so far, in place of what was sent
    "tool": lambda chip: chip,                       # {label}: a tool the turn used
    "parts": lambda parts: {"parts": parts},         # a turn that took messages on its way, cut at each, in place of what was sent
    "proposal": WA.proposal_model,                   # a card the turn proposes
    "directive": WA.directive_model,                 # a directive a planner's turn named
    "done": WA.message_model,                        # the finished record (`html` is its text as sanitised markdown)
    "error": lambda why: {"error": why},             # the record is gone
}


def event(kind: str, data: Any) -> str:
    return f"event: {kind}\ndata: {json.dumps(plain(EVENT[kind](data)), ensure_ascii=False)}\n\n"


def build(ctx) -> APIRouter:
    router = APIRouter()
    thread_routes(ctx, router)
    line_routes(ctx, router)
    pod_entry_routes(ctx, router)
    return router


def thread_routes(ctx, router: APIRouter) -> None:
    @router.get(ENG + "/threads/{tid}")
    def thread(request: Request, t: str, s: str, tid: str, before: str = "", limit: int = Query(0, ge=0)):
        """The thread as lines, oldest first: its newest, or with a record `before` the `limit` lines before it and all
        from it on. A 404 for any `tid` but the planner's."""
        model: dict[str, Any] = {}

        def build() -> dict[str, Any]:
            model.update(WA.thread_model(ctx, t, s, tid, before, limit))
            return model
        out = answer(request, WA.thread_version(ctx, t, s, tid), build)
        if model.pop("running", False):     # an approval's process can die without a write; the next read ends its card
            del out.headers["ETag"]
        return out

    @router.post(ENG + "/threads/{tid}/messages")
    async def message(request: Request, t: str, s: str, tid: str):
        """Send the planner the operator's `text`. A refused message is not recorded: 400 for an empty one, 409 when the
        planner can take none."""
        got = await WA.send_message(ctx, t, s, tid, str((await read_input(request)).get("text") or ""))
        if isinstance(got, str):
            return respond({"ok": False, "error": got}, 400 if got == TU.EMPTY else 409)
        return respond({"ok": True, "by": got.by, "messages": [WA.message_model(r) for r in got.records]})

    @router.post(ENG + "/threads/" + TH.PLANNER + "/answer")
    async def answer_waiting(t: str, s: str):
        """Have the messages no turn has taken answered, and wait a while for the turn that takes them. An answer
        without a record or a reason means the page asks again; 409 says why no turn can start."""
        got = await WA.answer_waiting(ctx, t, s)
        if isinstance(got, str):
            return respond({"ok": False, "error": got}, 409)
        return respond({"ok": True, "by": got.by, "messages": [WA.message_model(r) for r in got.records]})

    @router.get(ENG + "/threads/{tid}/stream")
    async def stream(t: str, s: str, tid: str, m: str = ""):
        """Server-sent events (`EVENT`) of record `m`, a planner's turn, replayed from its start on every connection.
        The stream ends with `done`, or with `error` when the record is gone."""
        d = await run_in_threadpool(WA.thread_dir, ctx, t, s, tid)
        events = await WA.follow_message(d, tid, m)

        async def gen() -> AsyncIterator[str]:
            async for ev in events:
                if ev is None:
                    yield ": keepalive\n\n"
                elif ev[0] != "directive" or not ev[1].get("trial") or not WA.directing(ctx):
                    yield event(*ev)
        return event_stream(gen())

    @router.get(ENG + "/threads/{tid}/{mid}")
    def record(t: str, s: str, tid: str, mid: str):
        """One record whole, a command's with its result; a 404 when the thread holds none."""
        return respond(WA.record_model(ctx, t, s, tid, mid))


def line_routes(ctx, router: APIRouter) -> None:
    @router.post(ENG + "/threads/{tid}/proposals/{pid}/approve")
    async def approve(request: Request, t: str, s: str, tid: str, pid: str):
        """Approve the card. Only its identity and the confirmation are sent, never its arguments. `claimed` is false
        for a card that was not open: nothing ran, and it comes back as it stands with its notice."""
        confirm = str((await read_input(request)).get("confirm") or "") or None
        r = await WA.approve_card(ctx, request, t, s, tid, pid, confirm)
        return respond({"proposal": WA.proposal_model(r.card), "messages": [WA.message_model(m) for m in r.posted],
                        "claimed": r.claimed})

    @router.post(ENG + "/threads/{tid}/proposals/{pid}/dismiss")
    def dismiss(t: str, s: str, tid: str, pid: str):
        """Dismiss the card; one that was not open comes back as it stands, with its notice."""
        return respond({"proposal": WA.proposal_model(WA.dismiss_card(WA.thread_dir(ctx, t, s, tid), tid, pid))})

    @router.get(ENG + "/mentions")
    def mentions(t: str, s: str, q: str = ""):
        """The targets and findings a message may `@`-mention whose value or label holds `q`."""
        return respond({"mentions": WA.mention_model(ctx, t, s, q)})

    @router.post(ENG + "/console")
    async def typed(request: Request, t: str, s: str):
        """Run the typed `/`-line `text`; plain text is a 400. The line and its outcome are recorded in the `thread`
        named, unless the command moved the engagement, and one with a secret argument by its name alone."""
        raw = await read_input(request)
        r = await run_typed(ctx, request, t, s, str(raw.get("text") or ""), str(raw.get("thread") or ""))
        return respond({"ok": r.ok, "message": r.message, "messages": [WA.message_model(m) for m in r.recs],
                        "redirect": where(r.redirect)})


def pod_entry_routes(ctx, router: APIRouter) -> None:
    @router.get(ENG + "/terminal")
    def terminal(t: str, s: str):
        """The entry to the terminal of the engagement's pod, with the live runs to warn of."""
        return respond(terminal_model(ctx, pod_target(ctx, t, s), engagement_ws(t, s, "terminal")))

    @router.get(API + "/term/{container}")
    def stack_terminal(container: str):
        """The entry to the terminal of a runner or of an engagement's pod, named by its container."""
        return respond(terminal_model(ctx, stack_target(ctx, container), terminal_ws(container)))

    @router.get(ENG + "/desktop")
    def desktop(t: str, s: str):
        """The way into the pod's desktop, with the live runs to warn of. With `redirect` the client goes on at once."""
        entry = desktop_model(ctx, t, s)
        return respond({**entry, "redirect": desktop_redirects(entry)})
