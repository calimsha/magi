"""The Activity tab: the run's sessions and transcripts, the pod's jobs and files, the web history and the
ledger's raw events."""
from __future__ import annotations

import json
import logging
from pathlib import Path
from typing import Any

from magi.clock import utc_stamp
from magi.commands.paging import PAGE, page_asked, page_window, paginate, whole_number
from magi.engagement.layout import OUT_FILE
from magi.exec import gateway as G
from magi.exec import web_history as WH
from magi.exec.gateway_report import printable
from magi.exec.service import Withheld
from magi.state import EventStore
from magi.state.kinds import KINDS
from magi.state.metrics import tallied

from ..context import UNAVAILABLE
from ..pods import pod_jobs, pod_read, pod_tail
from ..viewmodels import pod_name, session_label
from . import Fragment, Reads, TabView
from .findings import pod_reason

log = logging.getLogger("magi.web")

EVENT_FILTERS = ("kind", "scope_item")
EVENTS_PAGE = 50
OUT_LINES = 40
FILE_LINES = 400
EXCHANGE_CHARS = 60_000   # the characters shown of each body of an exchange


def build(v: TabView, out: dict[str, Any]) -> None:
    if v.sub == "files":
        sel = v.q.get("id") or None
        out["sel"] = sel
        out["sel_tail"] = bool(sel) and not str(sel).endswith(".sh")
    elif v.sub == "events":
        out["kinds"] = v.st.log.kinds()
        out["filters"] = {k: v.q.get(k) or "" for k in EVENT_FILTERS}


# every event of the log, under the request's filters and before the position it asks
EVENTS = Reads(frozenset(KINDS), asked={"filters": lambda v: [v.q.get(k) or "" for k in (*EVENT_FILTERS, "before")]})


def reads(v: TabView) -> Reads | None:
    """None for the sub-tabs whose parts have no version: the run's log, the pod and the web history."""
    return EVENTS if v.sub == "events" else None


def coordinator_out(d: Path) -> str | None:
    """The last OUT_LINES lines of coordinator.out, the output of a run that the web or the registry started; None
    without one."""
    out = d / OUT_FILE
    return "\n".join(out.read_text(errors="replace").splitlines()[-OUT_LINES:]) if out.exists() else None


def _payload(e: dict[str, Any]) -> dict[str, Any]:
    return {k: x for k, x in e.items() if k not in ("seq", "ts", "kind", "actor")}


def _event_line(e: dict[str, Any]) -> dict[str, Any]:
    return {**{k: e.get(k) for k in ("seq", "ts", "kind", "actor", "scope_item")},
            "summary": ", ".join(f"{k}={str(x)[:40]}" for k, x in _payload(e).items() if k != "scope_item" and x not in (None, "", [], {}))[:120] or "-"}


def events(st: EventStore, kind: str | None, scope_item: str | None, before: int | None) -> tuple[list[dict[str, Any]], bool]:
    """(a page of the events before position `before` as lines, newest first; whether older ones match). `scope_item`
    can be any text: it keeps the events that hold it."""
    kinds, n = ((kind,) if kind else None), EVENTS_PAGE + 1
    rows = (st.log.events(kinds=kinds, limit=n, holding=scope_item, newest=True, before=before) if scope_item
            else st.log.newest(kinds, limit=n, before=before))
    return [_event_line(e) for e in rows[:EVENTS_PAGE]], len(rows) > EVENTS_PAGE


def _page(v: TabView) -> int:
    return page_asked(v.q.get("page"))


def frag_sessions(v: TabView, out: dict[str, Any]) -> None:
    out["metrics"] = tallied(v.st)
    out["rows"] = [{**r, "label": session_label(r.get("status"), v.co["alive"])} for r in v.st.runs.sessions()[-20:]]


def frag_transcripts(v: TabView, out: dict[str, Any]) -> None:
    total = v.st.runs.calls_count()
    page, pages = page_window(total, _page(v))
    out.update(rows=v.st.runs.calls(limit=PAGE, offset=(page - 1) * PAGE, newest_first=True), page=page,
               pages=pages, total=total)


def frag_coordinator(v: TabView, out: dict[str, Any]) -> None:
    out["co"] = v.co


def frag_jobs(v: TabView, out: dict[str, Any]) -> None:
    try:
        out.update(paginate(pod_jobs(pod_name(v.ctx.root, v.t, v.s), docker=v.ctx.docker, cfg=v.ctx.cfg), _page(v)))
    except Exception as e:
        log.warning("pod jobs unreadable for %s/%s", v.t, v.s, exc_info=True)
        out["rows"], out["error"] = [], f"pod unavailable: {str(e)[:120]}"


def _web_line(r: WH.Row) -> dict[str, Any]:
    x = r.line
    return {k: x[k] for k in ("id", "ms", "how", "method", "status", "type", "sent", "got", "verdict", "reason")} | {
        "at": utc_stamp(x["t"]), "address": printable([WH.address(x)]), "to": x["addr"],
        "jobs": [{"id": s.id, "command": printable([WH.command(s)])} for s in r.by]}


def frag_web(v: TabView, out: dict[str, Any]) -> None:
    """The pod's web history under `?host=` and `?q=`, older than the line `?before=`, with the lines outside the scope
    too: the operator sees all of it. `standing` is None while only the lines are kept, without the contents."""
    said = WH.standing(v.d)
    out.update(rows=[], more=False, recorded=G.recorded(v.d), back_to=None, error=None,
               standing=said and {"missed": said["missed"], **{k: utc_stamp(said[k]) for k in ("since", "first", "last")}})
    try:
        page = WH.page(v.st, WH.Filter.read(v.q.get("q") or "", v.q.get("host") or ""), before=v.q.get("before") or "")
    except WH.FilterError as e:
        out["error"] = str(e)
        return
    out.update(rows=[_web_line(r) for r in page.rows], more=page.more,
               back_to=None if page.back_to is None else utc_stamp(page.back_to))


def frag_exchange(v: TabView, out: dict[str, Any]) -> None:
    """The exchange `?id=` with its line. Where the text `?q=` stands past the shown part of the answer, that part
    starts at the line that holds it. `error`: why there is no exchange to show."""
    ident = v.q.get("id") or ""
    row = WH.line_of(v.st, ident)
    out.update(line=row and _web_line(row), asked=None, answer=None, ended=None, error=None)
    try:
        found = WH.opened(v.st, ident)
    except WH.Unread as e:
        out["error"] = str(e)
        return
    out["asked"] = WH.shown(found.asked, size=EXCHANGE_CHARS)._asdict()
    if found.answer is not None:
        out["answer"] = WH.shown(found.answer, size=EXCHANGE_CHARS, find=v.q.get("q") or "")._asdict()
        out["ended"] = utc_stamp(found.answer.t)


def frag_events(v: TabView, out: dict[str, Any]) -> None:
    out["rows"], out["more"] = events(v.st, v.q.get("kind"), v.q.get("scope_item"), whole_number(v.q.get("before")))


def frag_event(v: TabView, out: dict[str, Any]) -> None:
    """The event at position `?id=` whole, its payload as JSON; None for a position the log does not hold."""
    at = whole_number(v.q.get("id"))
    e = next(iter(v.st.log.recorded_at([at] if at else [])), None)
    out["event"] = e and {**_event_line(e), "payload": json.dumps(_payload(e), indent=1, ensure_ascii=False)}


FRAGMENTS: dict[str, Fragment] = {"sessions": Fragment(frag_sessions), "transcripts": Fragment(frag_transcripts),
                                  "coordinator": Fragment(frag_coordinator), "jobs": Fragment(frag_jobs), "web": Fragment(frag_web),
                                  "exchange": Fragment(frag_exchange),
                                  "events": Fragment(frag_events, EVENTS),
                                  "event": Fragment(frag_event, Reads(frozenset(KINDS), asked={"id": lambda v: v.q.get("id") or ""}))}


# ---------------------------------------------------------------- the Jobs & files reader

def file_model(ctx, t: str, s: str, path: str, tail: bool) -> dict[str, Any]:
    """A /workspace file of the pod: its first FILE_LINES lines, or with `tail` its last. A credential's file is never
    shown (`WebContext.withheld`, and the pod's provided directory): one fixed `error` answers. Blocking."""
    ctx.eng_dir(t, s)
    pod = pod_name(ctx.root, t, s)
    with ctx.reading(t, s) as st:              # one read of the ledger, released before the pod is read
        held = ctx.withheld(t, s, st)          # judged by device and inode, however `path` is spelled or linked
    base: dict[str, Any] = {"type": t, "slug": s, "path": path, "tail": tail}
    try:
        if tail:
            ft = pod_tail(pod, path, docker=ctx.docker, cfg=ctx.cfg, lines=FILE_LINES, exclude=held)
            text, first, last, total = ft.text, ft.first, ft.last, ft.total
        else:
            sl = pod_read(pod, path, docker=ctx.docker, cfg=ctx.cfg, limit=FILE_LINES, exclude=held)
            total = getattr(sl, "total_lines", None)
            text, first = str(sl), 1
            last = min(FILE_LINES, total) if total is not None else None
    except Withheld:
        return {**base, "text": None, "error": UNAVAILABLE, "first": None, "last": None, "total": None,
                "pod_down": None, "a": {}}
    except Exception as e:
        log.warning("pod file unreadable for %s/%s %s", t, s, path, exc_info=True)
        a, info = ctx.actions(t, s, slugs=("pod-up",))
        down = None if info.get("status") == "running" else pod_reason(info)
        return {**base, "text": None, "error": f"{down}: files are read through the pod" if down else str(e)[:400],
                "first": None, "last": None, "total": None, "pod_down": down, "a": a}
    return {**base, "text": text, "error": None, "first": first, "last": last, "total": total, "pod_down": None, "a": {}}
