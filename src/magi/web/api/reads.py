"""The client's reads of the engagements (docs/architecture/web.md, The client and the API).

A read that serves an archived engagement asks for it with `archived=True`, and every other one answers a 404 for an
archive or offers it nothing. A model that declares what it reads is tagged (`revalidate`). The availability of the
commands is built on every request, since the pod's status has no version. A handler that reaches Docker or the host
agent is a plain function, which FastAPI runs in a worker thread."""
from __future__ import annotations

import contextlib
import functools
import hashlib
import logging
from collections.abc import Iterator
from pathlib import Path
from typing import Any

from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import Response

from magi.commands import REGISTRY, available_actions
from magi.commands import console as CON
from magi.commands.core import offered_at
from magi.config.schema import directs
from magi.coordinator.gates import awaited_of, operator_waits
from magi.engagement.layout import engagements, phase_shown
from magi.state import EventStore
from magi.state import findings as F
from magi.state import gates as GT
from magi.state import receipts as RC
from magi.state import requests as RQ
from magi.state import tracks as TR
from magi.state.db import LEDGER_FAILURES
from magi.state.runs import Runs, cost_basis
from magi.state.store import Glance
from magi.state.views import plan as PL

from ..engagements import archived_rows, index_model, ledger_error, next_command
from ..gates import pending_gates, yours
from ..tabs import RUN, Fragment, Reads, TabView, layout, sub_of
from ..tabs import activity as activity_tab
from ..tabs import console as console_tab
from ..tabs import findings as findings_tab
from ..tabs import intel as intel_tab
from ..tabs import planner as planner_tab
from ..tabs import settings as settings_tab
from ..tabs import targets as targets_tab
from ..urls import API
from ..urls import API_ENGAGEMENT as ENG
from ..viewmodels import pod_job
from .encode import respond
from .revalidate import answer

# tab → the builder of its model. The Settings tab has a route of its own (`api.settings`), and so do the rows of
# Targets, whose tab read gives the list of hosts.
BUILDERS = {"console": console_tab.build, "targets": targets_tab.build, "findings": findings_tab.build, "activity": activity_tab.build,
            "intel": intel_tab.build}
# tab → what its model is built from for a request, None where that has no version
READS = {"console": console_tab.reads, "targets": targets_tab.reads, "findings": findings_tab.reads, "activity": activity_tab.reads,
         "intel": intel_tab.reads}
FRAGMENTS = {**targets_tab.FRAGMENTS, **findings_tab.FRAGMENTS, **activity_tab.FRAGMENTS, **intel_tab.FRAGMENTS, **planner_tab.FRAGMENTS,
             **settings_tab.FRAGMENTS}
# the fragments an archived engagement answers
ARCHIVED_FRAGMENTS = frozenset({"counts", "host", "lead", "dead_end", "accesses", "foothold", "hops", "hop", "component", "account",
                                "notes", "events", "event", "exchange"})
# the commands the header offers (the primary action, the pod menu and the archive)
HEADER = ("start", "stop", "pod-up", "pod-down", "pod-remove", "archive")
# the planner's directives of which the plan says whether they take effect under the settings
PLAN_DIRECTIVES = ("lead", "rule", "rank", "order", "steer", "stage")
ON_PLAN = (*offered_at("order"), "order", "picture-reset")      # the commands the plan offers

log = logging.getLogger("magi.web")
_unread_logged: set[tuple[str, str, str]] = set()   # (directory, slug, error) logged already: the stream polls


def ledgers(root: Path) -> Iterator[tuple[str, str, Path, Glance | None]]:
    """Every engagement with a glance at its ledger, which reads no snapshot; None for a ledger that does not read,
    logged once per engagement and error."""
    for t, s, d in engagements(root):
        try:
            with EventStore(d, readonly=True) as st:
                seen = st.glance()
        except LEDGER_FAILURES as e:
            seen = None
            if (key := (t, s, ledger_error(e))) not in _unread_logged:
                _unread_logged.add(key)
                log.warning("ledger of %s/%s not read: %s", t, s, key[2])
        yield t, s, d, seen


def pending_of(seen: Glance) -> list[dict[str, Any]]:
    """The gates of a glance that no decision has settled, the operator's to decide or the gate policy's."""
    return [g for g in seen.gates if GT.is_pending(g)]


def _needs_you(v: TabView, out: dict[str, Any]) -> None:
    """The pending gates of the engagement `v` reads. `holds_run`: a live run waits for this one."""
    pending = pending_gates(v.st, v.state, operator_waits(v.d, v.ctx.cfg, v.st))
    held = ({GT.identity(g) for g in awaited_of(pending, v.co.get("wait_for_operator", True))} if v.co["alive"]
            else set())
    eng = {"type": v.t, "slug": v.s, **(v.st.pair._asdict() if v.st.pair else {"work": "?", "owner": "?"})}
    out["gates"] = [{**g, "engagement": eng, "holds_run": GT.identity(g) in held} for g in pending]


# an engagement's part of the inbox, asked for while it has a pending gate
NEEDS_YOU = Fragment(_needs_you, Reads(console_tab.WAITS, inputs={
    **console_tab.WAITS_INPUTS, RUN: lambda v: (v.co["alive"], v.co.get("wait_for_operator", True))}))


def inbox(ctx, request: Request) -> Response:
    """The Needs-you inbox: the pending gates of every engagement, and in `unreadable` those whose ledger does not read.
    Its version is made of the engagements with a pending gate and the errors, since the others give it nothing."""
    views: list[TabView] = []
    unreadable: list[dict[str, Any]] = []
    version = hashlib.blake2s(digest_size=12)

    def build() -> dict[str, list[dict[str, Any]]]:
        gates: list[dict[str, Any]] = []
        for v in views:
            out: dict[str, Any] = {}
            try:
                NEEDS_YOU.build(v, out)
            except LEDGER_FAILURES as e:
                unreadable.append({"type": v.t, "slug": v.s, "error": ledger_error(e)})
            gates += out.get("gates", ())
        return {"gates": gates, "unreadable": unreadable}

    with contextlib.ExitStack() as held:
        for t, s, d in engagements(ctx.root):
            try:
                with contextlib.ExitStack() as opened:
                    st = opened.enter_context(EventStore(d, readonly=True))
                    opened.enter_context(st.pinned())
                    if not pending_of(st.glance()):
                        continue
                    v = TabView(ctx, t, s, d, st)
                    part = NEEDS_YOU.version(v)
                    views.append(v)
                    held.push(opened.pop_all())
            except LEDGER_FAILURES as e:
                unreadable.append({"type": t, "slug": s, "error": (part := ledger_error(e))})
            version.update(repr((t, s, part)).encode())
        named = len(unreadable)
        out = answer(request, version.hexdigest(), build)
        if len(unreadable) > named:             # a read failed during the build, which the version does not say
            del out.headers["ETag"]
        return out


def spend_by_model(runs: Runs, cfg: dict) -> list[dict[str, Any]]:
    """The spend per binding and per role in it, the dearest binding first and those without a cost figure last.
    `served`: the models its calls say answered, where they are not the binding's."""
    served, roles = runs.served_models(), runs.usage_summary()
    bindings = cfg.get("bindings") or {}

    def entry(r: dict[str, Any]) -> dict[str, Any]:
        return {"calls": r["calls"], "cost": r["cost_usd"], "basis": cost_basis(r)}

    out = []
    for r in runs.usage_by_binding():
        name = r["binding"]
        model = (bindings.get(name) or {}).get("model")
        out.append({"binding": name, "model": model, "served": [m for m in served.get(name, []) if m != model],
                    **entry(r), "roles": [{"role": x["role"], **entry(x)} for x in roles if x["binding"] == name]})
    return sorted(out, key=lambda e: (e["cost"] is None, -(e["cost"] or 0.0)))


def status_model(ctx, t: str, s: str, st: EventStore, state: dict[str, Any]) -> dict[str, Any]:
    """The engagement's header, from the ledger `st` reads. `unapplied`: the requests not settled yet. `settings_at`:
    the ledger position of the newest settings or scope record a run took, 0 for none."""
    d = ctx.eng_dir(t, s)
    eff = ctx.effective(st)
    job = pod_job(ctx, d)           # first: it learns whether the host agent answers, which the pod commands read
    with ctx.listing(t, s, store=st, state=state) as c:
        acts, pod = ctx.records(c, slugs=HEADER), c.pod
    spend = st.runs.spend(eff.max_cost_usd)
    by_model = spend_by_model(st.runs, ctx.cfg)
    co = ctx.runs.status(d)
    gates = pending_gates(st, state, operator_waits(d, ctx.cfg, st))
    return {"mode": eff.mode, "co": co, "pod": pod, "job": job,
            "phase": phase_shown(co, state)[0],
            "primary": next_command(co["alive"], str(pod.get("status")), acts),
            "scope_in": [f"{e.kind}:{e.value}" for e in eff.eng.scope.in_],
            "scope_out": [f"{e.kind}:{e.value}" for e in eff.eng.scope.out],
            "gates": len(gates), "yours": len(yours(gates)), "unapplied": len(st.projected(RQ.REQUESTS).open()),
            "settings_at": RC.settings_applied(st.log),
            "cost": round(spend.spent, 2), "console": round(spend.console, 2), "ceiling": spend.ceiling, "no_cost_calls": spend.no_cost_calls,
            "by_model": by_model,
            "a": acts}


def plan_model(ctx, t: str, s: str, st: EventStore, row: str | None = None) -> dict[str, Any]:
    """The engagement's plan, or the facets of coverage row `row` alone. `directs`: which of PLAN_DIRECTIVES take
    effect. `awaiting`: the live run's rows that wait for the planner's reading. `starts`: the reason for each start."""
    state, mp = st.snapshot()
    if row is not None and TR.coverage_row(state, row) is None:
        raise HTTPException(404, f"{row} is not a coverage row")
    co = {} if ctx.archived(s) else ctx.runs.status(ctx.eng_dir(t, s))
    live = bool(co.get("alive"))
    return {**PL.plan(state, mp, row), "directs": {name: directs(ctx.cfg, name) for name in PLAN_DIRECTIVES},
            "awaiting": (co.get("awaiting") or []) if live else [], "starts": (co.get("starts") or {}) if live else {},
            "a": ctx.actions(t, s, slugs=ON_PLAN, pod=False, store=st, state=state)[0]}


def actions_model(ctx, t: str, s: str) -> dict[str, Any]:
    """Every command's availability in this engagement, and the console's built-ins. Blocking: it may ask Docker."""
    with ctx.listing(t, s) as c:
        return {"commands": available_actions(c),
                "console": [{"name": k, "summary": v} for k, v in CON.BUILTINS.items()]}


def candidates_model(ctx, t: str, s: str, slug: str, given: dict[str, str]) -> dict[str, Any]:
    """What the arguments of engagement command `slug` may name; a 404 for any other command."""
    cmd = REGISTRY.get(slug)
    if cmd is None or cmd.root:
        raise HTTPException(404, f"unknown command {slug}")
    with ctx.reading(t, s) as st, ctx.listing(t, s, pod=False, store=st, state=st.state) as c:
        return ctx.candidates(c, slug, given)


def tab_answer(ctx, request: Request, t: str, s: str, name: str, sub: str | None = None) -> Response:
    """Tab `name` of engagement `t/s`, built from one read of the ledger. `reads` holds the names on the change stream
    that make the client ask again, None for a tab that declares nothing."""
    _tabs, subtabs = layout(ctx.archived(s))
    sub = sub_of(name, sub, subtabs)
    out: dict[str, Any] = {"type": t, "slug": s, "tab": name, "sub": sub, "subs": subtabs.get(name, {}), "counts": {}}
    with ctx.reading(t, s, archived=True) as st:
        view = TabView(ctx, t, s, ctx.eng_dir(t, s, archived=True), st, sub, dict(request.query_params))

        def build() -> dict[str, Any]:
            tab.build(view, out)
            return out
        tab = Fragment(BUILDERS[name], READS[name](view))
        out["reads"] = tab.sources
        return answer(request, tab.version(view), build)


def fragment_answer(ctx, request: Request, t: str, s: str, name: str, seen: str | None = None) -> Response:
    """Fragment `name` of engagement `t/s`, built from one read of the ledger; a `204` when `seen`, the version the
    caller shows, is its version now."""
    fragment = FRAGMENTS.get(name)
    if fragment is None or (ctx.archived(s) and name not in ARCHIVED_FRAGMENTS):
        raise HTTPException(404, name)
    with ctx.reading(t, s, archived=True) as st:
        view = TabView(ctx, t, s, ctx.eng_dir(t, s, archived=True), st, q=dict(request.query_params))
        version = fragment.version(view)
        if version is not None and seen == version:
            return Response(status_code=204)

        def build() -> dict[str, Any]:
            out: dict[str, Any] = {"type": t, "slug": s, "name": name, "page": 1, "pages": 1, "total": 0,
                                   "version": version, "reads": fragment.sources}
            fragment.build(view, out)
            return out
        return answer(request, version, build)


def view_reads(ctx, router: APIRouter) -> None:
    @router.get(ENG + "/targets")
    def get_targets(request: Request, t: str, s: str):
        """The Targets list that `q`, `state` and `sort` of the query select; `group` and `page` ask for more lines of a
        group."""
        with ctx.reading(t, s) as st:
            return respond(targets_tab.list_model(ctx, t, s, st, ctx.eng_dir(t, s), dict(request.query_params)))

    @router.get(ENG + "/plan")
    def get_plan(t: str, s: str, row: str | None = None):
        with ctx.reading(t, s, archived=True) as st:
            return respond(plan_model(ctx, t, s, st, row))

    @router.get(ENG + "/coordinator")
    def coordinator(t: str, s: str):
        """The run's status and the tail of its stdout."""
        d = ctx.eng_dir(t, s)
        return respond({"co": ctx.runs.status(d), "out_tail": activity_tab.coordinator_out(d)})

    @router.get(ENG + "/file")
    def file(t: str, s: str, path: str, tail: int = 0):
        """A /workspace file from the pod: its first lines, or with `tail` its last."""
        return respond(activity_tab.file_model(ctx, t, s, path, bool(tail)))


def index_reads(ctx, router: APIRouter) -> None:
    @router.get(API + "/inbox")
    def get_inbox(request: Request):
        return inbox(ctx, request)

    @router.get(API + "/engagements")
    def get_engagements(request: Request):
        """The engagements that `q` of the query finds; `group` and `page` ask for more lines of a group."""
        return respond(index_model(ctx, dict(request.query_params)))

    @router.get(API + "/archive")
    def get_archive():
        return respond({"rows": archived_rows(ctx.root)})


def page_reads(ctx, router: APIRouter) -> None:
    @router.get(ENG)
    def get_engagement(t: str, s: str):
        """The page's frame: its tabs and sub-tabs and, unless it is archived, the header."""
        archived = ctx.archived(s)
        tabs, subtabs = layout(archived)
        with ctx.reading(t, s, archived=True) as st:
            state = st.state
            head = None if archived else status_model(ctx, t, s, st, state)
        return respond({"type": t, "slug": s, "work": state["engagement"]["work"], "owner": state["engagement"]["owner"],
                        "archived": archived, "tabs": tabs, "subtabs": subtabs, "status": head})

    @router.get(ENG + "/tabs/{name}")
    def get_tab(request: Request, t: str, s: str, name: str, sub: str | None = None):
        tabs, _subtabs = layout(ctx.archived(s))
        if name not in tabs or name not in BUILDERS:
            raise HTTPException(404, name)
        return tab_answer(ctx, request, t, s, name, sub)

    @router.get(ENG + "/frags/{name}")
    def get_fragment(request: Request, t: str, s: str, name: str, v: str | None = None):
        """Fragment `name`; 204 when `v` is its version now."""
        return fragment_answer(ctx, request, t, s, name, v)

    @router.get(ENG + "/actions")
    def get_actions(t: str, s: str):
        """Every command's availability; an archived engagement offers none."""
        return respond({"commands": [], "console": []} if ctx.archived(s) else actions_model(ctx, t, s))

    @router.get(ENG + "/actions/{slug}")
    def get_candidates(request: Request, t: str, s: str, slug: str):
        """What the arguments of command `slug` may name, the query holding those given so far; an archive gives
        none."""
        return respond({} if ctx.archived(s) else candidates_model(ctx, t, s, slug, dict(request.query_params)))


def detail_reads(ctx, router: APIRouter) -> None:
    @router.get(ENG + "/findings/{fid}")
    def get_finding(t: str, s: str, fid: str, request: Request):
        """One finding with its body, by its own id or that of an instance or entry point of it; `instances_page` and
        `instances_q` of the query page and filter its instances."""
        with ctx.reading(t, s, archived=True) as st:
            state = st.state
            f = findings_tab.holding(F.findings(state), fid, st.instances)
            if f is None:
                raise HTTPException(404, fid)
            return respond(findings_tab.finding_detail(
                ctx, st, t, s, ctx.eng_dir(t, s, archived=True), f, fid, st.instances, dict(request.query_params),
                actions=functools.partial(ctx.actions, t, s, store=st, state=state)))

    @router.get(ENG + "/docs/{name:path}")
    def get_doc(t: str, s: str, name: str, draft: int = 0):
        with ctx.reading(t, s, archived=True) as st:
            state = st.state
            work = state["engagement"]["work"]
            if not findings_tab.is_doc(work, name):
                raise HTTPException(404, name)
            d = ctx.eng_dir(t, s, archived=True)
            return respond(findings_tab.doc_detail(ctx, st, t, s, d, name, state=state, work=work, draft=bool(draft),
                                                   actions=functools.partial(ctx.actions, t, s, store=st, state=state)))

    @router.get(ENG + "/renders/{name}")
    def get_render(t: str, s: str, name: str):
        """The rendered version `name` of the report; a 404 for a name the listing does not hold."""
        out = findings_tab.render_view(ctx.eng_dir(t, s, archived=True), name)
        if out is None:
            raise HTTPException(404, name)
        return respond(out)

    @router.get(ENG + "/targets/{target:path}")
    def get_target(t: str, s: str, target: str):
        with ctx.reading(t, s) as st:
            out = targets_tab.detail(ctx, t, s, st, ctx.eng_dir(t, s), target)
        if out is None:
            raise HTTPException(404, f"{target} is not a target")
        return respond(out)


def build(ctx) -> APIRouter:
    router = APIRouter()
    for reads in (index_reads, page_reads, detail_reads, view_reads):
        reads(ctx, router)
    return router
