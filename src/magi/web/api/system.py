"""The reads of the System page, the audit trail and the form of a new engagement. Nothing here writes: what the pages
do is posted as a registry command. The handlers are plain functions, so FastAPI runs them in worker threads, where
Docker and the host agent may block."""
from __future__ import annotations

import dataclasses
from typing import Any

from fastapi import APIRouter, Query, Request

from ..audit import audit_view
from ..engagements import creation_model, scope_preview
from ..ops import HostReads
from ..urls import API
from ..viewmodels import engagements_rows
from .encode import respond

SYSTEM = API + "/system"
MAX_SCOPE_LINES = 500           # the scope lines a preview reads at most


def conform_json(view: dict[str, Any]) -> dict[str, Any]:
    job = view["cjob"]
    return {"job": None if job is None else {**dataclasses.asdict(job), "running": job.running, "elapsed": job.elapsed()},
            "tail": view["ctail"], "running": view["conform_running"]}


def build(ctx) -> APIRouter:
    router = APIRouter()
    system_reads(HostReads(ctx), router)
    audit_and_creation_reads(ctx, router)
    return router


def system_reads(ops: HostReads, router: APIRouter) -> None:
    @router.get(SYSTEM)
    def get_system():
        """The live runs, and the availability of every host command beside them."""
        return respond(ops.system_model())

    @router.get(SYSTEM + "/actions/{slug}")
    def get_candidates(request: Request, slug: str):
        """What each argument of host command `slug` may name, given those the query holds."""
        return respond(ops.candidates(slug, dict(request.query_params)))

    @router.get(SYSTEM + "/runners")
    def get_runners():
        return respond(ops.runners_model())

    @router.get(SYSTEM + "/conform")
    def get_conform():
        return respond(conform_json(ops.conform_view()))

    @router.get(SYSTEM + "/prune")
    def get_prune():
        return respond(ops.prune_model())

    @router.get(SYSTEM + "/compose")
    def get_compose():
        return respond(ops.compose_model())

    @router.get(SYSTEM + "/agent")
    def get_agent():
        return respond(ops.agent_model())

    @router.get(SYSTEM + "/agent/jobs")
    def get_agent_jobs():
        return respond(ops.agent_jobs_model())


def audit_and_creation_reads(ctx, router: APIRouter) -> None:
    @router.get(API + "/audit")
    def get_audit(engagement: str = "", action: str = "", outcome: str = "", page: str = ""):
        """A page of the audit trail; an archive's name as `engagement` reads that archive's own."""
        view = audit_view(ctx, engagement, action, outcome, page)
        p = view["p"]
        return respond({"rows": p.rows, "total": p.total, "page": p.page, "pages": p.pages, "size": p.per_page,
                        "engagements": p.engagements, "actions": view["actions"], "truncated": p.truncated, "filters": view["f"],
                        "filtered": view["filtered"], "outcomes": view["outcomes"], "no_engagement": view["no_eng"],
                        "file": view["file"], "archives": view["archives"]})

    @router.get(API + "/create")
    def get_create():
        """What the form of a new engagement offers; the command `new` creates it."""
        return respond(creation_model(engagements_rows(ctx.root, ctx.cfg, ctx.docker, ctx.runs.status)))

    @router.get(API + "/create/scope")
    def get_scope(work: str = "", line: list[str] = Query([])):
        """How each scope `line` reads for the kind of work `work`, as `new` would read it."""
        return respond({"entries": scope_preview(work, [x for x in line if x.strip()][:MAX_SCOPE_LINES])})
