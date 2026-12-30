"""What the System page reads. What it does is a host command (`commands/host.py`) over the same stack and conform job,
so a guard the page shows is the one that refuses. The reads block: they ask Docker, the host agent or a package
registry."""
from __future__ import annotations

import logging
from typing import Any

from fastapi import HTTPException

from magi.commands import REGISTRY
from magi.runtime import health as BH
from magi.runtime import maintenance as M
from magi.runtime import updates as U

from . import viewmodels as VM

log = logging.getLogger("magi.web")

HOST_COMMANDS = tuple(slug for slug, cmd in REGISTRY.items() if cmd.host)
ERROR_CHARS = 160      # characters of a failed read's own error a model keeps


def runner_groups(rows: list[dict], auth: dict, guard: M.Guard, order: list[str]) -> list[dict]:
    """The version rows, one per component, grouped by runner in the order of harness.yaml, each runner with the live
    work that refuses its update, restart or stop."""
    out: dict[str, dict] = {}
    for r in rows:
        g = out.setdefault(r["runner"], {
            "runner": r["runner"], "container": r.get("container"), "status": r.get("status") or "unknown",
            "auth": (auth.get(r["runner"]) or {}).get("auth"), "conform": r.get("conform"),
            "guard": guard.lines([r["runner"]]), "components": []})
        g["components"].append({"key": r.get("component") or r["runner"], "title": r.get("title") or "CLI",
                                "installed": r.get("installed"), "pinned": r.get("pinned"), "latest": r.get("latest"),
                                "outdated": r.get("outdated"), "error": r.get("error"), "missing": r.get("missing")})
    rank = {n: i for i, n in enumerate(order)}
    return sorted(out.values(), key=lambda g: rank.get(g["runner"], len(rank)))


class HostReads:
    """The System page's reads over one web context."""

    def __init__(self, ctx):
        self.ctx, self.stack = ctx, ctx.stack

    def runner_cfgs(self) -> dict[str, dict]:
        return (self.ctx.cfg.get("runtime") or {}).get("runners") or {}

    def system_model(self) -> dict[str, Any]:
        """The live runs and the availability of each host command, from one read of the runs."""
        guard, c = self.stack.guard(), self.ctx.cmd_ctx(None, None, None, readonly=True)
        c.live_work = guard.lines()
        return {"live": guard.coordinators, "a": self.ctx.records(c, slugs=HOST_COMMANDS)}

    def candidates(self, slug: str, given: dict[str, str]) -> dict[str, Any]:
        if slug not in HOST_COMMANDS:
            raise HTTPException(404, f"unknown command {slug}")
        return self.ctx.candidates(self.ctx.cmd_ctx(None, None, None, readonly=True), slug, given)

    def runners_model(self) -> dict[str, Any]:
        """The runners with the live work that guards each, the conform results and the cool-downs in force. When Docker
        or a registry cannot be read, `error` says why and the runners stand as harness.yaml names them."""
        hcfg = self.ctx.cfg
        rows: list[dict] = []
        auth: dict = {}
        bindings: list[dict] = []
        cooling: list[dict] = []
        guard = M.Guard([])
        error = None
        try:
            client = self.ctx.docker()
            rows = U.as_dicts(U.versions(client, hcfg, check_latest=True))
            from magi.runtime.worker_run import Runtime
            auth = Runtime(self.ctx.hpath, client=client).check_runners()
            bindings = VM.binding_conform(hcfg, client)
            cooling = VM.provider_cooling(hcfg, client)
            guard = self.stack.guard(hcfg, list(self.runner_cfgs()))
        except Exception as e:
            log.warning("runner versions unavailable", exc_info=True)
            error = str(e)[:ERROR_CHARS]
            rows = [{"runner": n, "container": r.get("container"), "status": "unknown", "installed": None,
                     "pinned": r.get("cli_version"), "latest": None, "outdated": None}
                    for n, r in self.runner_cfgs().items()]
            bindings = VM.binding_conform(hcfg, None)
            guard = self.stack.guard()
        runners = runner_groups(rows, auth, guard, list(self.runner_cfgs()))
        outdated = [{**c, "runner": g["runner"]} for g in runners if g["status"] == "running" for c in g["components"]
                    if c["outdated"]]
        return {"runners": runners, "outdated": outdated, "bindings": bindings, "cooling": cooling,
                "guard": guard.lines(), "live": guard.coordinators, "sessions": guard.sessions, "error": error,
                "conform_help": BH.HELP}

    def conform_view(self) -> dict[str, Any]:
        job, tail = self.ctx.conform.view()
        return {"cjob": job, "ctail": tail, "conform_running": bool(job and job.running)}

    def prune_model(self) -> dict[str, Any]:
        """What a prune would delete per runner; nothing is deleted. `live` are the runs that refuse it, `skipped` the
        engagements whose ledger is too old to read."""
        from magi.runtime import prune as PR
        try:
            p = PR.plan(self.ctx.docker(), self.ctx.cfg, self.ctx.root, container=self.stack.container)
            rows: list[dict[str, Any]] = [r.counts() for r in p.runners]
            live, skipped = p.live, p.skipped
        except Exception as e:
            log.warning("prune preview failed", exc_info=True)
            rows, live = [{"runner": n, "error": str(e)[:120]} for n in self.runner_cfgs()], self.stack.live()
            skipped = []
        totals = [r["total"] for r in rows if not r.get("error")]
        total = {"count": sum(int(t["count"]) for t in totals), "bytes": sum(int(t["bytes"]) for t in totals),
                 "runners": sum(1 for t in totals if t["count"])}
        return {"rows": rows, "live": live, "skipped": skipped, "total": total}

    def compose_model(self) -> dict[str, Any]:
        """The compose services, from the host agent: magi-web's Docker proxy refuses to list containers."""
        services: list[dict] = []
        error = None
        try:
            services = sorted(self.ctx.agent().compose_ps(), key=lambda x: x["service"])
        except Exception as e:
            log.warning("compose services unavailable", exc_info=True)
            error = str(e)[:ERROR_CHARS]
        return {"services": services, "error": error}

    def agent_model(self) -> dict[str, Any]:
        """The host agent's health, or why it does not answer, and the Exegol wrapper's installed and latest
        versions."""
        health = self.ctx.agent().health()
        return {"agent": {k: health[k] for k in ("ok", "compose", "wrapper", "error") if k in health},
                "wrapper": M.wrapper_versions(health)}

    def agent_jobs_model(self) -> dict[str, Any]:
        """The host agent's newest jobs, or why they cannot be listed."""
        try:
            return {"jobs": self.ctx.agent().jobs(), "error": None}
        except Exception as e:  # noqa: BLE001
            return {"jobs": [], "error": str(e)[:ERROR_CHARS]}
