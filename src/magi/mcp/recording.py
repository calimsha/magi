"""How the records of a worker's tools reach the ledger (docs/architecture/worker-tools.md, Records).

`recorded` and `recorded_each` apply events only while the session is live. Afterwards they mark the budget as
progressed when the events added evidence the ledger lacked (`state.progress`), and tell the coordinator that a pass is
due when a map host was recorded: the pass places the names and addresses the map gained. The requests and the guards
apply their own events."""
from __future__ import annotations

import logging
import time
from collections.abc import Iterable, Mapping
from typing import Any

from magi.clock import parse_stamp
from magi.exec import gateway
from magi.exec import service as S
from magi.exec.service import CallStopped
from magi.redaction import looks_like_secret, redact_secret_text
from magi.state import Refused
from magi.state import access as AC
from magi.state import inventory as IV
from magi.state import models as M
from magi.state import pipeline_runs as RN
from magi.state import progress as PG
from magi.state import scanned as SC

log = logging.getLogger(__name__)

_JOURNAL_CHARS = 1500


def recorded(ctx, st, events: list[dict[str, Any]], *, actors_given: bool = False) -> list[str]:
    """The deltas of `events`, applied in one transaction for the session's actor (`actors_given`: each names its own):
    a refusal of any of them records none."""
    sections, keys, before = _evidence(st, events)
    ctx.live()                               # the read and the parse may outlast the call: a stopped session writes nothing
    deltas = (st.apply_many(events) if actors_given else
              st.apply_many(events, actor=ctx.actor, stamp=ctx.stamp)).deltas
    _noted(ctx, st, sections, keys, before, events)
    return deltas


def recorded_each(ctx, st, events: list[dict[str, Any]]) -> list[str | Refused]:
    """`events` applied in order, each admitted on its own: the delta of each, or its `Refused` where the store refuses
    it, while the others are recorded."""
    sections, keys, before = _evidence(st, events)
    out: list[str | Refused] = []
    try:
        ctx.live()
        try:
            out = list(st.apply_many(events, actor=ctx.actor, stamp=ctx.stamp).deltas)     # all admitted: one write
        except Refused:
            for ev in events:
                ctx.live()
                try:
                    out.append(st.apply(ev, actor=ctx.actor, stamp=ctx.stamp))
                except Refused as e:
                    out.append(e)
    finally:
        applied = [e for e, r in zip(events, out, strict=False) if not isinstance(r, Refused)]
        _noted(ctx, st, sections, keys, before, applied)
    return out


def of_run(events: list[dict[str, Any]], pipeline: str) -> list[dict[str, Any]]:
    """`events` with the mark of the run of `pipeline` that left them, on the kinds that take one (`state/scanned.py`).
    No tool of a session accepts the mark."""
    return [{**e, "run": pipeline} if e["kind"] in SC.KINDS else e for e in events]


def ran(ctx, pipeline: str, seed: str, status: M.PipelineRunStatus, *, subject: str = "", account: str = "",
        job: str | None = None, code: int | None = None, reason: str | None = None,
        share: int | None = None, table: str | None = None, path: str | None = None,
        held: list[str] | None = None, whole: bool | None = None, silent: Iterable[M.Silent] = ()) -> Refused | None:
    """Record a run of `pipeline` on `seed`: the store's refusal, None once recorded. `account`: a credential's
    reference; `table`: an artifact's hash; `share`: of the request rate; `silent`: hosts the result says nothing of."""
    unreached, broken = _unreached(ctx, job) if status == "ended" and job else ({}, "")
    if unreached or broken:
        cuts = (RN.refused([h for h in unreached if unreached[h] == why], why) for why in dict.fromkeys(unreached.values()))
        reason = "; ".join(filter(None, (broken, *cuts, reason)))[:300]
    if broken:              # a job the gateway did not carry to its end keeps no exit: it settles nothing
        code = None
    event = {"kind": "pipeline.run", "scope_item": ctx.scope_item, "pipeline": pipeline, "seed": seed, "subject": subject,
             "cred": account, "status": status, "job": job, "exit": code, "reason": reason,
             "share": share, "table": table, "path": path, "held": held, "whole": whole,
             "silent": [g.model_dump() for g in silent] or None, "unreached": [*unreached] or None}
    (got,) = recorded_each(ctx, ctx.store, [event])
    if isinstance(got, Refused):
        return got
    if unreached or broken:
        ctx.end_with(f"pipeline {pipeline} on {seed}: {reason}. What it did not find says nothing" + (", and it settles nothing" if broken else ""))
    return None


def _unreached(ctx, job: str) -> tuple[dict[str, str], str]:
    """(the hosts that the gateway refused while `job` ran, whichever job asked for them, and that a scope rule could
    admit or a VPN lead to, each with why; why the gateway did not carry the job to its end, or ""). A host whose name
    looks like a secret goes by its address."""
    st = ctx.store
    run = RN.job(st.state, job)
    if run is None or run.status != "started":
        return {}, ""
    began, recorded_at = st.runs.started_of(f"{S.JOBS_DIR}/{job}"), parse_stamp(st.log.recorded_at([run.seq])[0]["ts"])
    since = began / 1e9 if began is not None else recorded_at.timestamp() if recorded_at else 0.0
    span = gateway.during(st.dir, since, time.time(), enforce=gateway.refuses(ctx.exec.gateway, ctx.exec.enforce))
    hosts = {host: RN.UNREACHED[r.kind] for r in span.refused if r.kind in RN.UNREACHED
             for host in ([n for n in r.names if looks_like_secret(n) is None] if r.kind == "unlisted" else ()) or (r.dst,)}
    return hosts, RN.GONE if not span.whole else RN.CLOSED if any(r.kind == "closed" for r in span.refused) else ""


def journal(ctx, text: str, *, category: M.JournalCategory = "session") -> None:
    """Record an entry of the harness about the session's target, as the session's actor. A failure to write it is
    logged, not raised; only `CallStopped` is."""
    st = ctx.store
    try:
        if st.secret_gated():
            text = redact_secret_text(text)
        text = text if len(text) <= _JOURNAL_CHARS else text[:_JOURNAL_CHARS - 1] + "…"
        ctx.live()
        st.apply(M.Journal(category=category, scope_item=ctx.scope_item or None, text=text), actor=ctx.actor,
                 stamp=ctx.stamp)
    except CallStopped:
        raise
    except Refused as e:
        log.warning("journal entry refused: %s", e)
    except Exception:
        log.exception("journal entry of %s not written", ctx.actor)


def _evidence(st, events: list[dict[str, Any]]) -> tuple[frozenset[str], Mapping[str, list[str]], PG.Evidence | None]:
    """The sections the events can add evidence to, the inventory and map rows and the hosts of logins they name, and the
    evidence held there before they apply. Only those rows are read: an event changes no other, and a wide scope holds
    tens of thousands."""
    sections = frozenset(s for e in events for s in PG.sections_of(e["kind"]))
    keys = {IV.SECTION: [k[0] for e in events if e["kind"] == "inventory.upsert"
                         and (k := IV.keyed(str(e.get("asset") or "")))],
            "hosts": [str(e["host"]) for e in events if e["kind"] == "map.upsert_host" and e.get("host")],
            "components": [str(e["component"]) for e in events
                           if e["kind"] == "map.upsert_component" and e.get("component")],
            AC.ACCESS: [h for e in events for h in (
                (h for hosts in e["answers"].values() for h in hosts) if e["kind"] == "login.seen"
                else (w for t in e.get("valid_on") or () for w in str(t).split()[:1]) if e["kind"] == "cred.set" else ())]}
    return sections, keys, st.evidence(sections=sections, keys=keys) if sections else None


def _noted(ctx, st, sections: frozenset[str], keys: Mapping[str, list[str]], before: PG.Evidence | None,
           applied: list[dict[str, Any]]) -> None:
    if before is not None and PG.gained(before, st.evidence(sections=sections, keys=keys)):
        ctx.budget.mark_progress()
    if ctx.pass_due is not None and any(e["kind"] == "map.upsert_host" for e in applied):
        ctx.pass_due()
