"""What several pages show alike: the rows of the engagements and of the targets, an engagement's pod with the runs live
on it and its host-agent job, and the bindings' health and cool-downs."""
from __future__ import annotations

import contextlib
import logging
import time
from collections.abc import Callable, Mapping, Sequence
from pathlib import Path
from typing import Any

from magi.commands import pods as CP
from magi.commands.runs import RunManager
from magi.config.paths import host_path
from magi.coordinator.gates import operator_waits
from magi.engagement.layout import coordinator_live, eng_ref, engagements, read_heartbeat, worker_rows
from magi.engagement.loader import load_engagement
from magi.engagement.models import pod_container
from magi.engagement.settings import effective_in
from magi.pods.hostsafe import container_refused
from magi.pods.manager import PodManager
from magi.state import EventStore
from magi.state import facets as FC
from magi.state import findings as F
from magi.state import gates as GT
from magi.state import leases as LS
from magi.state import lifecycle as LC
from magi.state import picks as PK
from magi.state import rows as RW
from magi.state import steers as SD
from magi.state import tracks as T
from magi.state.attempts import effective_cap, used_by_row

from .gates import pending_gates, yours
from .pods import agent_call

log = logging.getLogger("magi.web")
# how long a finished host-agent pod job stays on the header and the pod card
POD_JOB_SHOWN_S = 600


def engagements_rows(root: Path, cfg: dict, docker: CP.Docker, status: Callable[[Path], dict[str, Any]]) -> list[dict]:
    """One row per engagement. `yours`: how many gates wait for an answer of the operator's; `error`: why its ledger or
    its run does not read, None when both do."""
    out = []
    for t, slug, d in engagements(root):
        row: dict[str, Any] = {"type": t, "slug": slug, "mode": "?", "work": "?", "owner": "?", "yours": 0, "co": "never run",
                               "co_alive": False, "pod": "?", "last_event": None, "findings": {}, "cost": None, "ceiling": None,
                               "error": None}
        try:
            eff = None
            with EventStore(d, readonly=True) as s:
                with contextlib.suppress(Exception):
                    eff = effective_in(s, cfg)
                st = s.state
                gates = pending_gates(s, st, operator_waits(d, cfg, s)) if GT.pending(st) else []
                last = s.log.newest(None, limit=1)
                spend = s.runs.spend(eff.max_cost_usd if eff else None)
            row.update(work=st["engagement"]["work"], owner=st["engagement"]["owner"], yours=len(yours(gates)),
                       last_event=last[0]["ts"] if last else None, findings=F.severity_tally(F.findings(st)),
                       cost=round(spend.spent, 2), ceiling=spend.ceiling)
            co = status(d)
            row.update(co=co.get("status", "?"), co_alive=co["alive"])
            if eff is not None:
                row["mode"] = eff.mode
                with contextlib.suppress(Exception):
                    row["pod"] = CP.pod_status(eff.eng, d, cfg, docker).get("status", "?")
        except Exception as e:  # noqa: BLE001
            row["error"] = str(e)
        out.append(row)
    return out


def pod_name(root: Path, t: str, s: str) -> str:
    try:
        return PodManager.container_for(load_engagement(root / t / s))
    except Exception:  # noqa: BLE001
        return pod_container(s)


def pod_owners(root: Path) -> dict[str, list[Path]]:
    """By pod container name, the engagements under the web root that use it: several where owners share a slug."""
    out: dict[str, list[Path]] = {}
    for t, s, d in engagements(root):
        out.setdefault(pod_name(root, t, s), []).append(d)
    return out


def pod_containers(root: Path) -> set[str]:
    """The pod containers of the engagements under the web root, less any name a pod may not have."""
    return {n for n in pod_owners(root) if container_refused(n) is None}


def live_pod_runs(root: Path, runs: RunManager, container: str) -> list[dict[str, Any]]:
    """The runs live on the engagements whose pod is `container`, for the warning before its terminal or desktop, asked
    anew on every call. Blocking. A container that no engagement uses, such as a runner's, has none."""
    owners = pod_owners(root).get(container, [])
    procs = runs.processes() if owners else []
    out: list[dict[str, Any]] = []
    for d in owners:
        hb = read_heartbeat(d)
        if coordinator_live(d, procs, heartbeat=hb):
            out.append({"ref": eng_ref(d), "status": hb.get("status") or "?",
                        "workers": [str(w) for w in hb.get("workers") or []]})
    return out


STALE = "no live coordinator — stale"


def session_label(status: str | None, alive: bool) -> tuple[str, bool]:
    """(a session row's status as shown, whether it is stale): a `working` session with no live coordinator has no
    process working on it."""
    s = status or "?"
    return (f"{s} ({STALE})", True) if s == "working" and not alive else (s, False)


def scouted(co: dict[str, Any]) -> set[str]:
    """The rows a scout of the live run `co` works."""
    return {w["target"] for w in worker_rows(co) if w["key"].startswith("scout:")}


def host_view(h: PK.Host) -> dict[str, Any]:
    """Picked host `h` as the pages show it. `met`: what its scout ended there beside the leads; `saw`: what was seen
    when a lead was recorded; `record`: the id of the record that says how it stands."""
    def shown(p: PK.Pick) -> dict[str, Any]:
        return {"id": p.id, "name": p.name, "title": p.title, "site": (p.lead or p.record).get("fix_site"),
                "saw": (p.lead.get("lead_by") or {}).get("saw"), "state": p.state, "why": p.why, "record": p.record.get("id")}
    return {"host": h.host, "si": h.si, "leads": [shown(p) for p in h.leads], "met": [shown(p) for p in h.met]}


def targets(st: dict, fresh: Mapping[str, int], resumes: Mapping[str, int], sessions: list[dict], co: dict[str, Any],
            *, kept_back: Mapping[str, str], leases: LS.Index | None = None, picked: Sequence[PK.Host] = ()) -> list[dict]:
    """One row per coverage row. A row with child rows lists them in `tracks` and shows their rollup as its own state,
    verdict and `held`. `fresh` and `resumes` count by row its fresh sessions and its resumes, `kept_back` is
    `supports.kept_back`."""
    handlers = {h["scope_item"]: h for h in st["handlers"]}
    ix = LS.index(st) if leases is None else leases
    gates = {si: g for g in GT.pending(st) for si in GT.rows_of(g)}
    waiting = LS.standing_waits(st, kept_back, ix=ix)
    marked = {m["scope_item"]: m["stuck"] for m in st.get("target_memory") or () if m.get("stuck")}
    tries = used_by_row(st)
    latest_session: dict[str, dict] = {}
    for srow in sessions:
        if srow.get("scope_item"):
            latest_session[srow["scope_item"]] = srow
    delivered = SD.marks(st)
    alive = co["alive"]
    live: dict[str, list[dict]] = {}
    for w in worker_rows(co):
        live.setdefault(w["target"], []).append(w)
    vhosts = RW.vhosts_by_row(st)
    of, boxes = T.parts(st), T.containers(st)
    picks = {h.si: host_view(h) | {"scout": None} for h in picked}
    for srow in sessions:
        if srow["role"] == "scout" and srow.get("scope_item") in picks:
            picks[srow["scope_item"]]["scout"] = {"binding": srow["binding"], "said": session_label(srow["status"], alive)[0]}
    out = []
    for r in st["coverage"]:
        si = r["scope_item"]
        rows = of.get(si) or [r]
        ru = T.rollup(st, rows) if si in of else None
        base = {k: v for k, v in r.items() if k != "facets"}          # a row's facets are read by `views.plan`
        cov = {**base, "state": ru["state"], "verdict": ru["verdict"]} if ru else base
        sess = latest_session.get(si)
        label, stale = session_label(sess.get("status"), alive) if sess else (None, False)
        hold = None if si in boxes else LC.row_held(st, r)      # a container has none: each held child has its own
        out.append({"si": si, "name": FC.row_name(st, r), "cov": cov, "hold": hold,
                    "held": ru["held"] if ru else hold is not None, "marked": None if LC.done(r) else marked.get(si),
                    "attempts": tries.get(si, 0), "cap": effective_cap(st, r),
                    "prioritised": any(LC.prioritised(k) for k in rows),
                    "fcap": st["control"]["per_facet_attempt_cap"], "handler": handlers.get(si),
                    "spawns": fresh.get(si, 0), "resumes": resumes.get(si, 0),
                    "gate": hold or gates.get(si), "session": sess, "session_label": label,
                    "waits": LS.wait_line(st, si, waiting[si], ix=ix) if si in waiting else None,
                    "session_stale": stale, "workers": live.get(si, []), "vhosts": vhosts.get(si, []),
                    "steers": [steer_line(x, st, delivered, si, [k["scope_item"] for k in rows] if si in boxes else ())
                               for x in [x for x in st.get("steers", [])
                                         if x["scope_item"] in (si, "*", r.get("parent"))][-3:]],
                    "track": r.get("track") if T.is_track(r) else None,
                    "parent": r.get("parent") if T.is_track(r) else None, "rollup": ru, "tracks": [], "pick": picks.get(si)})
    by_si = {x["si"]: x for x in out}
    for x in out:
        if x["parent"] in by_si:
            by_si[x["parent"]]["tracks"].append(x)
    for x in out:
        x["tracks_live"] = sum(1 for k in x["tracks"] if k["workers"])
    return out


TARGET_SORTS = {"": "ledger order", "target": "target", "state": "state", "attempts": "attempts (most first)"}


def filter_targets(rows: list[dict], hit: Callable[[dict], bool], sort: str = "") -> list[dict]:
    """The top-level target rows that `hit` shows, by TARGET_SORTS key `sort`. One with children is shown when any of
    them matches, as a copy whose `shown` lists the matching children, or all when only the parent matches."""
    def ordered(xs: list[dict]) -> list[dict]:
        if sort == "target":
            xs.sort(key=lambda x: x["si"])
        elif sort == "state":
            xs.sort(key=lambda x: x["status"])
        elif sort == "attempts":
            xs.sort(key=lambda x: -x["attempts"])
        return xs

    out = []
    for x in rows:
        if T.is_track(x) and not x.get("pick"):         # a child shows under its parent; a picked host's row has none
            continue
        tracks = x.get("tracks") or []
        if not tracks:
            if hit(x):
                out.append(x)
            continue
        matched = [k for k in tracks if hit(k)]
        if matched or hit(x):
            out.append({**x, "shown": ordered(matched or list(tracks))})
    return ordered(out)


def steer_line(x: dict, st: Mapping, delivered: Mapping[str, SD.Told], si: str, children: Sequence[str] = ()) -> str:
    """One steer as a line on row `si`'s card, with where it stands for the row's sessions (`delivered`: how far each
    row was told). A container runs no handler: its `children` read the steer, and the line counts those it reached."""
    who = "" if x["actor"] == "operator" else f" ({x['actor']})"
    stands = [SD.standing(st, x, delivered.get(t, SD.Told()), SD.in_course(st, t) or None) for t in children or (si,)]
    reached = stands.count(SD.DELIVERED)
    state = f"delivered to {reached} of its {len(children)} rows" if children and reached else (
        stands[0] if len(set(stands)) == 1 else SD.WAITING)
    return f"[{x['ts']}] steer {x['scope_item']}: {x['text']}{who} — {state}"


def pod_job(ctx, d: Path) -> dict[str, Any] | None:
    """This engagement's newest host-agent pod job, while it runs and for POD_JOB_SHOWN_S after. The call also refreshes
    the agent's reachability, which the pod commands' availability reads: callers ask for the job first."""
    try:
        if not getattr(ctx.agent(), "token", True):
            return None
        hd = host_path(d)
        job = next((j for j in agent_call(ctx.agent, lambda a: a.jobs())
                    if " pod " in j.get("cmd", "") and hd in j.get("cmd", "").split()), None)
    except Exception:
        log.info("host agent jobs unavailable", exc_info=True)
        return None
    if job is None:
        return None
    now = time.time()
    if not job.get("running") and now - float(job.get("ended") or 0) > POD_JOB_SHOWN_S:
        return None
    return {**job, "action": "up" if " pod up " in f"{job['cmd']} " else "remove",
            "age_s": int(now - float(job.get("started") or now))}


def binding_conform(cfg: dict, client) -> list[dict]:
    """Every binding of `cfg`, by name, with its health (`conform`, a key of `health.HELP`) and why it failed or could
    not be read. With no `client` nothing is read."""
    from magi.runtime import health
    results = health.read_runners(client, cfg)
    return [{"name": n, "runner": health.runner_of(cfg, n), "model": b.get("model"),
             "conform": health.health_of(results, n),
             "why": results.why.get(n) or results.unreadable.get(health.runner_of(cfg, n) or "", "")}
            for n, b in sorted((cfg.get("bindings") or {}).items())]


def provider_cooling(cfg: dict, client) -> list[dict]:
    """The cool-downs in force, by key; `model` is empty for one that covers its whole provider. With no `client`
    nothing is read."""
    from magi.clock import utc_stamp
    from magi.runtime import health
    return [{"key": c.key, "provider": c.provider, "model": c.model, "cause": c.cause, "until": utc_stamp(c.until),
             "since": c.since, "note": c.note, "bindings": sorted(health.cooled_bindings(cfg, c))}
            for c in health.read_runners(client, cfg).active(time.time())]
