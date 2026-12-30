"""The artifact folds (ADR-0033). `artifact.recorded` keeps one row per content hash of a bulk output whose
file stays in the engagement directory. A replay never needs the file: the observations its rules selected are
events of their own, each with a pointer into it that no worker sets.

Recording a hash again changes nothing, unless a newer version of the selection rules was run over the kept
file: the row then takes that version, its counts and the covers it adds, and keeps its first name and source.

`endpoints.read` replaces whole what the last reading of one source gave, the tables of known endpoints. A
table given again as it was keeps the position it was first listed at (`since`)."""
from __future__ import annotations

from .. import artifacts as SA
from .. import models as M
from .. import tracks as TR
from ..refusal import Refused
from ..rows import find, find_or_add
from .registry import Worker, admit, fold, key, worker_kind


def _own_host(st, mp, ev: M.EndpointsRead, worker: Worker) -> None:
    host = TR.host_of(worker.target)
    if not ev.source.startswith(f"served {host} ") or any(t.host != TR.hostkey(host) for t in ev.tables):
        raise Refused(f"endpoints.read: a session on {worker.target} records what a run of its host was served, of that host")


worker_kind("artifact.recorded", target="scope_item", helpers=M.HELPER_ROLES)
worker_kind("endpoints.read", target=None, helpers=("scout",), check=_own_host)


def pointer_refusal(st: dict, pointer: M.ArtifactPointer | None) -> str | None:
    """Why `pointer` may not be recorded, None when it may: it has to name an artifact the ledger holds."""
    if pointer is not None and find(st.get("artifacts", []), "hash", pointer.artifact) is None:
        return f"pointer names artifact {pointer.artifact[:12]}…, which the ledger does not hold"
    return None


@admit("artifact.recorded")
def _artifact_admit(st, mp, ev: M.ArtifactRecorded) -> None:
    held = find(st.get("artifacts", []), "hash", ev.hash)
    if held is not None and held["kind"] != ev.artifact_kind:
        raise Refused(f"artifact {ev.hash[:12]}… is held as {held['kind']}, not {ev.artifact_kind}")


@fold("artifact.recorded", artifacts=key("hash"))
def _artifact(st, mp, ev: M.ArtifactRecorded, ts: str) -> str:
    rows = st.setdefault("artifacts", [])
    row = find(rows, "hash", ev.hash)
    counts = {"counts": dict(ev.counts)} if ev.counts else {}
    if row is None:
        row = find_or_add(rows, "hash", ev.hash, {"kind": ev.artifact_kind, "size": ev.size, "name": ev.name,
                                                  "source": ev.source, "covers": list(dict.fromkeys(ev.covers)),
                                                  "rules": ev.rules, "count": ev.count, **counts, "last_updated": ts})
        if ev.scope_item:
            row["scope_item"] = ev.scope_item
        return f"artifact {ev.hash[:12]} {ev.artifact_kind}: {ev.count} item(s), rules v{ev.rules}"
    if ev.rules <= row["rules"]:
        return f"artifact {ev.hash[:12]} {row['kind']}: held, rules v{row['rules']}"
    row.update(rules=ev.rules, count=ev.count, last_updated=ts, **counts,
               covers=list(dict.fromkeys([*row["covers"], *ev.covers]))[:M.ARTIFACT_COVERS_MAX])
    return f"artifact {ev.hash[:12]} {row['kind']}: rules v{ev.rules}, {ev.count} item(s)"


@admit("endpoints.read")
def _read_admit(st, mp, ev: M.EndpointsRead) -> None:
    for t in ev.tables:
        held = find(st.get("artifacts", []), "hash", t.artifact)
        if held is None or held["kind"] != "table":
            raise Refused(f"endpoints.read names artifact {t.artifact[:12]}…, which the ledger holds as no table")


@fold("endpoints.read", known=key("source"))
def _read(st, mp, ev: M.EndpointsRead, ts: str) -> str:
    since = {SA.entry(t): t["since"] for t in SA.reading(st, ev.source)}
    tables = [{**t, "since": since.get(SA.entry(t), st["last_seq"] + 1)} for t in (x.model_dump() for x in ev.tables)]
    rows = st.setdefault(SA.READINGS, [])
    if not tables:
        rows[:] = [r for r in rows if r["source"] != ev.source]
    else:
        find_or_add(rows, "source", ev.source, {}).update(tables=tables, ts=ts)
    return f"known endpoints of {ev.source.strip()}: {len(tables)} table(s)"
