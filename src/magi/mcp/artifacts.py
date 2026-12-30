"""Bulk tool output kept as artifacts (ADR-0033; docs/architecture/worker-tools.md, "Artifacts"): a pod file copied out
whole (`copy_out`), the events its kind's rules select of it (`selection`), the known tables of a reading (`known`).

- A cap is counted on the bytes that arrive, never on a size anyone reported.
- Only a whole transfer is kept: one over the cap, failed or cut short leaves no file and no record.
- A file the ledger holds under rules as new (`held`) adds no fact its row has or had: filed again, it is no newer
  observation.
- A file its rules refuse is removed, unless the ledger holds it: pointers name it."""
from __future__ import annotations

import posixpath
from collections.abc import Collection, Iterable, Mapping, Sequence

from magi.engagement import artifacts as AF
from magi.exec.service import POD_FAILURES, ExecError, OverCap
from magi.ingest import artifacts as AK
from magi.ingest.table import KIND as TABLE
from magi.redaction import redact_command, redact_secret_text
from magi.state import Refused
from magi.state import artifacts as SA
from magi.state import facts as FT
from magi.state import models as M
from magi.state import rows as RW
from magi.state.fold.directory import domain_refusal
from magi.state.fold.map import fact_row

from .recording import recorded_each

SOURCE_CHARS = 400
SPLIT_ADVICE = "split the run (per host, per domain) and ingest each part"


def read_bytes(ex, pod_path: str, cap: int) -> bytes | None:
    """The bytes of workspace file `pod_path`, by the pod's confined reader; None when the pod cannot give the file,
    `OverCap` when more than `cap` bytes arrive."""
    try:
        return ex.read_bytes(pod_path, limit=cap)
    except OverCap:
        raise
    except POD_FAILURES:
        return None


class NotCopied(Exception):
    """A file that was not kept as an artifact: why, as the journal and the worker read it."""


def copy_out(ctx, pod_path: str, kind: str) -> AF.Stored:
    """The workspace file `pod_path` kept as an artifact of kind `kind`. `NotCopied` when it is over the cap, or the
    transfer or the write failed; nothing of it is left."""
    try:
        return AF.copy_in(ctx.store.dir, kind, ctx.exec.stream_file(pod_path, limit=AF.CAP), cap=AF.CAP)
    except AF.TooLarge as e:
        raise NotCopied(f"larger than {AF.CAP >> 20} MiB ({e.seen} bytes had arrived when it was stopped): not copied "
                        f"and not selected; {SPLIT_ADVICE}") from None
    except (*POD_FAILURES, OSError, AF.CompressionError) as e:
        why = str(e) if isinstance(e, ExecError) else f"{type(e).__name__}: {e}"
        raise NotCopied(f"not copied, nothing kept ({why[:200]})") from None


def source_text(job: str | None, command: str) -> str:
    """The `source` of an `artifact.recorded`: the job and its command (redacted, as the index keeps it), or
    `ingest_file`."""
    if job is None:
        return "ingest_file"
    return f"job {job}: {redact_command(command)}"[:SOURCE_CHARS]


def held(ctx, kind: AK.Kind, stored: AF.Stored) -> bool:
    """Whether the ledger holds `stored` as an artifact of `kind`, selected under rules as new as `kind`'s."""
    row = SA.find(ctx.store.state, stored.hash)
    return row is not None and row["kind"] == kind.name and row["rules"] >= kind.rules


def printed(ctx, stored: AF.Stored, kind: str) -> bool:
    """Whether `stored` is the opening of a larger artifact of kind `kind` the ledger holds: what `head` prints of one.
    Its file stays, since another session may be recording the same bytes as its run's own."""
    larger = (AF.open_artifact(ctx.store.dir, a["hash"], kind) for a in SA.listing(ctx.store.state, kind=kind)
              if a["size"] > stored.size)
    return any(AF.Artifact(stored.path).opens(a) for a in larger if a is not None)


def selection(ctx, kind: AK.Kind, stored: AF.Stored, *, name: str, source: str, served: Collection[str] = ()
              ) -> tuple[list[dict], list[tuple[str, str, int]]]:
    """(the events that record `stored` and what `kind`'s rules select, what they dropped as (why, subjects, count));
    ValueError when they refuse the file. `served`: the hosts in scope that decide which domains the ledger takes."""
    try:
        sel = AK.selected(kind, AF.Artifact(stored.path, posixpath.normpath(name)), _context(ctx, stored.hash, served))
    except ValueError:
        if SA.find(ctx.store.state, stored.hash) is None:        # read again: the selection may have taken long
            stored.path.unlink(missing_ok=True)
        raise
    if held(ctx, kind, stored):
        return _unheld(ctx.store.map, sel.events), sel.dropped
    recorded = {"kind": "artifact.recorded", "hash": stored.hash, "artifact_kind": kind.name, "size": stored.size,
                "name": posixpath.normpath(name)[:500], "source": source, "covers": sel.covers, "rules": kind.rules,
                "count": sel.count, "counts": sel.counts or None}
    if ctx.scope_item:
        recorded["scope_item"] = ctx.scope_item
    return [recorded, *sel.events], sel.dropped


def known(ctx, source: str, read: Sequence[tuple[str, Mapping[tuple[str, str], bytes]]]
          ) -> tuple[dict | None, list[tuple[int, str, str]]]:
    """Record the tables of `read` (what names the endpoints, their table by host and port) in place of those `source`
    gave before: (the event, None for none recorded; each table not kept: its place in `read`, host and port, why)."""
    kept, left = [], []
    for n, (what, tables) in enumerate(read):
        named = SA.field(redact_secret_text(what))[:M.KNOWN_WHAT_MAX]
        for (host, port), table in sorted(tables.items()):
            try:
                if len(kept) == M.KNOWN_TABLES_MAX:
                    raise NotCopied(f"past the first {M.KNOWN_TABLES_MAX} tables")
                kept.append({"host": host, "port": port, "what": named, "artifact": _table(ctx, host, named, table)})
            except NotCopied as e:
                left.append((n, host if port == SA.ANY else f"{host} port {port}", str(e)))
    if [SA.entry(t) for t in SA.reading(ctx.store.state, source)] == [SA.entry(t) for t in kept]:
        return None, left
    event = {"kind": "endpoints.read", "source": source, "tables": kept}
    (got,) = recorded_each(ctx, ctx.store, [event])
    if isinstance(got, Refused):
        return None, [*left, *((n, "every host", f"not recorded: {got}"[:200]) for n in range(len(read)))]
    return event, left


def _table(ctx, host: str, what: str, table: bytes) -> str:
    """The hash of known table `table` of `host`, kept and recorded; a file a purge took is written again. `NotCopied`
    for a host out of scope, a table that could not be kept and one the store refuses."""
    if ctx.scope is None or not ctx.scope.holds(host):
        raise NotCopied("a host the scope does not hold")
    try:
        stored = AF.copy_in(ctx.store.dir, TABLE.name, (table,))
        events, _ = selection(ctx, TABLE, stored, name=what, source="known endpoints")
    except (OSError, ValueError, AF.CompressionError) as e:
        raise NotCopied(f"not kept ({type(e).__name__}: {e})"[:200]) from None
    for refused in recorded_each(ctx, ctx.store, events):
        if isinstance(refused, Refused):
            raise NotCopied(f"not recorded: {refused}"[:200])
    return stored.hash


def _unheld(mp: Mapping, events: list[dict]) -> list[dict]:
    """`events`, selected of a file the ledger holds, less each map fact its row has in its history (same name and
    value, as the fold records them) and each map record left with none: the fold appends every fact it is given."""
    def folded(fact: dict) -> tuple[str, str]:
        row = fact_row(M.FactSpec.model_validate(fact).spec(), None, "medium")
        return FT.name(row["what"]), row["value"]
    out = []
    for ev in events:
        if ev["kind"] in ("map.upsert_host", "map.upsert_component"):
            row = (RW.host_keyed(mp, ev["host"]) if ev["kind"] == "map.upsert_host"
                   else next(iter(RW.components_keyed(mp, (ev["component"],))), None)) or {}
            had = {(f["what"], f["value"]) for f in row.get("facts") or ()}
            if not (facts := [f for f in ev["facts"] if folded(f) not in had]):
                continue
            ev = {**ev, "facts": facts}
        out.append(ev)
    return out


def _context(ctx, digest: str, served: Collection[str]) -> AK.Context:
    scope = ctx.scope

    def cover_of(host: str) -> str:
        return (scope.entry_for(host) if scope is not None else None) or host

    def known_names(names: Iterable[str]) -> set[str]:
        return ctx.store.inventory.holding(names)

    def domain_sid(domain: str) -> str | None:
        return next((d.get("sid") for d in ctx.store.state.get("directory") or () if d["domain"] == domain), None)

    def refusal(domain: str) -> str | None:            # read as asked: other sessions write while a large file is read
        return ctx.store.read(lambda st, mp: domain_refusal(st, mp, domain, served, ctx.stamp))

    in_scope = scope.reader(ctx.store).holds if scope is not None else lambda _host: False
    return AK.Context(artifact=digest, source=ctx.scope_item or ctx.worker_id, in_scope=in_scope,
                      known_names=known_names, cover_of=cover_of, gated=ctx.store.secret_gated(), domain_sid=domain_sid,
                      domain_refusal=refusal)
