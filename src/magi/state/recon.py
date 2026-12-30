"""What the recon of each seed came to. It is computed from the records of the runs that its steps name, and stored
nowhere.

A seed is a container row, and its hosts are those of the inventory that lie in it. A step has a result once its run
ended with exit 0 or had nothing to run on. That run leaves out the hosts it held back as it started and, unless its
input was the seed itself, those that joined the seed after: by being recorded for the first time or, in the row of the
named hosts, by an entry of scope.in. Of some hosts it did ask about, its result may say nothing (`Step.silent`)."""
from __future__ import annotations

from collections import Counter
from collections.abc import Callable, Iterable, Mapping, Sequence
from typing import TYPE_CHECKING, NamedTuple

from . import closures as CL
from . import facets as FC
from . import inventory as IV
from . import models as M
from . import pipeline_runs as RN
from . import rows as RW

if TYPE_CHECKING:
    from .store import EventStore


HOSTS_SAID = 8      # how many hosts of a list the checkpoint and the Inventory view name
REST = "in magi inventory show"     # where the others are listed


class Account(NamedTuple):
    """The hosts of a seed, each in one of five."""
    read: tuple[str, ...] = ()          # with a reading that holds
    blocked: tuple[str, ...] = ()       # closed by a rule or an exclusion
    refused: tuple[str, ...] = ()       # that refused every page
    bare: tuple[str, ...] = ()          # with nothing to read
    left: tuple[str, ...] = ()          # that no look reached, or that are due a reading


class Step(NamedTuple):
    """A step of a seed: its facet, and the newest run of the pipeline it names."""
    id: str
    name: str
    state: str                  # `facets.standing`
    pipeline: str
    run: RN.Run | None
    why: str                    # why it has no result, "" when it has one
    unseen: tuple[str, ...]     # the seed's hosts it says nothing of; none for a step after recon, which seeks none
    silent: tuple[M.Silent, ...] = ()       # what its result says it has none of

    @property
    def missed(self) -> tuple[str, ...]:
        """The hosts its run asked about and has no result at all for."""
        return tuple(h for g in self.silent if not g.names for h in g.hosts)


class Seed(NamedTuple):
    """A container row and what its recon came to. `rank.recon` adds the last two."""
    row: str
    hosts: tuple[str, ...]
    steps: tuple[Step, ...]     # in the order they opened
    fault: str                  # why every run failed, "" unless all failed the same way
    account: Account = Account()
    closed: tuple[CL.Group, ...] = ()

    @property
    def called(self) -> str:
        return "the named hosts" if self.row == RW.HOSTS else self.row

    @property
    def missing(self) -> tuple[Step, ...]:
        return tuple(s for s in self.steps if s.why)

    @property
    def unsurveyed(self) -> tuple[str, ...]:
        """The hosts that the run of a step with a result left out, but for those that stand closed."""
        return tuple(sorted({h for s in self.steps if not s.why for h in {*s.unseen} - {*s.missed}} - CL.shut(self.closed)))

    @property
    def left(self) -> bool:
        """Whether the recon left something that nobody ruled on."""
        return bool(self.closed) or any(s.state != FC.RULED_OUT for s in self.missing)

    def hosts_said(self, hosts: Sequence[str], most: int | None = None) -> str:
        """`hosts` in words, the first `most` by name; `every host` when they are all of the seed's."""
        if len(hosts) == len(self.hosts):
            return f"every host ({len(hosts)})" if hosts else "every host (none is recorded)"
        return named_first(hosts, most)


def named_first(hosts: Sequence[str], most: int | None) -> str:
    shown = ", ".join(hosts[:most])
    return shown if most is None or len(hosts) <= most else f"{shown} and {len(hosts) - most} more {REST}"


def words(seeds: Iterable[Seed], most: int | None = None) -> list[str]:
    """What the recon of `seeds` left, a line each, the harness's faults first."""
    faults, lines = [], []
    for s in seeds:
        if s.fault:
            faults.append(f"{s.called}: every run failed the same way, a fault of the harness and no recon: {s.fault}")
        lines += [f"{s.called}: {len(g.hosts)} host(s) closed since {g.ts} until you run `{g.opens}` "
                  f"({g.why}): {named_first(g.hosts, most)}" for g in s.closed]
        lines += [f"{s.called}: {x.id} {x.pipeline} has no result ({x.why})"
                  + (f", unseen by it: {s.hosts_said(x.unseen, most)}" if x.unseen or not s.hosts else "") for x in s.missing]
        lines += [f"{s.called}: {x.id} {x.pipeline} " + (f"did not ask {told} for {', '.join(g.names)}" if g.names else f"has no result for {told}")
                  + f" ({g.why})" for x in s.steps for g in x.silent for told in (s.hosts_said(g.hosts, most),)]
        if refused := s.account.refused:
            lines.append(f"{s.called}: {len(refused)} of {len(s.hosts)} host(s) refused every page asked of them, and what is "
                         f"behind was not seen: {s.hosts_said(refused, most)}")
        if s.unsurveyed:
            lines.append(f"{s.called}: not surveyed, held back or added after a run started: "
                         f"{s.hosts_said(s.unsurveyed, most)}")
    return faults + lines


def accounts(seeds: Iterable[Seed], most: int | None = None) -> list[str]:
    """What became of the hosts of each seed that has some: a line whose counts add up to them."""
    return [f"{s.called}: {len(s.hosts)} host(s): {len(a.read)} read, {len(a.refused)} refused every page, {len(a.blocked)} closed by a "
            f"block, {len(a.bare)} with nothing to read, {len(a.left)} not reached by a look or a reading"
            + (f" ({s.hosts_said(a.left, most)})" if a.left else "") for s in seeds if s.hosts for a in (s.account,)]


def _why(st: dict, si: str, f: Mapping, state: str, run: RN.Run | None) -> str:
    """Why step `f` of row `si` has no result, "" when its newest run `run` gave one."""
    current = run is not None and run.seq > FC.since(f)
    if run is not None and current and run.settles:
        return ""
    if state == FC.RULED_OUT:
        r = FC.ruling(st, f, state)
        return f"{FC.WORDS[state]} {FC.why_words(r['how'], r, 'operator')}"
    if run is not None and not current:
        return "asked again and not run since"
    return FC.run_words(st, si, f).partition(": ")[2]


def _began(store: EventStore, si: str, runs: Mapping[str, RN.Run]) -> dict[str, Mapping]:
    """Pipeline -> the record of the start of its run on row `si`; a run without a job has one record alone."""
    out: dict[str, Mapping] = {}
    for e in store.log.backward(("pipeline.run",), scope_item=si) if runs else ():
        run = runs.get(e["pipeline"])
        if run is not None and e["pipeline"] not in out and not e.get("subject") and (
                e["seq"] == run.seq if run.job is None else (e["status"], e.get("job")) == ("started", run.job)):
            out[e["pipeline"]] = e
            if len(out) == len(runs):
                break
    return out


# (pipeline, position of its run's start) -> the hosts that joined the seed after
Joined = Callable[[str, int], set[str]]


def _recorded(store: EventStore, si: str, since: int) -> Joined:
    """The hosts first recorded after a run on row `si` started, but for those that run found itself."""
    firsts = store.projected(IV.FIRSTS).after(since)
    return lambda pipeline, at: {h for h, seq, run, row in firsts if seq > at and (run, row) != (pipeline, si)}


def _named(store: EventStore, st: Mapping, since: int) -> Joined:
    """The hosts that scope.in names and did not name when a run started. The entries added and removed since are
    counted against those that stand, so a second entry of a host that was named already makes it no newcomer."""
    def named(section: str, kind: str, value: str) -> str | None:
        return IV.named_host(kind, value) if section == "in" else None
    moved = [(e["seq"], h, 1 if e["kind"] == "scope.add" else -1)
             for e in store.log.tail(since, ("scope.add", "scope.remove"))
             if (h := named(e["section"], e["entry_kind"], e["value"])) is not None]
    now = Counter(named(x["section"], x["kind"], x["value"]) for x in st.get("scope") or ()) if moved else Counter()

    def late(_pipeline: str, at: int) -> set[str]:
        added: Counter[str] = Counter()
        for seq, h, n in moved:
            if seq > at:
                added[h] += n
        return {h for h, n in added.items() if 0 < now[h] <= n}
    return late


def _fault(steps: list[Step]) -> str:
    """`Seed.fault` of `steps`."""
    made = [s.run for s in steps if s.run is not None and s.run.status in ("started", "ended", "failed")]
    ways = {(r.reason or "").replace(r.pipeline, "it") if r.status == "failed" else "" for r in made}
    return ways.pop() if len(ways) == 1 else ""


def _silent(end: Mapping, hosts: Sequence[str]) -> tuple[M.Silent, ...]:
    """What a run's `end` says it has no result of, among `hosts`."""
    return tuple(M.Silent.model_construct(**{**g, "hosts": held})
                 for g in end.get("silent") or () for of in (frozenset(g["hosts"]),) if (held := tuple(h for h in hosts if h in of)))


def recon(store: EventStore) -> tuple[Seed, ...]:
    """The recon of every seed, in coverage order, read at one head."""
    with store.pinned():
        return _recon(store, store.state)


def _recon(store: EventStore, st: dict) -> tuple[Seed, ...]:
    rows = {r["scope_item"]: (r, kind) for r in st["coverage"]
            if (kind := RW.container_kind(st, r["scope_item"])) is not None}
    found = sorted({host for host, _ in store.inventory.seen()}) if rows else []
    out = []
    for si, (row, kind) in rows.items():
        inside = IV.covers(st, kind, si)
        hosts = tuple(h for h in found if inside(h))
        asked = [(f, state, FC.run_of(st, si, f)) for f, state in FC.states(st, si)
                 if FC.by_run(f) and state != FC.WITHDRAWN]
        began = _began(store, si, {run.pipeline: run for _, _, run in asked if run is not None and run.settles})
        ends = [run.seq for _, _, run in asked if run is not None and run.ran]
        ended = {e["seq"]: e for e in store.log.events_at(ends)} if ends else {}
        since = min((e["seq"] for e in began.values() if not e.get("whole")), default=None)
        joined: Joined = (lambda _pipeline, _at: set()) if since is None else (
            _named(store, st, since) if si == RW.HOSTS else _recorded(store, si, since))
        steps = []
        for f, state, run in asked:
            sought = hosts if FC.recon(f) else ()
            pipeline, unseen, silent = f["decl"]["run"], sought, ()
            if not (why := _why(st, si, f, state, run)):
                start = began[pipeline]
                left = {*(start.get("held") or ()), *(() if start.get("whole") else joined(pipeline, start["seq"]))}
                silent = _silent(ended.get(run.seq, {}) if run is not None else {}, [h for h in sought if h not in left])
                unseen = tuple(h for h in sought if h in left or any(h in g.hosts for g in silent if not g.names))
            steps.append(Step(f["id"], f["name"], state, pipeline, run, why, unseen, silent))
        out.append(Seed(si, hosts, tuple(steps), _fault(steps)))
    return tuple(out)
