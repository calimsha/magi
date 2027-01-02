"""Supports: the pod jobs that carry the work of more than one row, and who uses each.

A support is a job that holds an interface by which the pod routes a network, whatever tool it runs: a tunnel's proxy or
a layer-3 SSH tunnel. It is one from the first look at the pod that shows it (`seen`). One job is one support, however
many networks it carries, and a network belongs to the support whose job routes it now.

The record holds the job, its networks, each `up` or `down`, the ports the job listens on, the hosts its outside peers
connect from (`stands_on`), the row that answers for it (`by`) and its state. The job is `down` once it ended, or once it
has no outside peer left where it had one; a network is `down` with the job, and where no job holds its interface or its
route has no link. What is down keeps what was last seen of it. A support that `ended` stays on record, and its job is
none again. `lost` names the pipeline runs whose path went down under them, each job with its run's key.

Who uses a support is read from the ledger at each head and stored nowhere (`users`): an open row, held or not, whose
host lies in one of its networks, and a started pipeline run whose subject or seed lies there, whatever became of its
row. A row whose own host the support stands on does not.

A row behind a path that is down starts nothing (`down`, `leases.start_wait`), and a hand-back of it that states no
verdict or `exhausted_transient` waits for the support (`fold/handlers.py::_return_admit`). The row in `by` owes the
repair, and until then no stage of its own (`keeps_back`); `coordinator/repairs.py` holds when it is given and when a
network is let go.

A support outlives the row whose session made it. While that row is open its sessions own the job. Once the row gave its
pod work up, the harness owns it for as long as another row works through it (`shared`), and ends it after that
(`unkept`). The record ends once the job is gone and nothing uses it. The operator ends a support for good by its id, and
the closed window of the rules of engagement ends its job alone."""
from __future__ import annotations

import math
from collections.abc import Callable, Iterable, Iterator, Mapping
from typing import Any, Final, NamedTuple

from magi.addresses import address_key, network

from . import lifecycle as LC
from . import pipeline_runs as RN
from . import tracks as TR

SECTION: Final = "supports"
UP, DOWN, ENDED = "up", "down", "ended"
USERS_SHOWN: Final = 6               # what works through a support, as `line` names it

Row = Mapping[str, Any]


class Job(NamedTuple):
    """What a look saw of one live job of the pod."""
    owner: str                              # what its owner marker names
    nets: Mapping[str, bool] = {}           # each network routed by an interface it holds, and whether that route has a link
    ports: tuple[int, ...] = ()             # the TCP ports it listens on
    peers: tuple[str, ...] = ()             # the hosts outside the pod that are connected to one of them


class Look(NamedTuple):
    """What one look at the pod saw: its live jobs by id, and every TCP port that a process of the pod listens on."""
    jobs: Mapping[str, Job]
    listening: frozenset[int]


def standing(st: Mapping) -> list[Row]:
    """The supports that have not ended, oldest first."""
    return [s for s in st.get(SECTION) or () if s["state"] != ENDED]


def _places(target: str) -> Iterator[Any]:
    """The network that `target`, a row's key, a host, an address or a network, names; none for a name."""
    key = TR.host_of(target)
    if (net := network(key) or network(TR.hostkey(key))) is not None:
        yield net


def _within(s: Row, target: str) -> str | None:
    """The smallest network of support `s` that holds `target` whole."""
    held = [(n.prefixlen, text) for text in s["nets"] if (n := network(text)) is not None
            for at in _places(target) if at.version == n.version and at.subnet_of(n)]
    return max(held)[1] if held else None


def carrying(st: Mapping, target: str) -> tuple[str, bool] | None:
    """(the support that carries `target`, whether both its job and the network are up), None when none does. A network
    is carried only when one of the support's networks holds it whole."""
    held = [(n.prefixlen, s["id"], s["nets"][text] == UP) for s in standing(st)
            if (text := _within(s, target)) is not None and (n := network(text)) is not None]
    return max(held)[1:] if held else None


def behind(st: Mapping, si: str) -> tuple[str, bool] | None:
    """`carrying` for the host of row `si`, None too for a row whose own host the support stands on."""
    got = carrying(st, si)
    return None if got is None or _stands_on(next(s for s in standing(st) if s["id"] == got[0]), si) else got


def down(st: Mapping, si: str) -> str | None:
    """The support whose path to row `si` is down, None while it is up and for a row behind none."""
    got = behind(st, si)
    return None if got is None or got[1] else got[0]


def waited(st: Mapping) -> dict[str, list[str]]:
    """Each support with a path that is down under an open row -> those rows, oldest first."""
    out: dict[str, list[str]] = {}
    if any(DOWN in s["nets"].values() for s in standing(st)):
        for r in st["coverage"]:
            if not LC.done(r) and (su := down(st, r["scope_item"])) is not None:
                out.setdefault(su, []).append(r["scope_item"])
    return out


def keeps_back(st: Mapping, si: str) -> str | None:
    """The support that keeps row `si` from a stage of its own: the one it is behind while the path is down, else one it
    answers for while other rows wait for that."""
    return down(st, si) or next((s["id"] for s in standing(st) if s.get("by") == si and s["id"] in waited(st)), None)


def _stands_on(s: Row, si: str) -> bool:
    return address_key(TR.hostkey(TR.host_of(si))) in s["stands_on"]


def users(st: Mapping, s: Row) -> list[str]:
    """What works through support `s`: the open rows behind it, then the jobs of the started pipeline runs there."""
    if not s["nets"]:
        return []
    return [*(si for r in st["coverage"] if not LC.done(r) and _within(s, si := r["scope_item"]) and not _stands_on(s, si)),
            *(str(r.job) for r in RN.started(st) if _within(s, r.subject if any(_places(r.subject)) else r.seed))]


def through(st: Mapping, id_: str, since: float = math.inf) -> list[RN.Run]:
    """The pipeline runs of the rows behind support `id_` that go, and those that ended after position `since`."""
    return [r for r in RN.met(st, since) if (got := behind(st, r.row)) is not None and got[0] == id_]


def line(st: Mapping, s: Row) -> str:
    """Support `s` on one line: its state, its networks, its job, the row that answers for it and what works through it."""
    on, by = users(st, s), f" of {s['by']}" if s.get("by") else ""
    more = f" and {len(on) - USERS_SHOWN} more" if len(on) > USERS_SHOWN else ""
    nets = ", ".join(f"{net} {state}" for net, state in s["nets"].items()) or "no network"
    return (f"{s['id']} ({s['state']}): {nets}, job {s['job']}{by}, "
            f"behind it {', '.join(on[:USERS_SHOWN]) or 'nothing'}{more}")


def lost_words(s: Row) -> str:
    """The networks that support `s` no longer carries, and the row that answers for it."""
    gone = ", ".join(net for net, state in s["nets"].items() if state == DOWN)
    return f"the pod's path to {gone} is down" + (f", {s['by']} answers for it" if s.get("by") else "")


def shared(st: Mapping) -> list[str]:
    """The jobs of the supports that the work of another row passes through than the one that answers for them."""
    return [s["job"] for s in standing(st) if any(u != s.get("by") for u in users(st, s))]


def unkept(st: Mapping, *, shut: bool) -> list[str]:
    """The jobs that no support keeps: of each that ended, of each that nothing uses and whose row gave its pod work up
    or is gone, and of every one when `shut`, the window closed with no session in flight."""
    from .gates import work_over  # models imports reach, which imports this module, and gates models
    rows = {r["scope_item"] for r in st["coverage"]} - work_over(st)
    return [s["job"] for s in st.get(SECTION) or ()
            if shut or s["state"] == ENDED or s.get("by") not in rows and not users(st, s)]


def seen(st: Mapping, look: Look, row_of: Callable[[str], str | None], since: float = math.inf) -> list[dict[str, Any]]:
    """The supports that `look` changes, each as it then stands. `row_of`: the row of the session a marker names. `since`:
    the position of the ledger as the look before began, after which the end of a run may have met a path already lost."""
    every = st.get(SECTION) or ()
    was = {s["id"]: s for s in standing(st)}
    held = {id_: dict(s) for id_, s in was.items()}
    job_of = {s["job"]: s["id"] for s in every}             # an ended one's job too: it carries nothing again
    for s in held.values():
        if s["job"] not in look.jobs and (new := _successor(s, look, job_of)) is not None:
            job_of[new] = s["id"]
            s |= {"job": new, "stands_on": []}              # it has a peer of its own to lose first
    for jid, job in look.jobs.items():
        if any(job.nets.values()) and jid not in job_of:
            job_of[jid] = id_ = f"su-{len(every) + len(held) - len(was) + 1}"
            held[id_] = {"id": id_, "job": jid, "nets": {}, "ports": [], "stands_on": [],
                         **({"by": by} if (by := row_of(job.owner)) else {})}
    routed = {net: job_of[jid] for jid, job in look.jobs.items() if jid in job_of for net in job.nets}
    for id_, s in held.items():
        job = look.jobs.get(s["job"])
        up = job is not None and (bool(job.peers) or not s["stands_on"])
        nets = {net: DOWN for net in s["nets"] if routed.get(net, id_) == id_}
        for net, link in (job.nets if job is not None else {}).items():
            if routed[net] == id_ and (net in nets or up and link):
                nets[net] = UP if up and link else DOWN
        s |= {"state": UP if up else DOWN, "nets": nets}
        if job is not None and up:
            s |= {"ports": list(job.ports), "stands_on": list(job.peers)}
    now = after(st, held.values())
    for id_, s in was.items():
        if lost := {r.job: r.key for r in through(st, id_, since)
                    if held[id_]["job"] != s["job"] or behind(now, r.row) != (id_, True)}:
            held[id_]["lost"] = {**(s.get("lost") or {}), **lost}
    return [s for id_, s in held.items() if s != was.get(id_)]


def after(st: Mapping, sets: Iterable[Mapping[str, Any]]) -> dict[str, Any]:
    """State `st` with each support of `sets` as it then stands (`seen`)."""
    now = {s["id"]: s for s in sets}
    return {**st, SECTION: [*(now.pop(s["id"], s) for s in st.get(SECTION) or ()), *now.values()]}


def _successor(s: Row, look: Look, job_of: Mapping[str, str]) -> str | None:
    """The job that takes the place of support `s`'s ended one: no support's yet, it routes one of its networks, else
    listens on one of its ports."""
    free = [(jid, job) for jid, job in look.jobs.items() if jid not in job_of]
    return next((jid for jid, job in free if job.nets.keys() & s["nets"].keys()),
                next((jid for jid, job in free if set(job.ports) & set(s["ports"])), None))


def changed(st: Mapping, s: Row) -> dict[str, Any]:
    """The `support.set` that makes support `s` of the state what `s` says: the fields that differ."""
    was = next((x for x in standing(st) if x["id"] == s["id"]), {})
    return {"kind": "support.set", "id": s["id"], **{k: v for k, v in s.items() if k != "id" and was.get(k) != v}}
