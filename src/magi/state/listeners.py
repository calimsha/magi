"""Callback-listener ports: which port a booking takes, and why one cannot be booked.

A booking is a `listener.alloc` row naming its target and its purpose. A port booked by its number has no purpose, so
it serves as no stage's callback port. A port is held by one target at a time and a target may hold several, until the
target is closed with a verdict or cancelled and its pod work is reaped (`coordinator.reconcile.given_up`). One booked
by its number, which no other can stand in for, goes back earlier: once no session of its target is at work and nothing
of the pod listens on it (`coordinator.stages.sweep_ports`).

Ports come from the purpose's pool, then from the numbers that follow the pool's entries. A pod that receives callbacks
only on the ports it publishes takes them from those alone, the pool's or not. The denylist applies to the numbers past
the pool and to a port booked by its number; a pool's entries and the published ports are taken as they are. Of the
free ports of a pool the least recently released goes first, since a callback may still be bound for the row that held
a port."""
from __future__ import annotations

from collections.abc import Collection, Iterable, Mapping, Sequence
from typing import Literal, Protocol, get_args

from magi.config import defaults as CD
from magi.state.rows import find
from magi.wrapperflags import PORT_SPEC

ListenerPurpose = Literal["shell", "http", "c2"]
PURPOSES: tuple[str, ...] = get_args(ListenerPurpose)
DENYLIST = frozenset({*range(4444, 4461), 1337, 31337, 6666, 6667, 9001})   # listener ports that IDS/IPS rules flag
MAX_PORT = 65535
RELEASES_READ = 256         # the latest releases a booking reads: a port none of them names counts as never released


class PodPorts(Protocol):
    """The pod settings that decide which ports a callback reaches (`engagement.models.Pod`)."""
    @property
    def network(self) -> str: ...
    @property
    def vpn(self) -> str | None: ...
    @property
    def ports(self) -> list[str]: ...


def pools_from(cfg: Mapping) -> dict[str, list[int]]:
    """The purpose pools of a harness config: each pool it names, the default for the others."""
    named = (cfg.get("coordinator") or {}).get("listener_ports") or {}
    return {p: list(named.get(p) or CD.LISTENER_PORTS[p]) for p in PURPOSES}


def spread(specs: Sequence[str]) -> list[tuple[int, int, str]]:
    """(outer port, pod port, protocol) of each port the `-p` publish specs name, in declaration order."""
    out: list[tuple[int, int, str]] = []
    for spec in specs:
        if (m := PORT_SPEC.fullmatch(str(spec).strip())) is None:
            continue
        h0 = int(m["h0"])
        h1 = int(m["h1"] or h0)
        c0 = int(m["c0"] or h0)
        c1 = int(m["c1"] or (c0 if m["c0"] else h1))
        out += [(h, c, m["proto"] or "tcp") for h, c in zip(range(h0, h1 + 1), range(c0, c1 + 1), strict=False)]
    return out


def published_ports(specs: Sequence[str]) -> list[int]:
    """The TCP ports that `-p` publish specs forward to the same port of the pod. Any other is left out: a payload calls
    the outer port and the listener binds the pod's, and a booking is one number for both."""
    return list(dict.fromkeys(h for h, c, proto in spread(specs) if proto == "tcp" and h == c and 1 <= h <= MAX_PORT))


def restricted_to(pod: PodPorts) -> list[int] | None:
    """The ports allocation is limited to, None for any port. A pod on the docker or nat network receives callbacks only
    on its published ports, unless it has a VPN of its own, whose address callbacks reach on any port."""
    if pod.network in ("docker", "nat") and not pod.vpn:
        return published_ports(pod.ports)
    return None


class ReleaseLog(Protocol):
    """What a booking reads of the ledger's log (`state.log.Log.newest`)."""
    def newest(self, kinds: Collection[str] | None, *, limit: int) -> list[dict]: ...


def released(log: ReleaseLog) -> list[int]:
    """The ports of the latest `RELEASES_READ` listener releases, newest first."""
    return [int(e["port"]) for e in log.newest(("listener.release",), limit=RELEASES_READ)]


def next_port(pools: Mapping[str, Sequence[int]], purpose: str, taken: set[int],
              published: Sequence[int] | None = None, recent: Sequence[int] = ()) -> int | None:
    """The port the next `purpose` listener gets, None when none is free: of the first tier with a free port, the least
    recently released by `recent` (newest first). One that `recent` does not name goes before all it names."""
    rank = {p: i for i, p in reversed(list(enumerate(recent)))}
    never = len(recent)

    def pick(tier: Iterable[int]) -> int | None:
        return min((p for p in tier if p not in taken), key=lambda p: -rank.get(p, never), default=None)

    pool = [int(p) for p in pools.get(purpose) or ()]
    # a pod held to its published ports has one tier, the pool's entries first between ports released alike
    if published is not None:
        return pick([p for p in pool if p in published] + [p for p in published if p not in pool])
    free = pick(pool)
    if free is not None or not pool:
        return free
    for step in range(1, MAX_PORT):
        live = [p + step for p in pool if p + step <= MAX_PORT]
        if not live:
            return None
        free = pick(p for p in live if p not in DENYLIST)
        if free is not None:
            return free
    return None


def allocate(st: Mapping, pools: Mapping[str, Sequence[int]], purpose: str,
             published: Sequence[int] | None = None, recent: Sequence[int] = ()) -> int | None:
    """`next_port` against the ledger's current bookings."""
    return next_port(pools, purpose, {int(x["port"]) for x in st.get("listeners") or []}, published, recent)


def number_refusal(st: Mapping, port: int, published: Sequence[int] | None) -> str | None:
    """Why a row that does not hold `port` cannot book it by its number, or None."""
    if port in DENYLIST:
        return f"port {port} is one IDS/IPS rules flag by its number, never booked"
    if row := find(st.get("listeners") or [], "port", port):
        return (f"{row['handler']} holds port {port} and uses it: receive through a pivot that forwards to a port you "
                "hold, or do what needs no such port and then hand back with waiting_for=\"port\" and neither "
                "`blocked_on` nor a coverage verdict: nobody is asked, and your stage (`next_objective`, omitted: this "
                "one again) starts with the port booked for you once it is free")
    if published is not None and port not in published:
        return (f"the pod receives only on the ports it publishes ({', '.join(map(str, published)) or 'none'}): "
                f'the operator can add "{port}" to pod.ports; say so in your hand-back')
    return None


def taken(st: Mapping, handler: str, ports: Iterable[int]) -> dict[int, str]:
    """Those of `ports` that a target other than `handler` holds, each with that target."""
    holder = {int(x["port"]): x["handler"] for x in st.get("listeners") or []}
    return {p: who for p in ports if (who := holder.get(p, handler)) != handler}


def held(st: Mapping, handler: str, purpose: str | None = None) -> list[int]:
    """Ports `handler` holds (of `purpose` when given), in port order."""
    return [int(x["port"]) for x in st.get("listeners") or []
            if x.get("handler") == handler and (purpose is None or x.get("purpose") == purpose)]


def exhausted_text(pools: Mapping[str, Sequence[int]], purpose: str, published: Sequence[int] | None) -> str:
    """Why no `purpose` port is bookable; on a docker/nat pod, which pool ports the operator can publish to fix it."""
    if published is None:
        return f"no free {purpose} listener port left"
    pool = [int(p) for p in pools.get(purpose) or ()]
    add = [p for p in pool if p not in published] or [next_port(pools, purpose, set(published))]
    have = (f"publishes {', '.join(map(str, published))}, each booked" if published
            else "publishes no port and has no VPN of its own")
    return (f"pod publishes no free port for {purpose} (it {have}): "
            f"the operator can add one of {', '.join(str(p) for p in add if p)} to pod.ports")
