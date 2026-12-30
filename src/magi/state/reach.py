"""How the pod reaches a row's host: the map fact `reach` on the row's map host, beside the pod's route selection, which
is the fact `route`. `coordinator/reach.py` runs the probe that this module writes and reads.

- `direct`: a TCP connect from the pod to the host succeeded. A route entry never establishes it.
- `via <proxy>`: a tunnel reaches it, as the ledger shows (`tunnel`) or a worker recorded.
- `unrouted`: the pod has no route entry for the address. A failed connect is never `unrouted`.
- `unknown`: nothing was shown yet, or a route exists and no connect has succeeded.

`direct` and `via` need positive evidence, and what the harness observes moves a host out of them only to `direct`
(`advance`)."""
from __future__ import annotations

from dataclasses import dataclass

from magi.addresses import address_key

from .chain_links import standing
from .tracks import hostkey

FACT = "reach"
ROUTE_FACT = "route"
DIRECT, VIA, UNROUTED, UNKNOWN = "direct", "via", "unrouted", "unknown"
STATES = (DIRECT, VIA, UNROUTED, UNKNOWN)
POSITIVE = frozenset({DIRECT, VIA})
RELAY_PURPOSE = "c2"            # the purpose the pod's port of a pivot relay or tunnel server is booked under
OWNER = "skill_ref('internal-methodology', 'pivot-ligolo-chisel')"     # the pivot method's owner reference
PROBE_SECONDS = 3               # the bound of each network step of the pod probe (route lookup, TCP connect)

# `ip route get` errors that mean the pod has no route for the address; any other error says nothing about routing
_NO_ROUTE = ("network is unreachable", "no route to host")
# the probe's connect exit statuses that mean no connect was attempted (`timeout` could not run bash)
_NOT_RUN = (126, 127)
_TIMED_OUT = 124


@dataclass(frozen=True)
class Reach:
    state: str
    proxy: str = ""                 # `via`: what the pod reaches the host through

    @property
    def text(self) -> str:
        """The value of the fact."""
        return f"{VIA} {self.proxy}" if self.state == VIA and self.proxy else self.state

    @property
    def positive(self) -> bool:
        return self.state in POSITIVE


def parse(value: str) -> Reach | None:
    """The reach a fact's value names, None when it names none of the states."""
    word, _, rest = value.strip().partition(" ")
    word = word.lower().rstrip(":,;")
    if word not in STATES:
        return None
    return Reach(word, rest.strip() if word == VIA else "")


def advance(prev: Reach | None, seen: Reach | None) -> Reach | None:
    """The reach after observation `seen`, None for one that showed nothing. A positive state is left only for `direct`:
    a failed probe does not undo it."""
    if seen is None or seen == prev:
        return prev
    if prev is None or not prev.positive:
        return seen
    return seen if seen.state == DIRECT else prev


def _latest(h: dict | None, what: str) -> list[str]:
    """The values of map host `h`'s `what` facts, newest first."""
    return [f["value"] for f in reversed((h or {}).get("facts") or []) if f.get("what") == what]


def recorded(h: dict | None) -> Reach | None:
    """The newest `reach` fact on map host `h` that names a state."""
    return next((r for v in _latest(h, FACT) if (r := parse(v)) is not None), None)


def recorded_route(h: dict | None) -> str | None:
    return next(iter(_latest(h, ROUTE_FACT)), None)


def _end(text: str | None) -> str:
    """The host a chain link's endpoint names: a host, `user@host`, `host:port` or a URL, then free text."""
    return hostkey((text or "").strip().split(" ", 1)[0])


def tunnel(st: dict, si: str) -> Reach | None:
    """The tunnel the ledger shows into row `si`'s host: the newest standing chain link from another host, while a row
    of either host has a relay listener booked."""
    hk = hostkey(si)
    for n, hop in reversed(standing(st)):
        frm = _end(hop.get("from"))
        if _end(hop.get("to")) != hk or not frm or frm == hk:
            continue
        rows = {r["scope_item"] for r in st["coverage"] if hostkey(r["scope_item"]) in (frm, hk)}
        port = next((x["port"] for x in st.get("listeners") or []
                     if x.get("purpose") == RELAY_PURPOSE and x.get("handler") in rows), None)
        if port is not None:
            return Reach(VIA, f"{frm} (chain hop {n}, pod relay listener {port})")
    return None


def current(st: dict, h: dict | None, si: str) -> Reach:
    """Row `si`'s reach: the state recorded on its map host `h`, advanced by the ledger's tunnel, else `unknown`."""
    return advance(recorded(h), tunnel(st, si)) or Reach(UNKNOWN)


def open_port(h: dict | None) -> int | None:
    """The first TCP port map host `h` lists open."""
    return next((int(p["port"]) for p in (h or {}).get("ports") or []
                 if p.get("proto", "tcp") == "tcp" and p.get("state", "open") == "open" and int(p["port"]) > 0), None)


def address(host: str) -> str | None:
    """`host` as an IP address is keyed, None for a name. An IPv6 literal may be bracketed."""
    return address_key(host.strip("[]"))


# ---------------------------------------------------------------- the pod probe

# Arguments: the address, the TCP port to connect to ("" when none is known), the bound of each network step in seconds.
# A pod without `timeout` runs no network step. Prints `route <first line of ip route get>` and, with a port,
# `connect <exit status>`.
PROBE_SCRIPT = (
    'command -v timeout >/dev/null 2>&1 || { echo no-timeout; exit 0; }\n'
    'printf "route %s\\n" "$(timeout "$3" ip route get "$1" 2>&1 | head -n 1)"\n'
    '[ -n "$2" ] || exit 0\n'
    'timeout "$3" bash -c \'exec 3<>"/dev/tcp/$0/$1"\' "$1" "$2" 2>/dev/null\n'
    'printf "connect %s\\n" "$?"\n'
)


@dataclass(frozen=True)
class Probe:
    """What one pod probe showed."""
    routed: bool | None         # whether the pod has a route entry, None when the lookup said nothing about routing
    route: str                  # the entry's selection
    connected: bool | None      # None when no connect ran
    why: str                    # the evidence
    source: str = ""            # the address the pod leaves from on that route, "" when the entry names none


def route_selection(line: str) -> tuple[bool | None, str]:
    """(routed, selection) from the first line of `ip route get`, the selection such as `via 10.10.14.1 dev tun0`."""
    low = line.strip().lower()
    if any(m in low for m in _NO_ROUTE):
        return False, ""
    words = line.split()
    if "dev" not in words[:-1]:
        return None, ""
    keep = [f"{k} {words[i + 1]}" for k in ("via", "dev") for i, w in enumerate(words[:-1]) if w == k][:2]
    return True, " ".join(keep)


def route_source(line: str) -> str:
    """The source address on the first line of `ip route get`, "" when it names none."""
    words = line.split()
    return next((a for i, w in enumerate(words[:-1]) if w == "src"
                 and (a := address(words[i + 1].split("%", 1)[0])) is not None), "")


def read_probe(output: str, addr: str, port: int | None, seconds: int = PROBE_SECONDS) -> Probe:
    """What `PROBE_SCRIPT` printed when run for `addr` and `port`."""
    lines = {k: v for k, _, v in (ln.partition(" ") for ln in output.splitlines())}
    if "no-timeout" in lines:
        return Probe(None, "", None, "the pod has no `timeout`: nothing was probed")
    line = lines.get("route", "")
    routed, route = route_selection(line)
    source = route_source(line) if routed else ""
    why = (f"ip route get {addr}: {route}" if routed else f"ip route get {addr}: no route" if routed is False
           else f"ip route get {addr} said nothing about routing")
    try:
        code = int(lines["connect"].strip())
    except (KeyError, ValueError):
        code = None
    if port is None:
        return Probe(routed, route, None, why + "; no port known open to connect to", source)
    if code is None or code in _NOT_RUN:
        return Probe(routed, route, None, why + f"; no connect to {port}/tcp ran", source)
    if code == 0:
        return Probe(routed, route, True, f"TCP connect from the pod to {addr}:{port} succeeded", source)
    fail = f"timed out ({seconds}s)" if code == _TIMED_OUT else "refused or unreachable"
    return Probe(routed, route, False, why + f"; TCP connect to {port}/tcp {fail}", source)


def observe(probe: Probe, via: Reach | None) -> Reach | None:
    """The reach a probe shows, given the ledger's tunnel `via`. None when neither shows anything: a lookup that said
    nothing about routing is not `unrouted`."""
    if probe.connected:
        return Reach(DIRECT)
    if via is not None:
        return via
    if probe.routed is None:
        return None
    return Reach(UNKNOWN if probe.routed else UNROUTED)


# ---------------------------------------------------------------- what workers are told

_ANNOTATION = {
    DIRECT: "direct — a TCP connect from the pod reached it",
    VIA: "{reach} — reachable only through that tunnel: run every tool through it the way the pivot owner ({owner}) says",
    UNROUTED: ("unrouted — needs pivot: the pod has no route to it; reach it through a host that does (the pivot owner "
               "{owner}, Ligolo-ng first) and record the route, or a dead end when none can be built"),
    UNKNOWN: ("unknown — establish the route first: no TCP connect from the pod has reached it yet (a route entry is "
              "not reach); a connect that succeeds is `reach=direct`, otherwise load the pivot owner {owner} before "
              "building any pivot"),
}


def annotation(r: Reach) -> str:
    return _ANNOTATION[r.state].format(reach=r.text, owner=OWNER)


def brief_lines(st: dict, h: dict | None, si: str) -> list[str]:
    """The spawn brief's lines on the reach of row `si` with map host `h`, none while nothing has shown it."""
    if recorded(h) is None and tunnel(st, si) is None:
        return []
    out = [f"REACH: {annotation(current(st, h, si))}"]
    if route := recorded_route(h):
        out.append(f"  route: {route} (the pod's route selection; never proof of reach)")
    return out
