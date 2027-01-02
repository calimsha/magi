"""What the Chain page of Intel draws: Path, the ways to the ends of the run, and Hosts, a box a host on which something was ever
held, grouped by network. Here is what each view shows and in which order; where a thing is drawn is the client's.

`state/paths.py` decides the ends and the ways, `state/footholds.py` what is held or lost and which step led where. Every text of a
worker or a target, such as a technique, a title or an account, goes out as recorded and is drawn as text. A secret goes by its
name on the web's pages (`access.cred_names`). docs/architecture/web.md (The Chain page)."""
from __future__ import annotations

from collections import Counter
from collections.abc import Callable, Collection, Iterable, Mapping
from ipaddress import IPv4Address, IPv6Address, ip_network
from typing import Any, Final, NamedTuple, cast

from magi import addresses as A
from magi.state import access as AC
from magi.state import chain_links as CH
from magi.state import facets as FC
from magi.state import findings as F
from magi.state import footholds as FH
from magi.state import goals as GL
from magi.state import models as M
from magi.state import not_tested as NT
from magi.state import paths as P
from magi.state import rows as RW
from magi.state import supports as SU
from magi.state.leases import PROVIDED_FOUND_ON
from magi.state.secret_gate import shown_cred
from magi.state.store import EventStore
from magi.state.tracks import host_of

ACCOUNTS_SHOWN: Final = 6           # of one foothold; the rest are counted
OTHERS_SHOWN: Final = 5             # the other records of a step
BARE_SHOWN: Final = 4               # the networks named in which nothing is held, those with the most hosts in reach first
UNTRIED_SHOWN: Final = 10           # of a host: the accounts never tried there, and as many things left untested
KINDS: Final = ("access", "secret", "effect", "goal")      # of what a way goes through, and what it may end at
BYS: Final = ("link", "record", "credential", "support")    # who says where a step starts (`footholds.Step.by`)
# how a step was gained that no session described: the client gave the secret, it was made from another, found with what the step
# starts at, or used to get in; the place is behind a tunnel
HOWS: Final = ("given", "made", "found", "used", "tunnel")
# what proves a step: how far the proof of the accepted finding went, `finding` where that holds no checked one, `pending` while it
# awaits its review, and without a finding whether the access was checked or rests on a session's word
PROOFS: Final = (*M.PROOF_SHOWS, "finding", "pending", "checked", "word")


class _Names:
    """What the steps of one page are called: each thing's id, and what the page says of it."""

    def __init__(self, st: Mapping) -> None:
        self.st, self._creds = st, AC.cred_names(st)

    def cred(self, ref: str) -> AC.CredName:
        """The name of credential `ref`. One that only a link names is withheld by the number of the first that does."""
        if ref not in self._creds:
            shown = shown_cred({"cred": ref})[0]
            n = next((n for n, x in enumerate(self.st["attack_chain"], 1) if x.get("credential") == ref), 0)
            self._creds[ref] = AC.CredName(shown if shown == ref else f"withheld link {n}", shown, None)
        return self._creds[ref]

    def id(self, g: FH.Gain) -> str:
        if isinstance(g, FH.Foothold):
            return f"{g.level} {g.host} {g.service}".rstrip()
        return f"secret {self.cred(g.credential).id}" if isinstance(g, FH.Secret) else g.finding

    def of(self, g: FH.Gain) -> dict[str, Any]:
        """`service` is "" for the machine itself, and for what stands on no service."""
        if isinstance(g, FH.Foothold):
            return {"kind": "access", "host": g.host, "service": FH.place_text(g), "level": g.level}
        if isinstance(g, FH.Secret):
            c, name = RW.find(self.st["cred_approvals"], "cred", g.credential) or {}, self.cred(g.credential)
            return {"kind": "secret", "host": _place_of(c.get("found_on") or ""), "service": "", "type": c.get("type"), "user": name.user, "ref": name.ref}
        f = RW.find(self.st["findings"], "id", g.finding) or {}
        return {"kind": "effect", "host": (f.get("hosts") or [host_of(f.get("scope_item") or "")])[0], "service": "", "title": f.get("title") or g.finding}

    def how(self, s: FH.Step) -> str:
        """How step `s`, which no link tells in words, was gained."""
        if s.by == "support":
            return "tunnel"
        if isinstance(s.at, FH.Secret):
            return "given" if s.by == "record" and s.start is None else "made" if isinstance(s.start, FH.Secret) else "found" if s.by else ""
        return "used" if isinstance(s.start, FH.Secret) else ""

    def told(self, s: FH.Step, finding: str) -> dict[str, Any]:
        """Who says where step `s` starts and how it was gained."""
        link = self.st["attack_chain"][s.link - 1] if s.link else {}
        return {"by": s.by, "via": link.get("via") or "", "how": self.how(s), "finding": finding or None,
                "used": self.cred(s.credential).ref if s.credential else None}


def _place_of(found_on: str) -> str:
    """Where a secret was found, by the first word of its record: a host, a repository or a page; "" for one the client gave."""
    if found_on == PROVIDED_FOUND_ON:
        return ""
    word = next(iter(found_on.split()), "")
    return word if "/" in word else A.host_of(word) or word


def _proof(st: Mapping, finding: str, claimed: bool | None) -> str | None:
    """What proves a step. `claimed` is None for a secret, which needs no proof of its own."""
    if (f := RW.find(st["findings"], "id", finding)) is not None:
        return F.proof_grade(f) or "finding" if F.accepted(f) else "pending"
    return None if claimed is None else "word" if claimed else "checked"


def _when(store: EventStore, steps: Iterable[FH.Step]) -> dict[int, str]:
    return {e["seq"]: e["ts"] for e in store.log.events_at(s.seq for s in steps if s.seq)}


def _who(accounts: tuple[str, ...]) -> dict[str, Any]:
    return {"accounts": list(accounts[:ACCOUNTS_SHOWN]), "more": max(0, len(accounts) - ACCOUNTS_SHOWN)}


# ---------------------------------------------------------------- Path

def path(store: EventStore) -> dict[str, Any]:
    """The ways to the ends. A step names the one it starts at by its `id`; `start` is None for one from outside, where `by` is set,
    and for one nobody knows, where it is ""."""
    st, mp = store.state, store.map
    p, name = P.paths(st, mp), _Names(st)
    ts = _when(store, [s for x in p.steps for s in (x.step, *x.others[:OTHERS_SHOWN])])
    effects = {e.reached[0].at: RW.find(st["findings"], "id", e.id) or {} for e in p.ends if e.kind == "effect"}

    def step(x: P.Shown) -> dict[str, Any]:
        s, end = x.step, effects.get(x.step.at)
        return {"id": name.id(s.at), **name.of(s.at), **_who(x.accounts), "claimed": x.claimed, "lost": x.lost,
                "start": s.start and name.id(s.start), "skipped": x.skipped, **name.told(s, x.finding),
                "proof": _proof(st, x.finding, None if isinstance(s.at, FH.Secret) else x.claimed), "at": ts.get(s.seq, ""),
                "end": end and {"severity": end["severity"], "title": end.get("title") or end["id"], "finding": end["id"]},
                "others": {"total": len(x.others), "shown": [
                    {"start": o.start and name.of(o.start), "at": ts.get(o.seq, ""), **name.told(o, _named(st, o))} for o in x.others[:OTHERS_SHOWN]]}}

    def goal(e: P.End) -> dict[str, Any]:
        return {"id": e.id, "text": (GL.find(st, e.id) or {}).get("text") or e.id, "note": e.note, "left": e.left,
                "reached": [{"step": r.at and name.id(r.at), "result": r.result, "worked_out": r.worked_out} for r in e.reached]}
    return {"steps": [step(x) for x in p.steps], "goals": [goal(e) for e in p.ends if e.kind == "goal"],
            "more_ends": p.more_ends, "folded": len(p.folded), "others": {"accesses": len(p.others), "hosts": len({s.at[0] for s in p.others})},
            "open_goals": p.open_goals, "awaiting": p.awaiting, "undemonstrated": p.undemonstrated}


def _named(st: Mapping, s: FH.Step) -> str:
    return (st["attack_chain"][s.link - 1].get("finding") or "") if s.link else ""


def apart(store: EventStore) -> dict[str, list[dict[str, Any]]]:
    """What Path counts and does not draw: the accesses on no way shown, host by host, and the steps in the folded middle of one."""
    st, mp = store.state, store.map
    p, name = P.paths(st, mp), _Names(st)
    held = {h.at: h for h in FH.held(st, mp)}

    def line(s: FH.Step) -> dict[str, Any]:
        h = held.get(s.at) if isinstance(s.at, FH.Foothold) else None
        return {"id": name.id(s.at), **name.of(s.at), **_who(h.accounts if h else ()), "claimed": h is not None and h.claimed, "lost": h.lost if h else ""}
    hosts = {s.at[0]: n for n, s in reversed([*enumerate(p.others)])}
    return {"others": [line(s) for s in sorted(p.others, key=lambda s: hosts[s.at[0]])], "folded": [line(s) for s in p.folded]}


def undrawn(st: Mapping) -> list[tuple[int, dict]]:
    """The links, each with its number, that no view draws: those taken back, and those recorded without the places they join."""
    ended = CH.ended(st)
    drawn = {n for n, x in CH.crossed(st) if CH.ends(x) in ended}
    return [(n, link) for n, link in CH.links(st, waiting=True) if n not in drawn]


# ---------------------------------------------------------------- Hosts

def several(st: Mapping, mp: Mapping) -> bool:
    """Whether footholds stand or stood on more than one host, which is what Hosts is for."""
    return len({h.at.host for h in FH.held(st, mp)}) > 1


class _Hop(NamedTuple):
    """A step into an access, from the access before it."""
    step: FH.Step
    at: FH.Foothold
    start: FH.Foothold | None       # None for the outside, or where nobody knows
    between: list[FH.Gain]          # the secrets and effects that led from the one to the other
    known: bool                     # somebody says where it starts


def _hops(w: FH.Ways) -> list[_Hop]:
    out = list[_Hop]()
    for s in w.every:
        if not isinstance(s.at, FH.Foothold):
            continue
        before: list[FH.Step] = []
        for b in reversed(w.way(s.start) if s.start is not None and not isinstance(s.start, FH.Foothold) else []):
            if isinstance(b.at, FH.Foothold):
                break
            before.insert(0, b)
        first = before[0] if before else s
        start = w.way(first.start)[-1].at if isinstance(first.start, FH.Foothold) else None       # the access shown for it
        out.append(_Hop(s, s.at, start if isinstance(start, FH.Foothold) else None, [b.at for b in before], start is not None or first.by != ""))
    return out


def hosts(store: EventStore) -> dict[str, Any]:
    """The map. Hosts and networks come in the order in which something was first held there, the footholds of a host the
    strongest first, and steps by time. A host's `way` names the steps to its strongest foothold by their place in `steps`."""
    st, mp = store.state, store.map
    w, name, every = FH.Ways(st, mp), _Names(st), FH.held(st, mp)
    on: dict[str, list[FH.Held]] = {}
    for h in every:
        on.setdefault(h.at.host, []).append(h)
    on = {host: _by_strength(of) for host, of in on.items()}
    told = [x for x in _hops(w) if x.known]
    network, owed, machines = _networks(st), _open(st, mp, on), AC.machines(st, mp, on)
    known, into = {x.at for x in told}, dict[FH.Gain | None, int]()
    for n, x in sorted(enumerate(told), key=lambda x: x[1].step.by != "link"):
        into.setdefault(x.at, n)
    stood, when = {h.at: h for h in every}, _when(store, [x.step for x in told])

    def way(to: FH.Foothold) -> list[int]:
        out, at = list[int](), cast(FH.Gain | None, w.way(to)[-1].at)
        while at in into and into[at] not in out:
            out.append(into[at])
            at = told[into[at]].start
        return out[::-1]

    def step(x: _Hop) -> dict[str, Any]:
        h, made = stood.get(x.at), _named(st, x.step)
        return {"from": x.start and _place(x.start), "to": _place(x.at), "between": [name.of(g) for g in x.between], **name.told(x.step, made),
                "proof": _proof(st, made, h is None or h.claimed), "at": when.get(x.step.seq, "")}
    boxes = [{"key": host, "names": _names(machines[host]), "network": network(host), "open": len(owed.get(host, ())),
              "footholds": [{**_place(h.at), **_who(h.accounts), "claimed": h.claimed, "shown": h.shown, "doubt": h.doubt, "since": h.since_ts,
                             "lost": h.lost, "known": h.at in known} for h in of],
              "way": way(of[0].at)} for host, of in on.items()]
    return {"hosts": boxes, "steps": [step(x) for x in told], **_counted(st, mp, network, [b["key"] for b in boxes])}


def _by_strength(of: Iterable[FH.Held]) -> list[FH.Held]:
    """The footholds of one host: what stands first, then the machine before a service of it, then by strength."""
    return sorted(FH.strongest(of), key=lambda h: (h.lost != "", h.at.service != ""))


def _names(m: AC.Machine) -> list[str]:
    """What else the machine goes by: its host names as recorded, then its other addresses."""
    given = dict.fromkeys(n for h in m.hosts for n in h.get("hostnames") or ())
    return [n for n in (*given, *sorted(m.called - {A.hostname(n) for n in given})) if A.hostname(n) != m.key]


def _place(f: FH.Foothold) -> dict[str, str]:
    """`service` is "" for the machine itself."""
    return {"host": f.host, "service": FH.place_text(f), "level": f.level}


def _networks(st: Mapping) -> Callable[[str], str]:
    """The network a host is grouped under: the smallest that a support or the scope names for it, else the /24 or /64 of its
    address, or the domain above its name; "" for a name without one."""
    named: dict[tuple[int, int], set[object]] = {}
    scope = [(x["kind"], x["value"]) for x in st.get("scope") or () if x["section"] == "in"]
    for text in (*(net for s in st.get(SU.SECTION) or () for net in s["nets"]), *(value for kind, value in scope if kind == "cidr")):
        if (n := A.network(text)) is not None and n.num_addresses > 1:
            named.setdefault((n.version, n.prefixlen), set()).add(n)
    lengths = sorted({n for _, n in named}, reverse=True)
    domains = sorted({A.hostname(value).removeprefix("*.") for kind, value in scope if kind in A.NAMES_UNDER}, key=len, reverse=True)

    def of_address(a: IPv4Address | IPv6Address) -> str:
        held = (net for n in lengths if (a.version, n) in named and (net := ip_network((a, n), strict=False)) in named[a.version, n])
        return str(next(held, None) or ip_network((a, 24 if a.version == 4 else 64), strict=False))

    def of(host: str) -> str:
        if (a := A.address(host)) is not None:
            return of_address(a)
        above = host if A.registered(host) == host and "." in host else host.partition(".")[2]
        return next((d for d in domains if A.in_domain(host, d)), above)
    return of


def _counted(st: dict, mp: Mapping, network: Callable[[str], str], drawn: Collection[str]) -> dict[str, Any]:
    """The `networks` with a box (`drawn`, the hosts that have one) and how the run stands with their hosts, each once; then
    those with none (`bare`), of which the rest are counted together."""
    rows = [h for r in st["coverage"] if (h := RW.own_host(st, r["scope_item"])) is not None]
    nets: dict[str, Counter[str]] = {network(h): Counter() for h in drawn}
    for host, stands in FH.sorted_hosts(st, mp, [*drawn, *rows, *RW.hostnames(mp)]).items():
        nets.setdefault(network(host), Counter())[stands] += 1

    def told(by: Mapping[str, int]) -> dict[str, int]:
        return {k.replace(" ", "_"): by[k] for k in FH.STANDINGS}
    boxed = {network(h) for h in drawn}
    bare = sorted(((n, by) for n, by in nets.items() if n not in boxed), key=lambda x: (-x[1]["reached"], -x[1].total(), x[0]))
    return {"networks": [{"name": n, **told(by)} for n, by in nets.items() if n in boxed],
            "bare": [{"name": n, **told(by)} for n, by in bare[:BARE_SHOWN]],
            "rest": {"networks": len(bare[BARE_SHOWN:]), **told(sum((by for _, by in bare[BARE_SHOWN:]), Counter[str]()))}}


def _open(st: dict, mp: Mapping, hosts: Collection[str]) -> dict[str, list[Mapping[str, Any]]]:
    """What each of `hosts` still owes: the facets, leads among them, that its rows hold open or waiting."""
    rows = {si: h for r in st["coverage"] if (h := RW.own_host(st, si := r["scope_item"])) is not None}
    at, leads = AC.machines(st, mp, rows.values()), FC.leads_by_row(st)
    out: dict[str, list[Mapping[str, Any]]] = {}
    for si, h in rows.items():
        if (key := at[h].key) in hosts:
            out.setdefault(key, []).extend(f for f, s in FC.states(st, si, mp, leads=leads) if s in FC.OWES)
    return out


def left(store: EventStore, host: str) -> dict[str, Any]:
    """What is left on machine `host`, by its key: the names of what is `open`, then what nobody tried, the credentials that got in
    elsewhere (`untried`) and the gaps of its work (`gaps`). A gap that an open thing tells already is left out."""
    st, mp = store.state, store.map
    if (machine := AC.machines(st, mp, (host,)).get(host)) is None:
        return {"open": [], **{k: {"total": 0, "shown": []} for k in ("untried", "gaps")}}
    owed, names = _open(st, mp, (host,)).get(host, []), AC.cred_names(st)
    tried = AC.tried(st, mp)
    here = {w["cred"] for w in tried if AC.host_key(w["host"]) in machine.called}
    here |= {c["cred"] for c in st["cred_approvals"] if not machine.called.isdisjoint(map(AC.host_key, c.get("suspected_on") or ()))}
    untried = [{"cred": names[c].ref, "user": names[c].user} for c in AC.by_cred(tried) if c in names and c not in here]
    told = {f["id"] for f in owed}
    gaps = [g.line(refs=False) for h in NT.not_tested(store, st, mp).hosts if AC.host_key(h.host) in machine.called
            for part, of in h.parts.items() if part != "tried" for g in of if told.isdisjoint(g.refs)]
    return {"open": [FC.shown_name(f) or f["id"] for f in owed],
            "untried": {"total": len(untried), "shown": untried[:UNTRIED_SHOWN]}, "gaps": {"total": len(gaps), "shown": gaps[:UNTRIED_SHOWN]}}
