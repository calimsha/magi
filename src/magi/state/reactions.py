"""The records that what the ledger holds makes due, and that the coordinator's pass makes.

- A reopen (`coverage.revisit`) of a closed row: a dead end of the row was met, or a CVE of a product its host runs was
  proved on another host, after the row was done. A row reopens once for each dead end or CVE, and never when the
  operator closed it. `coordinator/checklists.py` finds the reopens for steps a row never held.
- The return of a login turn (`account.release`), once its holder recorded a session of the account after taking it.
- An allow (`scope.rule`) for a host that ctf auto-scope counted. A deny stands, and an allow the operator withdrew is
  not given again.
- A `scope` gate for a contact that the pod's gateway refused (`refusals`). These alone are read from the gateway's
  record, since the pass before; the others are due from the snapshot until they are recorded."""
from __future__ import annotations

from collections.abc import Callable, Collection, Iterable, Mapping
from typing import TYPE_CHECKING, Any, Literal, NamedTuple

from magi.addresses import in_domain

from . import closures as CL
from . import cve_tries as CT
from . import dead_ends as DE
from . import gate_ask as GA
from . import leases as LS
from . import lifecycle as LC
from . import tracks as TR
from .rows import find

if TYPE_CHECKING:
    from .fold.map import Cves

# what a rule does about a refusal: it admits what is `unlisted`, it opens a `shared` address past the web, and it
# changes nothing where only a tunnel leads there (`unrouted`), where the gateway let nothing through (`closed`) or
# refused by a reason no rule lifts (`kept`)
RefusalKind = Literal["unlisted", "shared", "unrouted", "closed", "kept"]


class Refusal(NamedTuple):
    """A destination the pod's gateway refused."""
    kind: RefusalKind
    reason: str                 # in the gateway's words
    dst: str
    port: int
    names: tuple[str, ...]


def due(st: dict[str, Any], mp: Mapping, cves: Cves) -> list[dict[str, Any]]:
    """The reopens and the returns of login turns that are due in snapshot `st` and its map, one event each. The first reopen of a
    row is the only one, since the row is open then."""
    again: dict[str, dict[str, Any]] = {}
    for ev in (*_reopens(st), *({"kind": "coverage.revisit", "scope_item": si, "key": cve, "reason": "cve"}
                                for si, cve in CT.reopens(st, mp, cves))):
        again.setdefault(ev["scope_item"], ev)
    return [*again.values(), *_turns(st)]


# the last coverage section read, the lent list itself, and its closed rows
_kept: tuple[Any, dict[str, tuple[int, dict]]] | None = None


def _closed(st: Mapping[str, Any]) -> dict[str, tuple[int, dict]]:
    """The closed rows of `st` that are no container: scope item -> (its position in the section, the row). Snapshots
    share the frozen section until an event touches it, so the kept answer holds while the section is that object."""
    global _kept
    cov = st["coverage"]
    if (kept := _kept) is not None and kept[0] is cov:
        return kept[1]
    hosts = TR.containers(st)
    built = {si: (at, r) for at, r in enumerate(cov) if LC.done(r) and (si := r["scope_item"]) not in hosts}
    _kept = (cov, built)
    return built


def _reopens(st: Mapping[str, Any]) -> list[dict[str, Any]]:
    closed = _closed(st)
    found: list[tuple[int, int, dict[str, Any]]] = []       # (row position, the dead end's position, event)
    for at, d in enumerate(st["dead_ends"]):
        if d.get("status") != DE.MET or (hit := closed.get(d.get("target"))) is None:
            continue
        pos, r = hit
        # a picked host's row is its scout's alone: its lead is open again, and he picks it again
        if not LC.set_aside(r) and not TR.hostless(st, r["scope_item"]) and not any(g["cred"] == d["id"] for g in r.get("revisits", [])) \
                and int(d.get("met_after") or -1) > int(r.get("done_after") or 0):
            found.append((pos, at, {"kind": "coverage.revisit", "scope_item": r["scope_item"], "key": d["id"],
                                    "reason": "condition"}))
    return [ev for *_, ev in sorted(found, key=lambda f: f[:2])]


def scopes(st: Mapping[str, Any], adds: Callable[[str], bool]) -> list[dict[str, Any]]:
    """An allow for each counted host that no rule, allow or deny, names and that the terms in force add on contact
    (`adds`). `adds` must say no to a host whose allow the operator withdrew (`modes.undeclared`)."""
    ruled = {r["host"] for r in st.get("scope_rules") or ()}
    return [{"kind": "scope.rule", "host": c["host"], "action": "allow", "note": f"ctf auto-scope: reached by {c['by']}"}
            for c in st.get("scope_counted") or () if c["host"] not in ruled and adds(c["host"])]


def refusals(st: Mapping[str, Any], refused: Iterable[Refusal], asked: Collection[str]) -> list[dict[str, Any]]:
    """The `scope` gates due for what the gateway `refused`: a name under a domain of the scope, or an address that a
    name in scope shares with others. A destination `asked` about before gets no second gate."""
    admits, excludes = CL.covered(st, "in", "allow"), CL.excluded(st)
    domains = {TR.hostkey(x["value"]).removeprefix("*.") for x in st.get("scope") or ()
               if x["section"] == "in" and x["kind"] in ("host", "url", "domain", "ad_domain")}
    due: dict[str, str] = {}
    for r in refused:
        if r.kind == "shared" and (bears := [n for n in r.names if admits(n) and not excludes(n)]):
            due.setdefault(r.dst, f"contact {r.dst} on port {r.port}, which the gateway refused: {', '.join(bears)} "
                                     "shares that address with others, so its web alone is open. An allow opens the address whole")
        elif r.kind == "unlisted":
            due |= {n: f"contact {n}, which the gateway refused: a name under a domain of the scope that no entry covers"
                    for n in r.names if n not in due and any(in_domain(n, d) for d in domains)}
    return [GA.gate("scope", "coordinator", step, host=host) for host, step in due.items()
            if host not in asked and not admits(host) and not excludes(host)]


def _turns(st: Mapping[str, Any]) -> list[dict[str, Any]]:
    out = []
    for a in st["accounts"]:
        if not (si := a.get("lease")) or (c := find(st["cred_approvals"], "cred", a["cred"])) is None:
            continue
        if LS.state(st, c) != LS.SINGLE:
            continue
        leased = int(a.get("leased_after") or 0)
        if any(s.get("session_by") == si and int(s.get("session_after") or -1) > leased for s in LS.sessions(st, c)):
            out.append({"kind": "account.release", "cred": a["cred"], "scope_item": si})
    return out
