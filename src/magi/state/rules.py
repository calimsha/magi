"""The empty snapshot a ledger starts from, and the protocol invariants over its handlers and coverage rows. A write
that breaks one is refused."""
from __future__ import annotations

from collections.abc import Iterable
from typing import Any

from . import lifecycle as LC
from . import tracks as TR
from .knobs import KNOBS
from .refusal import Refused

CHECKPOINT_EVERY = 40     # `spawns_used` between two checkpoints: fresh sessions, and stages begun in a resumed one

STATE_SKEL: dict[str, Any] = {
    "engagement": {"slug": "", "container": "", "work": None, "owner": None, "dir": "", "mode": "supervised",
                   "dead_end_claims": "structural"},
    # the two counters, then each knob at its start, in force until a `setting.set` says otherwise
    "control": {"spawns_used": 0, "last_checkpoint_at": 0, **{k: kn.start for k, kn in KNOBS.items()}},
    "handlers": [], "coverage": [], "findings": [], "dead_ends": [],
    "cred_approvals": [], "accounts": [], "gates": {"open": []}, "attack_chain": [],
    "last_seq": 0,
}
MAP_SKEL: dict[str, Any] = {"hosts": [], "components": []}


def check_protocol(st: dict, coverage: Iterable[dict] | None = None) -> None:
    """Refuses a snapshot that breaks an invariant. `coverage`: the coverage rows to check, by default every one."""
    for h in st["handlers"]:
        # a session aside has no objective to show: the row's own stage stands, or it has none yet
        if h.get("status") == "active" and not (h.get("objective") or "").strip() and not h.get("aside"):
            raise Refused(f"handlers[{h['scope_item']}] active without an objective")

    for r in st["coverage"] if coverage is None else coverage:
        if why := LC.invariant_breach(r):
            raise Refused(f"coverage[{r.get('scope_item')}] {why}")

    live: dict[str, list[str]] = {}
    n = 0
    for h in st["handlers"]:
        if h.get("status") != "active":
            continue
        si = h["scope_item"]
        host = TR.handler_host(st, si)
        if why := TR.admits(st, live, si):
            raise Refused(f"{si} cannot run beside {', '.join(live[host])} on host {host}: {why}")
        live.setdefault(host, []).append(si)
        n += 1

    cap = st["control"]["max_concurrent_handlers"]
    if n > cap:
        raise Refused(f"{n} active handlers > max_concurrent_handlers={cap}")
