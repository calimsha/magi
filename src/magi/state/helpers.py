"""Helper bookings, read from the snapshot's `helpers` section. A booking goes by its id (`<scope item>|<role>-<n>`). It
opens with the `helper.spawn` of whoever books it and ends with the coordinator's `helper.return`.

A product counts as looked up only by a cve booking, of any row, that ended by its hand-back and names the product's
label (`P1`) among those it researched. A booking holds no product: which one a label stands for is read from the facet
on the row it was booked on (`listed_facet`)."""
from __future__ import annotations

import re
from collections.abc import Iterable, Mapping, Sequence
from typing import Any, Final, NamedTuple

from . import models as M
from .cve import is_cve_fact, recorded_cve
from .frozen import FrozenList, rows_by
from .rows import find

HELPERS: Final = "helpers"
RUNNING: Final = "running"
RETURNED: Final = "returned"
# endings of a booking
HANDBACK: Final = "handback"
REFUSAL: Final = "refusal"             # its last model refused it
NOT_STARTED: Final = "not_started"     # the run's admission turned it away before its first session
COORDINATOR: Final = "coordinator"     # `by` of the coordinator's own booking
# the endings not counted against `fold.helpers.A_SESSION`: nothing ran, or the binding failed the helper
_FREE: Final = frozenset({"error", "empty_turn", REFUSAL, NOT_STARTED})
_FACT_KINDS: Final = ("map.upsert_host", "map.upsert_component")


def bookings(st: Mapping[str, Any], si: str | None = None) -> list[dict]:
    """The bookings of row `si`, or all, in the order they were made."""
    held = st.get(HELPERS) or ()
    return list(held if si is None else rows_by(held, "scope_item", si))


def booking(st: Mapping[str, Any], hid: str) -> dict | None:
    return next(iter(rows_by(st.get(HELPERS) or (), "id", hid)), None)


def running(st: Mapping[str, Any], si: str | None = None) -> list[dict]:
    """The bookings with no return yet, of row `si` or all."""
    rows = rows_by(st.get(HELPERS) or (), "status", RUNNING) if si is None else bookings(st, si)
    return [b for b in rows if b["status"] == RUNNING]


def booker(actor: str) -> str:
    return actor.removeprefix("worker:")


def holder(st: Mapping[str, Any], host: str) -> str | None:
    """The id of the running booking, of any row, whose screen session is on `host`."""
    return next((b["id"] for b in running(st) if b["asked"].get("surface") == host), None)


def charged(st: Mapping[str, Any], by: str) -> int:
    """How many bookings of handler session `by` count against its `fold.helpers.A_SESSION`."""
    return sum(b["by"] == by and b.get("ending") not in _FREE for b in bookings(st))


def listed(facets: Iterable[Mapping[str, Any]]) -> list[dict]:
    """`facets` as a booking lists them, each under its label."""
    return [{"id": f["id"], "label": f"P{n}"} for n, f in enumerate(facets, 1)]


def next_id(st: Mapping[str, Any], si: str, role: str) -> str:
    """The id of row `si`'s next booking of `role`, one past the highest in the ledger: a restart gives none twice."""
    pat = re.compile(rf"{re.escape(si)}\|{re.escape(role)}-([0-9]+)")
    top = max((int(m.group(1)) for b in st.get(HELPERS) or () if (m := pat.fullmatch(b["id"]))), default=0)
    return f"{si}|{role}-{top + 1}"


def labels(b: Mapping[str, Any]) -> dict[str, str]:
    """Label -> facet id of booking `b`."""
    return {f["label"]: f["id"] for f in (b.get("asked") or {}).get("facets") or ()}


def stray(b: Mapping[str, Any], said: Iterable[str]) -> list[str]:
    """The labels of `said` that booking `b` does not hold."""
    held = labels(b)
    return [x for x in said if x not in held]


def listed_facet(st: Mapping[str, Any], b: Mapping[str, Any], fid: str) -> dict | None:
    """The facet that booking `b` lists as `fid`, even when it was withdrawn since."""
    row = find(st.get("coverage") or (), "scope_item", b["scope_item"])
    return find((row or {}).get("facets") or (), "id", fid)


class Lookup(NamedTuple):
    """One product that a cve booking lists, under `label`, and the product's facet."""
    booking: Mapping[str, Any]
    label: str
    facet: Mapping[str, Any]

    @property
    def running(self) -> bool:
        return self.booking["status"] == RUNNING

    @property
    def answered(self) -> bool:
        """Whether it looked the product up: it handed back and names the label among those it researched."""
        return self.booking.get("ending") == HANDBACK and self.label in (self.booking.get("researched") or ())

    @property
    def failed(self) -> bool:
        """Whether it returned without having looked the product up. One that never started has not failed."""
        return not (self.running or self.answered or self.booking.get("ending") == NOT_STARTED)

    @property
    def ended(self) -> str:
        """How a lookup that `failed` ended, in words."""
        how = self.booking["ending"]
        return f"{self.booking['id']} ({'handed back without its label' if how == HANDBACK else how})"


type Lookups = Mapping[str, Sequence[Lookup]]

_kept: tuple[object, object, Lookups] | None = None        # the bookings and the coverage walked last, with the result


def lookups(st: Mapping[str, Any]) -> Lookups:
    """Product key -> its lookups, of any row, in the order they were booked. The walk of a frozen snapshot is kept
    until a record moves one of its two sections; one that is being written is walked each time."""
    global _kept
    held, rows = st.get(HELPERS) or (), st.get("coverage") or ()
    if (kept := _kept) is not None and kept[0] is held and kept[1] is rows:
        return kept[2]
    built = _walk_lookups(st)
    if isinstance(held, FrozenList) and isinstance(rows, FrozenList):
        _kept = held, rows, built
    return built


def _walk_lookups(st: Mapping[str, Any]) -> Lookups:
    out: dict[str, list[Lookup]] = {}
    for b in bookings(st):
        if b["role"] != "cve":
            continue
        for label, fid in labels(b).items():
            if (f := listed_facet(st, b, fid)) is not None and (key := (f.get("subject") or {}).get("key")):
                out.setdefault(key, []).append(Lookup(b, label, f))
    return out


def sessions(looked: Iterable[Lookup]) -> list[str]:
    """The sessions of a product's lookups, however each ended: the CVE facts they recorded are the product's."""
    return [w for x in looked for w in x.booking.get("sessions") or ()]


def newest_cves(looked: Iterable[Lookup], by_session: Mapping[str, Iterable[Mapping[str, Any]]]) -> dict[str, Mapping[str, Any]]:
    """CVE id -> its newest record by the lookups of one product. `by_session` holds the CVE facts of their sessions."""
    return {f["what"]: f for w in sessions(looked) for f in by_session.get(w, ())}


def exploitable(looked: Iterable[Lookup], by_session: Mapping[str, Iterable[Mapping[str, Any]]]) -> dict[str, Mapping[str, Any]]:
    """Those of `newest_cves` that owe a try, since they have exploit code."""
    return {cve: f for cve, f in newest_cves(looked, by_session).items()
            if (x := recorded_cve(f)) is not None and x["exploit"] != "none"}


def recorded(events: Iterable[Mapping[str, Any]]) -> M.HelperRecorded:
    """What `events`, those that a booking's sessions recorded, come to."""
    kinds: dict[str, int] = {}
    cves: dict[str, None] = {}
    first = last = None
    for e in events:
        kinds[e["kind"]] = kinds.get(e["kind"], 0) + 1
        first, last = first or e["seq"], e["seq"]
        if e["kind"] in _FACT_KINDS:
            for x in e.get("facts") or ():
                what = (x.get("what") if isinstance(x, Mapping) else str(x).split("=", 1)[0]) or ""
                if is_cve_fact(what.strip()):
                    cves[what.strip().upper()] = None
    return M.HelperRecorded(kinds=kinds, cves=list(cves), first=first, last=last)


def told(b: Mapping[str, Any], ret: Mapping[str, Any]) -> str:
    """What `helper_wait` answers of booking `b` with the return `ret`. A model's refusal is not worded to the handler:
    the operator reads it in the coordinator's log."""
    hid, ending = b["id"], b["ending"]
    if ending == M.HELPER_CUT:
        return (f"{hid} [cut] ended with its run before a hand-back; it had recorded: "
                f"{recorded_words(b.get('recorded'))}. Spawn another helper if you still need its work")
    if ending == REFUSAL:
        return f"{hid} [stopped] stopped before a hand-back; continue without it or spawn another helper"
    summary, blocked = ret.get("summary") or "", ret.get("blocked_on")
    if not ret.get("handback"):
        return f"{hid} [{ending}] (no hand-back) {summary}"
    return f"{hid} [{ending}] " + "\n".join(x for x in (summary, f"blocked_on: {blocked}" if blocked else "") if x)


def recorded_words(r: Mapping[str, Any] | None) -> str:
    """What a booking's sessions recorded, in a few words."""
    kinds = (r or {}).get("kinds") or {}
    if not kinds:
        return "nothing recorded"
    words = ", ".join(f"{n} {k}" for k, n in sorted(kinds.items()))
    cves = (r or {}).get("cves") or ()
    return words + (f"; CVEs {', '.join(cves)}" if cves else "")
