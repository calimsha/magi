"""Dead ends as the fold and the briefs read them: the statuses, the id, which rows' sessions one reaches, and
which are claims. `docs/architecture/stages.md` tells what a session does with one (Dead ends).

  standing     settled: recorded as no claim, confirmed by another session, or the one that confirms a claim
  claimed      one session's word, until a dead end another session records `confirms` it
  refuted      a finding disproves it (`refuted_by`): an open route, and nothing confirms or lapses it
  lifted       the operator lifted it, since the harness, the network or a wrong premise failed: an open route
  met          the record `met_by` met its `unless` condition number `met`: an open route

Unconfirmed is a list and no status: a claim that a fresh session it was offered to ended without confirming.
Its recorder's handler row holds it, no later brief lists it, and a later confirmation still makes it
stand."""
from __future__ import annotations

from collections.abc import Collection, Iterable, Mapping
from typing import Any, Final, Literal

from magi.redaction import looks_like_secret

from . import attempts as AT
from .rows import names_of
from .secret_gate import shown_cred
from .tracks import host_of, split

DeadStatus = Literal["standing", "claimed", "refuted", "lifted", "met"]

STANDING: Final = "standing"
CLAIMED: Final = "claimed"
UNCONFIRMED: Final = "unconfirmed"     # the list of the claims a fresh session ended without confirming
REFUTED: Final = "refuted"
LIFTED: Final = "lifted"           # the operator lifted it: a harness, network or premise failure, not the target
MET: Final = "met"                 # a record met a condition it named: an open route again
OPEN: Final = (REFUTED, LIFTED, MET)    # the open routes: never listed as exhausted
CONDITIONAL: Final = "conditional"      # the list of the conditional dead ends (`listed`), whatever their status
CREDENTIAL: Final = "credential "       # what `met_by` opens with when a credential met it, before its reference
LISTS: Final[tuple[str, ...]] = (STANDING, CLAIMED, UNCONFIRMED, REFUTED, LIFTED, MET, CONDITIONAL)   # `listed`'s
SHOWN_MAX: Final = 12       # the most dead ends of one list a brief shows, so also the claims a fresh session is offered
JUDGEMENT: Final = "judgement"      # what a condition waits for that somebody has to judge (`models.WaitKind`)
CLIENT: Final = "client"            # whose judgement it is, where the client alone can give it (`models.JudgedBy`)
_JUDGED: Final[Mapping[str, str]] = {CLIENT: "the client's", "depth": "a request roe.depth refuses", "block": "the host refuses us"}
_GIVES: Final[Mapping[str, str]] = {"logs-in": "logs in at", "runs": "runs commands on", "administers": "administers"}

def dead_end_id(n: int) -> str:
    """The id of the `n`th dead end recorded (1-based)."""
    return f"DE-{n}"


def on_row(d: dict, si: str) -> bool:
    """Dead end `d` names one of row `si`'s own names (`rows.names_of`)."""
    return d.get("target") in names_of(si)


def reaches(d: dict, si: str) -> bool:
    """A session on row `si` is shown dead end `d`: it is on the row (`on_row`), it is on a host row and `d` names one of
    its tracks (the host row's own session after its tracks: its consolidation stage), or it generalizes."""
    on_track = split(si)[1] is None and split(d.get("target") or "")[0] in names_of(si)
    return on_row(d, si) or on_track or bool(d.get("generalizes"))


def conditional(d: dict) -> bool:
    """Dead end `d` is closed only until a record meets one of its `unless` conditions: no open route (`OPEN`) yet."""
    return bool(d.get("unless")) and d.get("status") not in OPEN


def by_id(st: dict, de_id: str) -> dict | None:
    """The dead end `de_id` names (`dead_end_id`: its place in `dead_ends`), None when none does."""
    n = int(de_id.removeprefix("DE-")) if de_id.startswith("DE-") and de_id[3:].isdigit() else 0
    des = st.get("dead_ends") or ()
    return des[n - 1] if 0 < n <= len(des) and des[n - 1].get("id") == de_id else None


def unconfirmed(st: dict, ds: Iterable[dict] | None = None) -> frozenset[str]:
    """The ids of the dead ends of `ds` (every one by default) that are unconfirmed claims, as the handler
    rows of their recorders list them."""
    claims = [d for d in (st["dead_ends"] if ds is None else ds) if d.get("status") == CLAIMED and d.get("recorder_row")]
    if not claims:
        return frozenset()
    listed_ids = {i for h in st.get("handlers") or () for i in h.get("unconfirmed") or ()}
    return frozenset(d["id"] for d in claims if d.get("id") in listed_ids)


def listed(d: dict, lapsed: Collection[str] = frozenset()) -> str | None:
    """The list dead end `d` belongs to in a brief or a view: `CONDITIONAL` while it is conditional, UNCONFIRMED for a
    claim `lapsed` names (`unconfirmed`), else its status."""
    if conditional(d):
        return CONDITIONAL
    return UNCONFIRMED if d.get("status") == CLAIMED and d.get("id") in lapsed else d.get("status")


def closes(d: dict) -> bool:
    """Dead end `d` closes its route under no condition: neither an open route nor conditional."""
    return listed(d) not in (*OPEN, CONDITIONAL)


def conditions(d: Mapping) -> list[tuple[int, str, Mapping[str, Any]]]:
    """Dead end `d`'s conditions: the number a meeting names one by, its sentence and what it waits for (`models.Wait`),
    nobody's judgement where the ledger holds no entry for it."""
    held = {w["condition"]: w for w in d.get("awaits") or ()}
    return [(n, u, held.get(n, {"kind": JUDGEMENT})) for n, u in enumerate(d.get("unless") or (), 1)]


def unless_words(d: Mapping) -> str:
    """Dead end `d`'s conditions, each under its number with what it waits for."""
    return "; ".join(f"({n}) {u} [{wait_words(w)}]" for n, u, w in conditions(d))


def questions(d: Mapping) -> list[str]:
    """The conditions of dead end `d` that are the client's to judge."""
    return [u for _, u, w in conditions(d) if w.get("of") == CLIENT]


def wait_words(w: Mapping) -> str:
    """What `w` (`models.Wait`) waits for: its kind, then `wait_detail`."""
    return ": ".join(filter(None, (w["kind"], wait_detail(w))))


def wait_detail(w: Mapping) -> str:
    """What `w` says beside its kind, "" for a judgement of nobody's. An account or a service that reads as a secret is
    withheld."""
    def shown(field: str) -> str:
        return w[field] if looks_like_secret(w[field]) is None else f"{field} withheld"
    host = w.get("host")
    if w["kind"] == "right":
        who = (shown("account") if w.get("account") else "any account") + (f" of {w['realm']}" if w.get("realm") else "")
        of = {"host": f"{host} itself", "service": f"{shown('service') if w.get('service') else 'a service'} of {host}"}
        return f"{who} {_GIVES[w['right']]} {of.get(w.get('at') or '', host or 'any host')}"
    if w["kind"] == "port":
        return f"{w['port']}/{w['proto']} open on {host}"
    return host or _JUDGED.get(w.get("of") or "", "")


def named(d: Mapping) -> list[str]:
    """What dead end `d` names of its target row: the subject its condition closes, by name (`facet`), then its facets, by
    id (`facets`)."""
    return list(dict.fromkeys([*([d["facet"]] if d.get("facet") else []), *(d.get("facets") or ())]))


def dormant(st: dict, si: str) -> dict[str, list[dict]]:
    """What the conditional dead ends of coverage row `si` name (`named`) -> those that name it, in ledger
    order. It reopens only when none is left: each met, refuted or lifted."""
    out: dict[str, list[dict]] = {}
    for d in st.get("dead_ends") or ():
        if d.get("target") == si and conditional(d):
            for f in named(d):
                out.setdefault(f, []).append(d)
    return out


def holding(st: Mapping, si: str, label: str, cve: str | None) -> list[dict]:
    """The conditional dead ends that hold back a try of row `si` under `label`, about CVE `cve`. One naming a
    step by its id holds back its own row's tries alone: the CVE of a step is not read here."""
    host = host_of(si)
    return [d for d in st.get("dead_ends") or () if conditional(d) and host_of(d["target"]) == host and any(
        d["target"] == si and AT.same_name(n, label) or cve is not None and AT.canonical_cve(n) == cve for n in named(d))]


def waiting_words(waits: list[dict]) -> str:
    """The conditional dead ends `waits` that keep one facet dormant, each with its numbered conditions."""
    return "; ".join(f"{d['id']} unless {unless_words(d)}" for d in waits)


def of_host(d: dict, si: str) -> bool:
    """Dead end `d` is on the host of row `si`: on its host row or on one of that row's tracks."""
    return split(d.get("target") or "")[0] in names_of(host_of(si))


def shown(st: dict, si: str, status: str) -> list[dict]:
    """The dead ends listed under `status` (`listed`, the lapsed claims read for the claims: `unconfirmed`) a session
    on row `si` is shown (`reaches`), newest first."""
    seen = [d for d in st["dead_ends"] if reaches(d, si)]
    lapsed = unconfirmed(st, seen) if status == CLAIMED else frozenset()
    return [d for d in seen if listed(d, lapsed) == status][::-1]


def is_claim(st: dict, deadend_kind: str) -> bool:
    """A dead end of `deadend_kind` recorded on this engagement is a claim: a structural one, and any while the setting
    `dead_end_claims` in force is `every`."""
    return deadend_kind == "structural" or st["engagement"]["dead_end_claims"] == "every"


def unknown(st: dict, de_ids: list[str]) -> list[str]:
    """The ids of `de_ids` that name no dead end."""
    known = {d.get("id") for d in st["dead_ends"]}
    return [i for i in de_ids if i not in known]


def refute(st: dict, de_ids: list[str], finding_id: str) -> list[str]:
    """Mark each dead end of `de_ids` refuted by `finding_id` (`refuted_by`); the ids changed, in `de_ids` order (an id
    naming no dead end, or one refuted already, changes nothing)."""
    changed = []
    for d in st["dead_ends"]:
        if d.get("id") in de_ids and d["status"] != REFUTED:
            d["status"], d["refuted_by"] = REFUTED, finding_id
            changed.append(d["id"])
    return sorted(changed, key=de_ids.index)


def met_by(d: Mapping) -> str | None:
    """The record that met dead end `d`, None while none did: the id of a finding or a lead, a fact and where it is, or a
    credential by its reference as a brief shows it (`shown_cred`)."""
    by = d.get("met_by")
    return f"{CREDENTIAL}{shown_cred({'cred': by.removeprefix(CREDENTIAL)})[0]}" if by and by.startswith(CREDENTIAL) else by


def status_of(d: dict, lapsed: Collection[str] = frozenset()) -> str:
    """Dead end `d`'s status in words, with what decided it; `lapsed`: the unconfirmed claims
    (`unconfirmed`)."""
    if conditional(d):
        return f"closed unless {unless_words(d)}"
    if d["status"] == MET:
        return f"open again: ({d['met']}) {d['unless'][d['met'] - 1]} — met by {met_by(d)}"
    if d["status"] == REFUTED:
        return f"refuted by {d['refuted_by']}"
    if d["status"] == LIFTED:
        return f"lifted by the operator ({d.get('lifted_by') or '?'})"
    return str(listed(d, lapsed))
