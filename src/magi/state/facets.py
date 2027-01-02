"""A coverage row's facets: the list of what the row must settle, and the one reader of it.
`docs/architecture/stages.md` tells what closes one and what a verdict waits for (Attempts and facets).

A facet is closed by a fact in a shape, by a ledger record (`RECORDS`) or by an attempt (`closer`). Its state
is one of `STATES` (`standing`). Withdrawn and ruled out are folded from the record that decided them, but for
the ruling out of a product, which holds on every row that names it (`product_ruling`); all else is read at
each ask from what was recorded since the facet's last reopen (`since`).

A lead is no entry of a row's `facets`: it is a findings row, and the row that owes it (`owing`) reads it as a
facet that goes by its findings id (`lead_facet`). Nor is a session's own subject (`attempts.loose`), which
blocks nothing."""
from __future__ import annotations

import hashlib
import re
from collections.abc import Collection, Iterable, Mapping, Sequence
from dataclasses import dataclass
from typing import TYPE_CHECKING, Final, Literal, NamedTuple, get_args

from magi.addresses import hostname
from magi.redaction import looks_like_secret

from . import attempts as AT
from . import chain_links as CL
from . import dead_ends as DE
from . import facts as FT
from . import helpers as HS
from . import lifecycle as LC
from . import models as M
from . import pipeline_runs as RN
from . import placement as PL
from . import replies as RP
from . import tracks as TR
from .findings import (
    DETACHED,
    LEAD,
    instance_facts,
    instances_and_entries,
    is_lead,
    lead_name,
    lead_origin,
    proof_grade,
)
from .frozen import FrozenList, freeze, rows_by
from .refusal import Refused
from .rows import find, hosts_of, is_map_host, machine, names_of, own_host, port_at
from .text import cut, short_name

if TYPE_CHECKING:
    from .instances import Instances
    from .store import EventStore

OPEN: Final = "open"
WAITING: Final = "waiting"
CLOSED: Final = "closed"
RULED_OUT: Final = "ruled-out"
DORMANT: Final = "dormant"
WITHDRAWN: Final = "withdrawn"
STATES: Final = (OPEN, WAITING, CLOSED, RULED_OUT, DORMANT, WITHDRAWN)
OWES: Final = (OPEN, WAITING)

Audience = Literal["operator", "session", "planner"]
RULED: Final = ("rule-out", "product", "accept", "refuse", "reopen")    # how a ruling was made (`ruling.how`)
FOR_PRODUCT: Final = "product"      # how `ruling` gives one that rules a facet out for the product it is about
_BY_PRODUCT: Final = "for its product on {row} ({facet}) by the {by} ({why})"      # where it was given, and by whom
# a state's word, the same for every audience
WORDS: Final[Mapping[str, str]] = {OPEN: "open", WAITING: "waiting for a ruling", CLOSED: "closed",
                                   RULED_OUT: "ruled out", DORMANT: "dormant", WITHDRAWN: "withdrawn"}
# What an audience reads after the word: of a waiting facet what a session said, of any other its ruling. An accepted
# "does not apply" keeps the session's words as its `reason`, so no cell of the planner's holds one (I5).
WHY: Final[Mapping[Audience, Mapping[str, str]]] = {
    "operator": {WAITING: "said not to apply ({why}): {reason}",
                 "rule-out": "by the {by} ({why}): {reason}",
                 FOR_PRODUCT: f"{_BY_PRODUCT}: {{reason}}",
                 "accept": "by the {by}, accepting its \"does not apply\" ({why}): {reason}",
                 "refuse": "\"does not apply\" refused by the {by}: {reason}",
                 "reopen": "reopened by the {by}: {reason}"},
    "session": {WAITING: "— leave it",
                "rule-out": "({reason}) — leave it",
                FOR_PRODUCT: f"{_BY_PRODUCT} — leave it",      # a reason is about the row it was given on
                "accept": "({reason}) — leave it",
                "refuse": "your \"does not apply\" was refused: {reason}",
                "reopen": "reopened by the {by}: {reason}"},
    "planner": {WAITING: "said not to apply ({why})",
                "rule-out": "by the {by} ({why})",
                FOR_PRODUCT: _BY_PRODUCT,
                "accept": "by the {by}, accepting its \"does not apply\" ({why})",
                "refuse": "\"does not apply\" refused by the {by}",
                "reopen": "reopened by the {by}"},
}

ORIGINS: Final = get_args(M.FacetOrigin)
PHASES: Final = get_args(M.FacetPhase)
WHEN: Final = ("os", "service", "web", "tls", "has", "facet")
CHAIN_LINK: Final = "chain-link"
NUMBER: Final = "facet_number"      # the projection of the highest `FT-<n>` given (`highest`, `fold/facets.py`)
# a `record` closer -> the `per` of the facets it may close
RECORDS: Final[Mapping[str, tuple[str, ...]]] = {"ports-versioned": ("row",), CHAIN_LINK: ("account",),
                                                 "directory": ("domain",), "research": ("product",),
                                                 "run": ("seed",), "certificate": ("port",)}
MAP_RECORDS: Final = frozenset({"ports-versioned", "certificate", CHAIN_LINK})      # the records read over the map (`record_holds`)
LEAD_ORIGINS: Final = ("session", "planner", "operator")
FACET_ID = re.compile(r"FT-(\d+)")
_COUNT = re.compile(r"\d{1,9}")
_VERSION = re.compile(r"\d+(?:\.\d+)*")
# the characters bound the list as a whole: an answer about the row is a fact of its host, which every brief prints whole
_NAMES_MAX, _NAMES_CHARS, _VERSION_MAX = 40, 4800, 80
WHY_SHOWN = 300             # characters of a ruling's reason, or of a rank's, in a text that lists many
_FLAG = ("yes", "no")
# a port's notes that say it could not be identified, which `ports-versioned` takes in place of a product or version
_UNIDENTIFIED = re.compile(r"\b(?:unidentified|unrecogni[sz]ed|(?:could|can) ?not (?:be )?identif\w*|"
                           r"not identified|no banner)", re.IGNORECASE)
_POD_PREFIXES = ("evidence/", "loot/")


def highest(rows: Iterable[Mapping]) -> int:
    """The highest `n` of the ids `FT-<n>` that the facets of coverage rows `rows` hold, 0 for none. Rows and facets are
    never removed, so no number past that of all rows was given."""
    return max((int(m.group(1)) for r in rows for f in r.get("facets") or ()
                if (m := FACET_ID.fullmatch(str(f.get("id") or "")))), default=0)


def of(row: Mapping | None) -> list[dict]:
    """Row `row`'s facets, in the order they opened."""
    return list((row or {}).get("facets") or ())


def get(row: Mapping | None, ref: str) -> dict | None:
    """The facet of `row` that `ref` names (`named`)."""
    return named(of(row), ref)


def named(fs: Sequence[dict], ref: str) -> dict | None:
    """The facet of `fs` that `ref` names: by its id, else the first whose name compares equal (`attempts.same_name`)."""
    return find(fs, "id", ref) or next((f for f in fs if AT.same_name(f.get("name") or "", ref)), None)


def row_of(st: Mapping, si: str) -> dict | None:
    return find(st.get("coverage") or (), "scope_item", si)


CLOSERS = ("fact", "record", "attempt")     # what `closer` returns


def closer(f: Mapping) -> str:
    """What closes facet `f`: `fact`, `record` or `attempt` (a facet with no closer stamped)."""
    c = f.get("closes") or {}
    return "fact" if c.get("fact") else "record" if c.get("record") else "attempt"


def declared(f: Mapping) -> bool:
    """Facet `f` was opened by content, from a declaration."""
    return f.get("origin") == "content"


def recon(f: Mapping) -> bool:
    """Facet `f` is a declared step of the recon."""
    return declared(f) and (f.get("decl") or {}).get("phase") == "recon"


def by_run(f: Mapping) -> bool:
    """Facet `f` is a step the record of its pipeline's run closes, a step about a seed: the harness's alone, no session
    runs it, answers it or says it does not apply."""
    return (f.get("closes") or {}).get("record") == "run"


def _digest(text: str) -> str:
    return "sha256:" + hashlib.sha256(text.encode()).hexdigest()


def subject_key(key: str, said: str, under: str = "") -> str:
    """The key a step keeps of the subject `under` + `key`, whose words as written are `said`: that to the letter or, where
    either reads as a secret or the key is too long, the digest of `key` after `under`, else of the whole."""
    def stands(kept: str) -> bool:
        return len(kept) <= M.FACET_SUBJECT_MAX and looks_like_secret(kept) is None
    whole = under + key
    if stands(whole) and looks_like_secret(said) is None:
        return whole
    return kept if stands(kept := under + _digest(key)) else _digest(whole)


def subject_words(row: Mapping, key: str) -> str:
    """What a text calls the subject a step of `row` keeps under `key` (`subject_key`): the key, or the step's label
    where the key holds a digest."""
    if "sha256:" not in key:
        return key
    return next((f["subject"]["label"] for f in of(row) if (f.get("subject") or {}).get("key") == key), key)


def product(f: Mapping) -> str:
    """The key of the product facet `f` waits for a lookup of (closed by the record `research`); empty for any other."""
    return f["subject"]["key"] if (f.get("closes") or {}).get("record") == "research" else ""


def is_lead_facet(f: Mapping) -> bool:
    """Facet `f` is a lead: opened on a claim by a session's `record_lead`, the planner or the operator."""
    return f.get("origin") in LEAD_ORIGINS and bool(f.get("claim"))


def why_words(how: str, record: Mapping, audience: Audience, most: int = WHY_SHOWN) -> str:
    """`record`, a ruling made `how` (`ruling`) or (`how` WAITING) a session's "does not apply", as `audience` reads it
    after the facet's state, its reason within `most` characters."""
    return WHY[audience][how].format_map({**record, "reason": cut(record.get("reason") or "", most)})


# ---------------------------------------------------------------- state


def since(f: Mapping) -> int:
    """The position before which what was recorded of facet `f` counts for nothing: its last reopen, refusal
    of its "does not apply" or change of closer; 0 while none."""
    return int((f.get("superseded") or {}).get("after") or 0)


def tries_since(row: Mapping | None, f: Mapping | None = None) -> int:
    """The position before which an exhaustion of facet `f` of `row` (None: a session's own subject) closes
    nothing: the later of the facet's `since` and the operator's last reopen of the exhausted subjects."""
    return max(since(f or {}), int((row or {}).get("tries_after") or 0))


def standing(st: dict, si: str, f: Mapping, mp: Mapping | None = None) -> str:
    """Facet `f` of row `si`'s state (`STATES`). `mp`, the map, reads the closers that read it (a `record` over the
    map, a fact on the row's map host); without it they read open."""
    folded = f.get("state")
    if folded == WITHDRAWN:
        return WITHDRAWN
    how = closer(f)
    if how == "attempt":
        return settled(st, si, f).state
    a, at = AT.on(st, si, f), since(f)
    if folded == RULED_OUT:
        return CLOSED if AT.achieved(a, at) else RULED_OUT   # a ruling holds no achieving record back
    if how == "record":
        closed = record_holds(st, si, f, mp) and not _record_superseded(st, si, f, mp)
        if not closed and product_ruling(st, product(f)) is not None:
            return RULED_OUT
    else:
        closed = (answers(si, f, a.get("answer"), at) or (mp is not None and _fact_on_map(st, si, f, mp))
                  or ran(st, si, f) is not None)
    if closed:
        return CLOSED
    if waits_for_testing(st, f):
        return DORMANT
    said = a.get("said")
    return WAITING if said is not None and said.get("after", 0) >= at else OPEN


def waits_for_testing(st: Mapping, f: Mapping) -> bool:
    """The run only looks, and facet `f` names a pipeline that does more (`Pipeline.depth`): nothing may settle it before
    `roe.depth` is `testing`, so it is owed by nobody and holds nothing."""
    from .holds import recon as looks  # `holds` reads the run's phase, which reads the facets

    return (f.get("decl") or {}).get("depth") == "testing" and looks(st)


def product_ruling(st: Mapping, key: str) -> dict | None:
    """The ruling that rules product `key` out on every row that names it, with the `row` and `facet` it was
    given on. An accepted "does not apply" is none: a session's words hold for its own row."""
    return next(({**r, "how": FOR_PRODUCT, "row": x.booking["scope_item"], "facet": x.facet["id"]}
                 for x in HS.lookups(st).get(key, ())
                 if x.facet.get("state") == RULED_OUT and (r := x.facet["ruling"])["how"] == "rule-out"), None)


def ruling(st: Mapping, f: Mapping, state: str) -> Mapping:
    """The ruling in force on facet `f`, which stands `state`: its product's (`product_ruling`) when that alone rules it
    out, else its own newest; empty when it has neither."""
    return (product_ruling(st, product(f)) if state == RULED_OUT != f.get("state") else f.get("ruling")) or {}


def reopened_on(st: dict, mp: Mapping, si: str, fid: str) -> tuple[str, str]:
    """The row and the facet a reopen of facet `fid` of row `si` is recorded on: those the ruling in force on it was given
    on (`ruling`), which for its product's is where a lookup was booked, and `si` and `fid` themselves otherwise."""
    given = next((ruling(st, f, s) for f, s in states(st, si, mp) if f.get("id") == fid), {})
    return given.get("row", si), given.get("facet", fid)


def answers(si: str, f: Mapping, answer: Mapping | None, at: int = 0) -> bool:
    """Answer `answer` closes facet `f` of row `si`, which a fact closes: a session of that row gave it after
    position `at`, in the facet's shape and the fact registry's, and named its evidence file."""
    c = f.get("closes") or {}
    if not (answer and c.get("fact") and answer.get("row") == si and answer.get("evidence")
            and answer.get("after", 0) >= at):
        return False
    return shape_refusal(c, answer.get("value") or "") is None and registered(f, answer.get("value") or "")


def registered(f: Mapping, value: str | Sequence[str]) -> bool:
    """`value`, as an answer of facet `f`, is in the shape the fact registry admits for its fact's name: always for a
    facet about anything but the row, whose answer lays no map fact (`lays`)."""
    return _unregistered(f, value) is None


def lays(st: dict, si: str, fid: str, value: str | Sequence[str]) -> str | None:
    """The registry's name of the fact an answer `value` to facet `fid` lays on the map host of row `si`; None
    where the facet is not about the row, no fact closes it, or the value is out of shape."""
    f = get(row_of(st, si), fid) or {}
    c = f.get("closes") or {}
    if ((f.get("subject") or {}).get("per") != "row" or not c.get("fact") or shape_refusal(c, value) is not None
            or not registered(f, value)):
        return None
    return FT.name(c["fact"])


def _unregistered(f: Mapping, value: str | Sequence[str]) -> str | None:
    """Why `value` is not in the shape the fact registry admits for facet `f`'s fact (`registered`); None when it is."""
    if (f.get("subject") or {}).get("per") != "row":
        return None
    try:
        FT.check(FT.name((f.get("closes") or {}).get("fact") or ""), value if isinstance(value, str) else ", ".join(value))
    except Refused as e:
        return str(e)
    return None


class Settled(NamedTuple):
    """How a facet an attempt closes stands (`settled`): its state, the record that gives it (none while it is open) and
    whether that record proves it, which for the step of a CVE says the host is vulnerable."""
    state: str
    record: Mapping | None = None
    proof: bool = False


def settled(st: Mapping, si: str, f: Mapping) -> Settled:
    """How facet `f` of row `si` stands as an attempt closes it: the first reading below that holds. A
    declared step is read on every row of its host, any other facet on its own row alone."""
    at, old, tries = since(f), f.get("superseded") or {}, tries_of(st, si, f)
    if (won := max((a for a in tries if AT.achieved(a, at)), key=lambda a: a["achieved_after"], default=None)) is not None:
        return Settled(CLOSED, won, True)
    if f.get("state") == RULED_OUT:         # a ruling holds no achieving record back
        return Settled(RULED_OUT, f.get("ruling"))
    found, ended = naming(st, si, f)
    proof = next((r for r in found if r.get("review") != "reject" and r["id"] not in (old.get("findings") or ())), None)
    if proof is None and not old.get("proven"):
        proof = proven(st, f)
    if proof is not None:
        return Settled(CLOSED, proof, True)
    closed = next((a for a in tries if AT.exhausted(a, tries_since(row_of(st, a["scope_item"]), f))), None)
    if closed is None:
        closed = next((d for d in ended if DE.closes(d) and d.get("id") not in (old.get("dead_ends") or ())), None)
    if closed is not None:
        return Settled(CLOSED, closed)
    waits = waits_on(st, si, f)
    return Settled(DORMANT, waits[0]) if waits else Settled(OPEN)


def settled_words(st: Mapping, si: str, f: Mapping) -> str:
    """The record that closes facet `f` of row `si` or keeps it dormant (`settled`), as a session reads it: a try by its
    label and its row, a finding or a dead end by its id."""
    state, record, proof = settled(st, si, f)
    if state == DORMANT:
        return f"closed by {DE.waiting_words(waits_on(st, si, f))}"
    by = record or {}
    return f"{'met' if proof else 'closed'} by " + (by.get("id") or f"the try {by.get('facet')!r} on {by.get('scope_item')}")


def cve_of(f: Mapping) -> str | None:
    """The CVE facet `f` is about, canonical; None for a facet about anything else."""
    about = f.get("subject") or {}
    return AT.canonical_cve(about.get("key") or "") if about.get("per") == "cve" else None


def cve_step(st: Mapping, si: str, cve: str) -> dict:
    """The step about CVE `cve` in force on row `si`, which works its host; where none is, one of the CVE alone, whose
    tries `settled` reads the same."""
    return next((f for f in of(row_of(st, si)) if cve_of(f) == cve and f.get("state") != WITHDRAWN),
                {"origin": "content", "subject": {"per": "cve", "key": cve, "label": cve}})


def _rows_on(st: Mapping, si: str, f: Mapping) -> list[str]:
    """The rows whose records of tries, findings and dead ends are read for facet `f` of row `si`: every row of its host
    for a declared step (`tracks.host_rows`), its own for any other."""
    return [r["scope_item"] for r in TR.host_rows(st, si)] if declared(f) else [si]


def tries_of(st: Mapping, si: str, f: Mapping) -> list[dict]:
    """The rows of `attempts` that are of facet `f` of row `si` (`_rows_on`): under its id, about the CVE it is about
    (`attempts.cves_of`) or, on `si` itself, under a name that compares equal to its own."""
    fid, cve = f.get("id"), cve_of(f)
    return [a for r in _rows_on(st, si, f) for a in AT.of(st, r)
            if (AT.names(a, f) if r == si else a.get("facet") == fid) or cve is not None and cve in AT.cves_of(a)]


def naming(st: Mapping, si: str, f: Mapping) -> tuple[list[dict], list[dict]]:
    """The findings and the dead ends recorded from a row of `_rows_on` that name facet `f` of row `si` by its
    id, whatever became of them. A finding's `facets` are [recording row, facet id, record]."""
    rows, fid = _rows_on(st, si, f), f.get("id")
    return ([r for r in _leads(st).naming if any(i == fid and by in rows for by, i, *_ in r["facets"])],
            [d for r in rows for d in rows_by(st.get("dead_ends") or (), "target", r) if fid in (d.get("facets") or ())])


def waits_on(st: Mapping, si: str, f: Mapping) -> list[dict]:
    """The conditional dead ends that keep facet `f` of row `si` dormant until each is met, refuted or lifted:
    they name its id, its CVE, the label of a try of it on their row or, on `si` itself, its name."""
    out: list[dict] = []
    for r in _rows_on(st, si, f):
        if waits := [d for d in rows_by(st.get("dead_ends") or (), "target", r) if DE.conditional(d)]:
            names = {f.get("id"), cve_of(f), f.get("name") if r == si else None,
                     *(a["facet"] for a in tries_of(st, si, f) if a["scope_item"] == r)}
            out += [d for d in waits if not names.isdisjoint(DE.named(d))]
    return out


def proven(st: Mapping, f: Mapping) -> dict | None:
    """The findings row facet `f` goes by the id of (a site lead's, an imported one's) once it is proven: no longer a
    lead, and not rejected. None otherwise."""
    if not str(f.get("id") or "").startswith("F-"):
        return None
    row = find(st.get("findings") or (), "id", f.get("id"))
    return row if row is not None and row.get("review") not in (LEAD, "reject") else None


def _directory(st: Mapping, f: Mapping) -> Mapping:
    """The directory of the domain facet `f` is about, {} for one the ledger holds none of."""
    key = f["subject"]["key"].lower()
    return next((d for d in st.get("directory") or () if subject_key(d["domain"], d["domain"]) == key), {})


def record_holds(st: dict, si: str, f: Mapping, mp: Mapping | None) -> bool:
    """The ledger holds the record that facet `f`'s `record` closer names (`RECORDS`), read now; without `mp`
    the records over the map (`MAP_RECORDS`) read as missing."""
    record = (f.get("closes") or {}).get("record")
    if _by(f) == CHAIN_LINK:
        return mp is not None and bool(_links(st, si, f, mp))
    if record == "directory":
        d = _directory(st, f)
        return bool(d.get("users") and d.get("groups"))
    if record == "research":
        return bool(_looked_up_by(st, f))
    if record == "run":
        return (run := run_of(st, si, f)) is not None and run.closes and run.seq > since(f)
    if record == "certificate" and mp is not None:
        return bool(_certificates(st, si, f, mp))
    if record == "ports-versioned" and mp is not None:
        ports = [p for h in machine(st, mp, si) for p in h.get("ports") or () if p.get("state") == "open"]
        return bool(ports) and all((p.get("service") and (p.get("product") or p.get("version")))
                                   or _UNIDENTIFIED.search(p.get("notes") or "") for p in ports)
    return False


def _links(st: Mapping, si: str, f: Mapping, mp: Mapping) -> list[str]:
    """The confirmed links that settle facet `f` of row `si`, by their ends and technique: those that end where the account it is about
    runs commands on the row's machine, and of older ledgers those recorded from a row of `_rows_on` that name its id."""
    from . import access as AC  # which asks this module for the key of a subject
    rows, key = _rows_on(st, si, f), (f.get("subject") or {}).get("key") or ""
    keys = {hostname(h) for h in PL.machine(st, {*names_of(si), *(h["host"] for h in hosts_of(mp, si, lists=False))})}
    ends = CL.ended(st)

    def ends_there(x: Mapping) -> bool:
        end = (ends.get(CL.ends(x)) or {}).get("end") or {}
        if hostname(end.get("host") or "") not in keys or end.get("service") or end["level"] not in ("runs", "administers"):
            return False
        if who := end.get("account"):
            return key == subject_key(AC.key_named(st, keys, who), who)
        return bool(ref := x.get("credential")) and key == subject_key(ref, ref)
    return sorted(f"{x['from']}>{x['to']} via {x['via']}" for _, x in CL.standing(st) if x.get("status") == "confirmed" and (
        ends_there(x) or any(i == f["id"] and by in rows for by, i in x.get("facets") or ())))


def _certificates(st: Mapping, si: str, f: Mapping, mp: Mapping) -> list[str]:
    """What the map's facts say of the certificate of the port facet `f` is about, whoever read it (`replies.certificate`)."""
    at, name = port_at(f["subject"]["key"])
    return sorted(x["value"] for h in machine(st, mp, si) if (is_map_host(h, si) if at is None else h["host"] == at)
                  for x in h.get("facts") or ()
                  if (held := RP.certificate(x["what"], x["value"])) is not None and str(held[0]) == name.partition("/")[0])


def _looked_up_by(st: Mapping, f: Mapping) -> list[str]:
    """The bookings that looked up the product facet `f` is about, by id."""
    return [x.booking["id"] for x in HS.lookups(st).get(f["subject"]["key"], ()) if x.answered]


def lookups_failed(st: Mapping, key: str) -> list[HS.Lookup]:
    """The lookups of product `key` that failed (`helpers.Lookup.failed`), on any row, each while the facet it was booked
    for was not reopened since (`since`)."""
    return [x for x in HS.lookups(st).get(key, ()) if x.failed and x.booking["after_seq"] >= since(x.facet)]


def to_rule(st: dict, key: str) -> HS.Lookup | None:
    """The failed lookup whose facet a ruling out of product `key` is given on: the newest one's that is open or waiting.
    None while a lookup runs or none failed."""
    if any(x.running for x in HS.lookups(st).get(key, ())):
        return None
    return next((x for x in reversed(lookups_failed(st, key))
                 if standing(st, x.booking["scope_item"], x.facet) in OWES), None)


def open_research(st: dict, si: str) -> list[dict]:
    """Row `si`'s open facets the record `research` closes, in the order they opened, at most `FACET_IDS_MAX`: the
    products the coordinator owes a lookup (`coordinator/helpers.py`)."""
    return [f for f in of(row_of(st, si)) if (f.get("closes") or {}).get("record") == "research"
            and standing(st, si, f) == OPEN][:M.FACET_IDS_MAX]


def record_evidence(st: dict, si: str, f: Mapping, mp: Mapping | None) -> str:
    """What the ledger holds now of the record facet `f`'s `record` closer reads, as one text. A reopen keeps
    it: only a change of it closes the facet again (`_record_superseded`)."""
    record = (f.get("closes") or {}).get("record")
    if _by(f) == CHAIN_LINK:
        held: list = _links(st, si, f, mp) if mp is not None else []
    elif record == "directory":
        d = _directory(st, f)
        held = [len(d.get("users") or ()), len(d.get("groups") or ())]
    elif record == "research":
        held = _looked_up_by(st, f)
    elif record == "run":
        held = [run.seq] if (run := run_of(st, si, f)) is not None else []
    elif record == "certificate" and mp is not None:
        held = _certificates(st, si, f, mp)
    elif record == "ports-versioned" and mp is not None:
        held = sorted(f"{p.get('port')}/{p.get('service')}/{p.get('product')}/{p.get('version')}/{p.get('notes')}"
                      for h in machine(st, mp, si) for p in h.get("ports") or () if p.get("state") == "open")
    else:
        held = []
    return repr(held)


def _record_superseded(st: dict, si: str, f: Mapping, mp: Mapping | None) -> bool:
    """The operator's reopen of record facet `f` saw its record hold (`superseded.record`, `record_evidence` then):
    while what the ledger holds of it is unchanged, the record closes it no more."""
    seen = (f.get("superseded") or {}).get("record")
    return seen is not None and seen == record_evidence(st, si, f, mp)


def _fact_on_map(st: Mapping, si: str, f: Mapping, mp: Mapping) -> bool:
    """For a facet about the row: its map host holds a fact of its name in its shape, whoever recorded it. One
    about a port or a product takes its own answer alone, so one subject's answer closes no other."""
    return bool(settling_facts(st, si, f, mp))


def settling_facts(st: Mapping, si: str, f: Mapping, mp: Mapping) -> list[dict]:
    """The map facts that close facet `f` of row `si` (`_fact_on_map`), those a reopen superseded left out."""
    c = f.get("closes") or {}
    if (f.get("subject") or {}).get("per") != "row" or not c.get("fact"):
        return []
    want = FT.key(c.get("fact") or "")
    old = [list(x) for x in (f.get("superseded") or {}).get("facts") or ()]
    return [x for h in machine(st, mp, si) for x in h.get("facts") or ()
            if FT.key(x.get("what") or "") == want and shape_refusal(c, x.get("value") or "") is None
            and [x.get("value"), x.get("timestamp")] not in old]


def shape_refusal(closes: Mapping, value: str | Sequence[str]) -> str | None:
    """Why `value` is not in the shape facet closer `closes` stamps (`models.FacetShape`); None when it is."""
    shape = closes.get("shape")
    if shape == "names":
        names = [value] if isinstance(value, str) else list(value)
        if len(names) > _NAMES_MAX or sum(map(len, names)) > _NAMES_CHARS:
            return f"a list of at most {_NAMES_MAX} names, {_NAMES_CHARS} characters together, empty when there are none"
        return None
    if not isinstance(value, str):
        return f"one value, not a list: the facet's shape is {shape}"
    v = value.strip()
    if shape == "flag" and v.lower() not in _FLAG:
        return "yes or no"
    if shape == "one-of" and v.lower() not in [w.lower() for w in closes.get("values") or ()]:
        return "one of " + ", ".join(closes.get("values") or ())
    if shape == "count" and not _COUNT.fullmatch(v):
        return "a whole number"
    if shape == "version" and (not v or len(v) > _VERSION_MAX or not _VERSION.search(v)):
        return f"at most {_VERSION_MAX} characters holding a dotted number"
    if shape == "path" and not (v.startswith(_POD_PREFIXES) and ".." not in v.split("/")):
        return "a pod reference under evidence/ or loot/"
    if shape == "text" and not (0 < len(v) <= M.SAID_MAX):
        return f"a text of at most {M.SAID_MAX} characters"
    return None


# ---------------------------------------------------------------- the pipeline a step names


def run_of(st: Mapping, si: str, f: Mapping) -> RN.Run | None:
    """The newest run of the pipeline facet `f` of row `si` names (`decl.run`), about its subject and as no account; None
    for a facet that names none and while there is none."""
    name = (f.get("decl") or {}).get("run")
    return RN.get(st, TR.host_of(si), name, (f.get("subject") or {}).get("key", "")) if name else None


def ran(st: Mapping, si: str, f: Mapping) -> RN.Run | None:
    """The run that closes facet `f` of row `si`, one a fact closes; None for none. A run gives a count and no
    name, so a facet that asks for names is a session's while a line of the run's table `differs`."""
    run = run_of(st, si, f)
    if run is None or closer(f) != "fact" or not (run.ran and run.table and run.seq > since(f)):
        return None
    return None if f["closes"].get("shape") == "names" and RN.differing(st, run) else run


def driven(st: Mapping, si: str, f: Mapping) -> bool:
    """Facet `f` of row `si` is the harness's driver's to settle and no session's (`coordinator/driver.py`): it names a
    pipeline whose run is owed or going."""
    if not (f.get("decl") or {}).get("run"):
        return False
    run = run_of(st, si, f)
    return run is None or run.status == "started"


def _run_answer(st: Mapping, si: str, run: RN.Run) -> dict:
    """What run `run` answers the step of row `si` it closes: what its table counts, the table as the evidence."""
    return {"value": RN.counted(st, run), "evidence": run.path, "row": si, "after": run.seq, "run": run.pipeline}


def run_words(st: dict, si: str, f: Mapping) -> str:
    """How the run of the pipeline facet `f` of row `si` names stands, as the facet's line in a brief ends; "" for a facet
    that names none."""
    if not (name := (f.get("decl") or {}).get("run")):
        return ""
    if waits_for_testing(st, f) and standing(st, si, f) != CLOSED:
        return f"{name}: {RN.LOOKS}"
    if (run := ran(st, si, f)) is not None:
        return (f"closed by {name}: {run.path} ({RN.counted(st, run)}); "
                f"artifact_query(artifact=\"{(run.table or '')[:12]}\") reads it")
    if (run := run_of(st, si, f)) is not None and run.ran:
        return (f"{name}: ran{'' if run.seq > since(f) else ' before the reopen'}"
                f"{f': {run.path}' if run.path else ''} ({RN.counted(st, run) if run.table else 'no table'})"
                f"{f'; {run.reason}' if run.reason else ''}")
    return f"{name}: {RN.stands(run)}"


# ---------------------------------------------------------------- what a row's facets hold up


def states(st: dict, si: str, mp: Mapping | None = None, *,
           leads: Mapping[str, Sequence[dict]] | None = None) -> list[tuple[dict, str]]:
    """Every facet of row `si` with its state, in the order they opened, then the leads it owes (`subjects`; `leads`
    the leads of every row, `leads_by_row`, which a caller over many rows reads once)."""
    return [(f, standing(st, si, f, mp)) for f in subjects(st, si, leads)]


def unseen(f: Mapping) -> bool:
    """What closes facet `f` is no part of the snapshot, which reads `f` open whatever stands: a record over the map
    (`MAP_RECORDS`)."""
    return (f.get("closes") or {}).get("record") in MAP_RECORDS


def blocks(f: Mapping) -> bool:
    """Facet `f`, while open or waiting, blocks its row's close as covered by the coordinator and the carrying of a
    hand-back's verdict. A census seed never does."""
    if f.get("origin") == "census":
        return False
    return declared(f) or is_lead_facet(f) or closer(f) != "attempt"


def blocking(st: dict, si: str, mp: Mapping | None = None) -> list[dict]:
    """The facets of row `si` that are open or waiting and block its close as covered and a hand-back's verdict
    (`blocks`)."""
    return [f for f, s in states(st, si, mp) if s in OWES and blocks(f)]


@dataclass(frozen=True)
class Keeps:
    """What keeps a row's stated verdict from being carried and the row from closing covered (`keeps`)."""
    blocking: list[dict]
    leads: list[dict]       # those that owe an answer (`owed`)
    alone: bool             # the facets of the row that count are all ruled out (`ruled_out_alone`)

    @property
    def ids(self) -> list[str]:
        """The ids that hold the verdict: every facet that blocks."""
        return [f["id"] for f in self.blocking]

    @property
    def words(self) -> str:
        """What holds the row, as a refusal and a receipt name it (empty when nothing does): each lead that owes an
        answer by its id and who recorded it, then every other facet that blocks by its id, at most twelve."""
        named = {o["id"] for o in self.leads}
        rest = [f for f in self.blocking if f.get("id") not in named]
        return "; ".join([*([owed_words(self.leads)] if self.leads else []),
                          *([f"facets {ids_words(rest)}"] if rest else [])])


def keeps(st: dict, si: str, mp: Mapping | None = None) -> Keeps:
    """What keeps row `si`'s stated verdict from being carried and the row from closing covered by any actor but the
    operator: the one reading that the admissions of a hand-back, a carry and a close raise from."""
    return Keeps(blocking(st, si, mp), owed(st, si), ruled_out_alone(st, si, mp))


def blocking_words(st: dict, si: str, mp: Mapping | None = None) -> str:
    """What holds row `si` from closing as covered, as a refusal and a receipt name it (`Keeps.words`)."""
    return keeps(st, si, mp).words


def tried(st: dict, si: str, mp: Mapping | None = None) -> list[tuple[dict, str]]:
    """Row `si`'s subjects an attempt closes, each with its state: its facets not withdrawn, then each
    session's own subject (`attempts.loose`) as `{name, ...}`."""
    row = row_of(st, si)
    fs = subjects(st, si)
    sleeping = DE.dormant(st, si)
    out = [(f, s) for f in fs if closer(f) == "attempt" and (s := standing(st, si, f, mp)) != WITHDRAWN]
    at = tries_since(row)
    for a in AT.loose(st, si, fs):
        name = a["facet"]
        s = (CLOSED if AT.achieved(a) or AT.exhausted(a, at) else DORMANT if name in sleeping else OPEN)
        out.append(({"name": name, **a}, s))
    return out


def spent(st: dict, si: str, mp: Mapping | None = None) -> bool:
    """Row `si` has nothing left to try: no subject an attempt closes is owed, nothing blocks the row, and something of
    it waits for a dead end's condition (`_sleeps`) or every such subject closed with none achieved."""
    held = tried(st, si, mp)
    if any(s in OWES for _, s in held) or blocking(st, si, mp):
        return False
    return _sleeps(st, si) or bool(held) and not any(achieved(st, si, f) for f, _ in held)


def _sleeps(st: dict, si: str) -> bool:
    """A conditional dead end of row `si` names something nobody proved since, tried under that name or not."""
    on = {n: _reached(st, si, n, AT.canonical_cve(n)) for n in DE.dormant(st, si)}
    return any(not (settled(st, *at).proof if at else AT.achieved(AT.labelled(st, si, n))) for n, at in on.items())


def achieved(st: dict, si: str, f: Mapping) -> bool:
    """An achieved attempt stands on subject `f` of row `si`, which an attempt closes: a facet, or a session's
    own subject as `tried` gives it."""
    return AT.achieved(f) if "scope_item" in f else any(AT.achieved(a, since(f)) for a in tries_of(st, si, f))


def held(st: Mapping, si: str, f: Mapping) -> dict:
    """What stands of what was recorded of subject `f` of row `si`: its record of `attempts`, less what a
    reopen superseded. The answer of a step a run closed is the run's, unless a session's is newer."""
    own = "scope_item" in f
    a = {k: v for k, v in f.items() if k != "name"} if own else AT.on(st, si, f)
    at = 0 if own else since(f)
    if a.get("achieved") and not AT.achieved(a, at):
        for k in ("achieved", "achieved_after", "goal"):
            a.pop(k, None)
    if "exhausted" in a and not AT.exhausted(a, tries_since(row_of(st, si), None if own else f)):
        a.pop("exhausted")
        a.pop("kind", None)
    for k in ("answer", "said"):
        if a.get(k) and a[k].get("after", 0) < at:
            a.pop(k)
    if (run := None if own else ran(st, si, f)) is not None and (a.get("answer") or {}).get("after", 0) < run.seq:
        a["answer"] = _run_answer(st, si, run)
    return a


def recorded(st: Mapping, si: str) -> list[tuple[dict, dict]]:
    """Row `si`'s subjects something was recorded of, each with what stands of it (`held`): its facets, in the order
    they opened, then each session's own subject (`attempts.loose`, as `{name, ...}`), in the order first recorded."""
    fs = subjects(st, si)
    out = [(f, a) for f in fs if (a := held(st, si, f))]
    for a in AT.loose(st, si, fs):
        own = {"name": a["facet"], **a}
        out.append((own, held(st, si, own)))
    return out


# ---------------------------------------------------------------- what a record did, as its result says it


def _by(f: Mapping) -> str:
    """What closes facet `f` (`closer`), a ledger record by its name."""
    return (f.get("closes") or {}).get("record") or closer(f)


def _by_words(f: Mapping) -> str:
    """What closes facet `f`, as the reply to a record that does not says it."""
    return {"fact": "an answer: record_answer on it", "attempt": "an attempt, a handler's record_attempt on it"}.get(
        _by(f), f"the ledger record {_by(f)}")


def _reached(st: dict, si: str, label: str, cve: str | None) -> tuple[str, dict] | None:
    """The row and the facet a try of row `si` under `label`, about CVE `cve`, is on: the row's own, else a
    declared step of its row or its host's that an attempt closes. None for a session's own subject."""
    if (f := named(subjects(st, si), label)) is not None:
        return si, f
    return next(((r, f) for r in dict.fromkeys((si, TR.host_of(si))) for f in of(row_of(st, r))
                 if declared(f) and _by(f) == "attempt" and f.get("state") != WITHDRAWN
                 and (f["id"] == label or cve is not None and cve_of(f) == cve)), None)


def label_state(st: dict, si: str, label: str, cve: str | None = None) -> str:
    """The state of what a try of row `si` under `label`, about CVE `cve`, is on (`_reached`): its facet's,
    the map unread, else that of a session's own subject, open while nothing was recorded of it."""
    if (on := _reached(st, si, label, cve)) is not None:
        return standing(st, *on)
    a = AT.labelled(st, si, label)
    return CLOSED if AT.achieved(a) or AT.exhausted(a, tries_since(row_of(st, si))) else OPEN


def attempt_words(st: dict, si: str, label: str, outcome: str, was: str, cve: str | None = None) -> str:
    """What an attempt recorded under `label` on row `si` did, read after its write, where the record does not
    say it itself; empty otherwise. `was`: the state before the write (`label_state`)."""
    on = _reached(st, si, label, cve)
    f = on[1] if on is not None else None
    if f is not None and closer(f) != "attempt":
        return f"it closes nothing: {f['id']} is closed by {_by_words(f)}"
    if on is not None and was in (RULED_OUT, WITHDRAWN) and standing(st, *on) != CLOSED:
        return f"it closes nothing: {on[1]['id']} is {WORDS[was]}: pick another facet"
    if was == CLOSED and outcome != "achieved":
        return f"{label!r} was closed already: stop attempting it; pick another success condition"
    if f is None:
        return f"{label!r} names no facet of {si}: a subject of your own, which settles none and blocks nothing"
    return ""


def answer_words(st: dict, si: str, fid: str, kind: str) -> str:
    """What a `facet.answer` or a `facet.waive` (`kind`) on facet `fid` of row `si` did, read after its write, as
    `record_answer`'s result says it: answered (`answers`), or waiting for a ruling; else why it closes nothing."""
    f = find(of(row_of(st, si)), "id", fid)
    if f is None:
        return f"recorded; it settles nothing: {fid} is no facet of {si}"
    s, how = standing(st, si, f), closer(f)
    if kind == "facet.waive":
        if s == WAITING:
            return "waits for a ruling: leave it"
        return "recorded; it changes nothing: " + (
            f"{fid} is closed by an attempt: a step that cannot be taken on it is a structural attempt or a dead end "
            "that names it" if how == "attempt" else f"{fid} is {WORDS[s]}")
    a = held(st, si, f).get("answer") or {}
    if s == CLOSED and answers(si, f, a):
        return "answered"
    if how != "fact":
        why = f"{fid} is closed by {_by_words(f)}"
    elif s in (WITHDRAWN, RULED_OUT):
        why = f"{fid} is {WORDS[s]}"
    elif (shape := shape_refusal(f["closes"], a.get("value") or "")) is not None:
        why = f"{fid} takes {shape}"
    else:
        why = f"{fid} takes {_unregistered(f, a.get('value') or '') or 'an answer from its own row'}"
    return "recorded; it closes nothing: " + why


def waits_for_ruling(st: dict, si: str, mp: Mapping | None = None) -> list[dict]:
    """The facets of row `si` that block it (`blocking`) when every one of them waits for a ruling: the row has no stage
    to run until the planner or the operator rules. Empty otherwise."""
    held = [(f, s) for f, s in states(st, si, mp) if s in OWES and blocks(f)]
    return [f for f, _ in held] if held and all(s == WAITING for _, s in held) else []


def waits_for_run(st: dict, si: str, mp: Mapping | None = None) -> list[dict]:
    """The facets of row `si` that block it (`blocking`) and that the harness's own run settles (`driven`), when every
    other one waits for a ruling: the row has no stage to run until the run ends. Empty otherwise."""
    held = [(f, s) for f, s in states(st, si, mp) if s in OWES and blocks(f)]
    going = [f for f, s in held if s == OPEN and driven(st, si, f)]
    return going if all(s == WAITING for f, s in held if f not in going) else []


def to_work(st: dict, si: str, mp: Mapping | None = None) -> list[dict]:
    """The open facets of row `si` a stage is owed for: not one that blocks nothing (`blocks`) once an attempt tried it,
    nor one the harness's own run settles (`driven`)."""
    return [f for f, s in states(st, si, mp)
            if s == OPEN and (blocks(f) or not AT.on(st, si, f).get("attempts")) and not driven(st, si, f)]


def ruled_out_alone(st: dict, si: str, mp: Mapping | None = None) -> bool:
    """Row `si` holds facets that count, and every one is ruled out: no verdict is carried on rulings alone. A facet
    counts unless it is withdrawn, a census seed, or one that blocks nothing (`blocks`) left open or dormant."""
    held = [s for f, s in states(st, si, mp)
            if s != WITHDRAWN and f.get("origin") != "census" and (blocks(f) or s not in (OPEN, DORMANT))]
    return bool(held) and all(s == RULED_OUT for s in held)


# The kinds of a row's records `stages_on` reads: the starts and hand-backs that bound its stages, and the records of a
# stage on a facet (an attempt, a dead end, an answer, a "does not apply").
STAGE_KINDS: Final = ("handler.spawn", "handler.return", "attempt", "deadend.add", "facet.answer", "facet.waive")


def _on(e: Mapping) -> Iterable[str]:
    """The facets record `e` (of `STAGE_KINDS`, no start or hand-back) is on, by id."""
    if e["kind"] == "deadend.add":
        return e.get("facets") or ()
    return [str(e["facet"])] if e.get("facet") else []


def stages_on(events: Iterable[Mapping]) -> tuple[dict[str, int], tuple[str, ...]]:
    """(Per facet id, how many of a row's own stages named it and ended with no record on it; the facets the
    last ended one named), from the row's `STAGE_KINDS`, oldest first. Only a hand-back ends a stage."""
    counts: dict[str, int] = {}
    named: tuple[str, ...] | None = None
    last: tuple[str, ...] = ()
    touched: set[str] = set()
    for e in events:
        kind = e["kind"]
        if kind == "handler.spawn":
            if e.get("begins"):
                named, touched = tuple(e.get("facets") or ()), set()
        elif kind == "handler.return":
            if named is not None and not e.get("aside") and (e.get("ending") or M.ENDED_HANDBACK) == M.ENDED_HANDBACK:
                for f in named:
                    if f not in touched:
                        counts[f] = counts.get(f, 0) + 1
                named, last = None, named
        elif named is not None:
            touched.update(_on(e))
    return counts, last


def ids_words(fs: Iterable[Mapping], most: int = 12) -> str:
    """At most `most` facets by id, then how many more."""
    ids = [f["id"] for f in fs]
    return ", ".join(ids[:most]) + (f" and {len(ids) - most} more" if len(ids) > most else "")


def ranked(st: dict, *, planner: bool) -> list[str]:
    """The ids of the rank in force (`facet_rank`), in its order: the planner's while a planner directs (`planner`),
    none after the operator's clear or while none directs, when the facets follow in the order recorded."""
    rank = st.get("facet_rank") or ()
    return list(rank[-1].get("ids") or ()) if rank and planner else []


def by_rank[T: tuple[Mapping, str]](st: dict, held: Iterable[T], *, planner: bool) -> list[T]:
    """`held`, facets each with its state, in the rank in force (`ranked`): the ranked ones first in its order, then
    the others in the order they came. What a brief and the planner's reading show of a row's facets."""
    order = {fid: i for i, fid in enumerate(ranked(st, planner=planner))}
    return sorted(held, key=lambda p: order.get(str(p[0].get("id")), len(order)))


FacetOrigin = Literal["ranked", "declared", "lead"]
FacetPlace = FacetOrigin | M.FacetPhase     # a place of `order.facets`: an origin, or the declared steps of one phase
FACET_ORIGINS: tuple[FacetPlace, ...] = ("ranked", "foothold", "recon", "lead", "declared")


def place_names(f: Mapping) -> tuple[str, ...]:
    """What a place of `order.facets` may call facet `f` by, a planner's rank apart: `lead`, or `declared` and its
    phase."""
    if is_lead_facet(f):
        return ("lead",)
    return ("declared", (f.get("decl") or {}).get("phase") or "") if declared(f) else ()


def place(names: Collection[str], places: Sequence[FacetPlace]) -> int:
    """Where in `places` a facet called by `names` (`place_names`) stands: at the first that names it, else after all."""
    return next((i for i, p in enumerate(places) if p in names), len(places))


def in_order(fs: Sequence[dict], ranks: Sequence[str], places: Sequence[FacetPlace] = FACET_ORIGINS) -> list[dict]:
    """Facets `fs` in the order the stage for open facets takes them: by their place (`place`), at `ranked` those
    `ranks` names in its order, at every other by their declaration's phase (`PHASES`), then in the order of `fs`."""
    rank = {i: n for n, i in enumerate(ranks)}
    phases = {p: n for n, p in enumerate(PHASES)}

    def key(at: tuple[int, dict]) -> tuple[int, int, int]:
        n, f = at
        names, ranked = place_names(f), rank.get(f["id"])
        i = place(names if ranked is None else (*names, "ranked"), places)
        if ranked is not None and i < len(places) and places[i] == "ranked":
            return i, ranked, n
        return i, phases.get(names[-1] if names else "", len(phases)), n
    return [f for _, f in sorted(enumerate(fs), key=key)]


def next_open(st: dict, si: str, places: Sequence[FacetPlace], leads: Mapping[str, Sequence[dict]]) -> dict | None:
    """The open facet that blocks row `si` and stands first in `places`, whatever the planner ranked. Left
    out: one the snapshot cannot tell closed (`unseen`) and one the harness's own run settles (`driven`)."""
    fs = [f for f in subjects(st, si, leads) if blocks(f) and not (unseen(f) or driven(st, si, f))]
    return next((f for f in in_order(fs, (), places) if standing(st, si, f) == OPEN), None)


# ---------------------------------------------------------------- leads


def _row_at(st: Mapping, name: str) -> str | None:
    """The row of host `name`: the one written so, else the first live host's row that goes by it, as one declared by a URL."""
    if row_of(st, name) is not None:
        return name
    return next((si for r in st.get("coverage") or () if name in names_of(si := r["scope_item"]) and not TR.is_track(r)
                 and own_host(st, si) is not None), None)


def addressee(st: Mapping, si: str, about: str | None) -> str:
    """The host's row that a lead addressed to row `si` is for: that of host `about`, which it names, else that of the host
    that holds this address, else `si`'s own. A repository keeps its own."""
    host = TR.host_of(si)
    if not TR.kind_of(st, host).leads_home:
        return host
    about = about or host
    return next((row for name in (about, PL.holder(st, about)) if name is not None and (row := _row_at(st, name)) is not None), host)


def owing(st: Mapping, lead: Mapping) -> str | None:
    """The row that owes lead `lead` an answer, read at each ask, so that a row opened for it takes it with no
    record of the lead moved: the first below that holds, None when the ledger has no row of its host."""
    host, slug = TR.split(lead.get("scope_item") or "")
    # the repository's surface it is addressed to; a done one only once its records settle the lead
    if slug is not None and (track := TR.coverage_row(st, TR.track_key(host, slug))) is not None and TR.is_track(track):
        si = track["scope_item"]
        if not LC.done(track) or settled(st, si, facet_on(st, si, lead)).state != OPEN:
            return si
    # its picked host's row: for good when the operator picked this lead, else while its scout is due or runs
    by = lead.get("lead_by") or {}
    on = by.get("on") or ""
    if by.get("picked") and TR.hostless(st, on) or TR.awaits_scout(st, on):
        return on
    # the row opened for it, open or done: a lead never moves back
    if (row := next(iter(rows_by(st["coverage"], "track", TR.lead_slug(lead["id"]))), None)) is not None:
        return row["scope_item"]
    if on and settled(st, on, facet_on(st, on, lead)).state != OPEN:
        return on
    # the row of the host it is for, unless the row it is addressed to settled it
    if (at := addressee(st, host, lead.get("affected"))) != host and (
            row_of(st, host) is None or settled(st, host, facet_on(st, host, lead)).state == OPEN):
        return at
    return host if row_of(st, host) is not None else None


def about(lead: Mapping) -> set[str]:
    """The hosts lead `lead`, or the finding it became, is about: its row's, and the one a lead of a list names."""
    return {TR.host_of(lead.get("scope_item") or ""), lead.get("affected") or ""}


def goes_by(st: Mapping, fid: str) -> dict | None:
    """The findings row that id `fid` names: its own or, once a review folded that into another as a duplicate, the one
    that holds it (`findings.summarize`: `merged`). None for an id the section never held."""
    found = st.get("findings") or ()
    return find(found, "id", fid) or next((f for f in found if fid in instance_facts(f).get("merged", ())), None)


def lead_of(st: Mapping, row: Mapping) -> dict:
    """The findings row, a lead or what it became, of the lead that lead row `row` was opened for (`goes_by`)."""
    f = goes_by(st, TR.lead_id(row["track"]))
    assert f is not None, f"no findings row goes by the lead of {row['track']}"
    return f


def row_name(st: Mapping, row: Mapping) -> str:
    """What a list calls coverage row `row`: a lead's by the lead's id and short name, any other child row by its slug and
    the rest by their scope item."""
    if not TR.is_track(row):
        return row["scope_item"]
    slug = row["track"]
    return f"{TR.lead_id(slug)} {lead_name(lead_of(st, row))}" if TR.is_lead_slug(slug) else slug


def topic_of(st: Mapping, f: Mapping) -> str | None:
    """The topic of findings row `f`: of the lead it is or was, else of the lead its row was opened for (None: neither)."""
    slug = TR.split(f.get("scope_item") or "")[1] or ""
    was = f if f.get("lead_by") or not TR.is_lead_slug(slug) else goes_by(st, TR.lead_id(slug)) or f
    return (was.get("lead_by") or {}).get("topic")


def lead_topics(st: Mapping, lead: Mapping) -> list[str | None]:
    """The topics lead `lead` is worked from: its own, then that of each finding its `source` and `basis` name."""
    by = lead.get("lead_by") or {}
    named = (goes_by(st, b.partition(".")[0]) for b in (by.get("source") or "", *by.get("basis", ())))
    return [by.get("topic"), *(topic_of(st, f) for f in named if f is not None and not is_lead(f))]


def picked(st: Mapping, si: str) -> dict | None:
    """The findings row that goes by the lead of row `si` when the operator picked that lead (`lead.pick`), else None."""
    slug = TR.split(si)[1]
    f = goes_by(st, TR.lead_id(slug)) if slug is not None and TR.is_lead_slug(slug) else None
    return f if f is not None and (f.get("lead_by") or {}).get("picked") else None


def rows_due(st: dict) -> dict[str, list[str]]:
    """Host row -> the leads it owes (`owed`) that have no row of their own yet, by id: what the pass opens a row for
    (`coordinator/seeding.py::lead_rows`), on a row whose kind gives its leads rows (`tracks.RowKind.leads_home`)."""
    by = leads_by_row(st)
    return {si: ids for si in by if not TR.is_track(row_of(st, si) or {}) and TR.kind_of(st, si).leads_home
            and not TR.is_container(st, si) and (ids := [o["id"] for o in owed(st, si, by)])}


def lead_facet(lead: Mapping, entry: Mapping | None = None) -> dict:
    """Lead `lead` read as a facet of the row that owes it, under its findings id; an import's origin is the
    operator. `entry`: the facet of that row that goes by the id, where a ruling on the lead was recorded."""
    by = lead.get("lead_by") or {}
    who = by.get("session")
    called = {"called": by["name"]} if by.get("name") else {}
    basis = [by["saw"], *([by["source"]] if by.get("source") else []), *by.get("basis", ())] if by else \
        [lead.get("lead_from")]
    cls = TR.split(lead.get("scope_item") or "")[1]
    return {"id": lead["id"], "name": lead.get("title") or lead["id"],
            "origin": who if who in ("planner", "operator") else "session" if by else "operator",
            "by": by.get("row") or "operator", "claim": lead.get("title") or lead["id"], **called, "basis": basis,
            **({"site": lead["fix_site"]} if lead.get("fix_site") else {}), **({"for_class": cls} if cls else {}),
            **(entry or {})}


def shown_name(f: Mapping) -> str | None:
    """What a list calls facet `f`: a lead by its short name (`text.short_name`), any other by its name."""
    return short_name(f["claim"], f.get("called")) if f.get("claim") else f.get("name")


def facet_on(st: Mapping, si: str, lead: Mapping) -> dict:
    """Lead `lead` as a facet of row `si` (`lead_facet`), with the ruling recorded there."""
    return lead_facet(lead, find(of(row_of(st, si)), "id", lead["id"]))


class _Leads(NamedTuple):
    """The leads one findings section holds, in the order recorded: `all` of them, and `host` host row -> those about
    it (`about`); and `naming`, its rows that name a facet they settle."""
    all: list[dict]
    host: dict[str, list[dict]]
    naming: list[dict]


_kept: tuple[list, _Leads] | None = None        # the last lent findings section read (the list itself) and its leads


def _walk_leads(found: Sequence[dict]) -> _Leads:
    """The leads of findings section `found` (`_Leads`): one walk of every finding."""
    out = _Leads([], {}, [])
    for f in found:
        if f.get("facets"):
            out.naming.append(f)
        if is_lead(f):
            out.all.append(f)
            for host in about(f):
                out.host.setdefault(host, []).append(f)
    return out


def _leads(st: Mapping) -> _Leads:
    """The leads of `st`, walked when its findings section is not the one read last: a lent section is a
    frozen list shared until an event touches it. Which row owes each is not kept: that reads the coverage."""
    global _kept
    found = st.get("findings") or ()
    if (kept := _kept) is not None and kept[0] is found:
        return kept[1]
    built = _walk_leads(found)
    if isinstance(found, FrozenList):
        _kept = (found, built)
    return built


def leads_of(st: Mapping, si: str) -> list[dict]:
    """The leads row `si` owes (`owing`), in the order recorded: the findings rows in state `lead` of its host, those
    that name an address it holds among them."""
    leads, host = _leads(st), TR.host_of(si)
    at = {*names_of(host), *PL.addresses(st, TR.hostkey(host))} & leads.host.keys()
    near = leads.host[at.pop()] if len(at) == 1 else [f for f in leads.all if not at.isdisjoint(about(f))] if at else ()
    return [f for f in near if owing(st, f) == si]


def _checked(st: Mapping, rid: str, instances: Instances) -> str | None:
    """The finding that holds record `rid` (its draft, an instance or an entry point, by the id it has or was
    folded in from) when that record's own proof is checked; none for a detached or rejected one."""
    home = goes_by(st, rid.partition(".")[0])
    if home is None or home.get("review") in (LEAD, "reject"):
        return None
    [held] = instances.attached([home])
    rec = next((r for r in (held, *instances_and_entries(held)) if rid in (r["id"], r.get("merged_from"))), None)
    return home["id"] if rec is not None and rec.get("status") != DETACHED and proof_grade(rec) is not None else None


def _proven_by(st: Mapping, lead: Mapping, instances: Instances) -> str | None:
    """The finding that proves lead `lead` under an id of its own, on the row that owes the lead: its record,
    with a checked proof, is named by an achieved try of the lead or names the lead as its facet."""
    if (si := owing(st, lead)) is None:
        return None
    f = facet_on(st, si, lead)
    if not settled(st, si, f).proof:
        return None
    old, rows = (f.get("superseded") or {}).get("findings") or (), _rows_on(st, si, f)
    named = [*(str(a["settled"]) for a in tries_of(st, si, f) if AT.achieved(a, since(f)) and a.get("settled")),
             *(record for r in naming(st, si, f)[0] if r["id"] not in old
               for by, i, record in r["facets"] if i == f["id"] and by in rows)]
    return next((home for rid in named if (home := _checked(st, rid, instances)) is not None), None)


def proofs(store: EventStore, st: Mapping) -> dict[str, str]:
    """Each lead a finding of another id proves -> that finding, read in the caller's pin."""
    return {f["id"]: p for f in _leads(st).all if (p := _proven_by(st, f, store.instances)) is not None}


def with_proofs(store: EventStore, st: dict) -> dict:
    """Snapshot `st` with each lead a finding of another id proves as a copy that carries that finding's id
    (`proven_by`), read in the caller's pin: the proof of an instance is no part of the snapshot."""
    by = proofs(store, st)
    return st if not by else {**st, "findings": freeze([{**f, "proven_by": by[f["id"]]} if f["id"] in by else f
                                                        for f in st["findings"]])}


def proven_words(f: Mapping) -> str:
    """What follows findings row `f` where it is named: the finding that proves it, for a lead one does (`with_proofs`)."""
    return f", proven by {f['proven_by']}" if f.get("proven_by") else ""


def unanswered(st: dict) -> list[dict]:
    """The leads that still owe an answer, in the order recorded: those their row owes (`owed`) and those no row of the
    ledger does."""
    by = leads_by_row(st)
    settled_there = {f["id"] for fs in by.values() for f in fs} - {o["id"] for si in by for o in owed(st, si, by)}
    return [f for f in _leads(st).all if f["id"] not in settled_there]


def proves(st: Mapping) -> dict[str, list[str]]:
    """The leads each finding proves under an id of its own, by the finding's id, as `st` carries them (`with_proofs`)."""
    out: dict[str, list[str]] = {}
    for lead in _leads(st).all:
        if lead.get("proven_by"):
            out.setdefault(lead["proven_by"], []).append(lead["id"])
    return out


def leads_by_row(st: Mapping) -> dict[str, list[dict]]:
    """The leads every row owes, by row (`leads_of` for all rows at once), in the order recorded. A caller that reads
    many rows' subjects takes this once and passes it to `subjects`, `states` and `owed`."""
    out: dict[str, list[dict]] = {}
    for f in _leads(st).all:
        if (w := owing(st, f)) is not None:
            out.setdefault(w, []).append(f)
    return out


def subjects(st: Mapping, si: str, leads: Mapping[str, Sequence[dict]] | None = None) -> list[dict]:
    """Row `si`'s facets, in the order they opened, then each lead it owes as a facet (`lead_facet`). `leads`:
    those of every row (`leads_by_row`), else read for this row alone."""
    fs = of(row_of(st, si))
    owes = leads_of(st, si) if leads is None else leads.get(si)
    if not owes:
        return fs
    ids = {f["id"] for f in owes}
    return [f for f in fs if f.get("id") not in ids] + [lead_facet(f, find(fs, "id", f["id"])) for f in owes]


def owed(st: dict, si: str, leads: Mapping[str, Sequence[dict]] | None = None) -> list[dict]:
    """The leads row `si` owes an answer, those open or waiting there: `facet` is the lead as the row's facet,
    `lead` its findings row. `leads`: those of every row (`leads_by_row`)."""
    found = st.get("findings") or ()
    return [{"id": f["id"], "scope_item": si, "words": _lead_words(st, f), "facet": f, "lead": find(found, "id", f["id"])}
            for f in subjects(st, si, leads) if is_lead_facet(f) and standing(st, si, f) in OWES]


def _lead_words(st: dict, f: Mapping) -> str:
    row = find(st.get("findings") or (), "id", f.get("id"))
    if row is not None and is_lead(row):
        return f"lead {f['id']} ({lead_origin(row)})"
    return f"lead {f['id']} (the {f.get('origin')}'s)"


def owed_words(owing: list[dict]) -> str:
    """The leads `owing` as a refusal names them: each by its id and who recorded it."""
    return ", ".join(o["words"] for o in owing)


def live(row: Mapping | None) -> int:
    """How many facets row `row` holds that count against `models.FACETS_MAX`: every one not withdrawn."""
    return sum(1 for f in of(row) if f.get("state") != WITHDRAWN)
