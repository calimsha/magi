"""What the ledger does with findings and leads, the versions and reviews of their drafts, report text,
reviews of deliverables, credentials and chain links: how each event is admitted and folded, the rules other
modules ask first, and the projections that index instances and drafts (`INSTANCE_ROWS`, `INSTANCE_DRAFTS`,
`DRAFTS`).

- A finding is one root cause on one host. A later draft of its flaw is filed under it (`_new_id`). The first
  draft of a lead's flaw that cites a proof takes the lead's id and makes it a finding.
- What admission finds out (ids, normal forms, withdrawals) is stamped on the event: a replay decides
  nothing.
- An accept stands on the proof it judged: a record that gives the draft another withdraws it (`_unbinds`).
- A finding's severity is the highest of its own draft's and of those a review holds under it (`_rollup`).
docs/architecture/reviews.md tells the life of a finding, ledger.md the credentials and the chain links."""
from __future__ import annotations

import hashlib
import json
import posixpath
import re
import sqlite3
from collections.abc import Callable, Collection, Iterable, Mapping, Sequence
from typing import TYPE_CHECKING, Any, Literal, NamedTuple

from magi.addresses import hostname

from .. import accounts, db
from .. import chain_links as CL
from .. import dead_ends as DE
from .. import facets as FC
from .. import footholds as FH
from .. import goals as GL
from .. import inventory as IV
from .. import leases as LS
from .. import models as M
from .. import placement as PL
from .. import report as RP
from .. import rows as RW
from .. import tracks as TR
from ..findings import (
    CONFIRMED,
    DETACHED,
    FINDING_ID,
    HOLDS,
    LEAD,
    LOWERED,
    PENDING,
    accepted,
    editing,
    entry_points,
    findings,
    holding,
    instance_added,
    instance_facts,
    instance_records,
    is_lead,
    lead_origin,
    own_severity,
    proof_grade,
    severity_rank,
    unconfirmed,
)
from ..frozen import FrozenList
from ..leases import PROVIDED_FOUND_ON
from ..modes import MODES
from ..refusal import Refused
from ..rows import ident, pod_key
from ..secret_gate import check_ref, shown_cred
from ..tracks import hostkey
from . import projection as PR
from .control import SETTINGS
from .planner import MESSAGES, Messages
from .registry import (
    Projected,
    Worker,
    admit,
    admit_projected,
    appended,
    fold,
    handler_row,
    hydrates,
    key,
    normalise,
    observes,
    session_kind,
    worker_kind,
)
from .scope import names_in_scope, names_row

if TYPE_CHECKING:
    from ..instances import Instances

_PAREN_SERVICE = re.compile(r"(.*?)\s*\(([^()]+)\)")
_INSTANCE_ID = re.compile(M.INSTANCE_ID_RE)
_ENTRY_ID = re.compile(M.ENTRY_ID_RE)
_DRAFT = re.compile(r"findings/[^/]+\.md")
REVIEW_HEAD = "\n\n## Review\n"            # what a review block opens with, after the version it judged


def review_note(reasoning: str) -> str:
    """A verdict's `reasoning` as its finding's review note and revise note, a longer one cut and marked so."""
    return reasoning if len(reasoning) <= M.SAID_MAX else reasoning[:M.SAID_MAX - 1] + "…"


def review_block(v: Mapping[str, Any]) -> str:
    """The `## Review` block of reviewer verdict `v`, which a promoted copy of a draft holds after the version
    judged. The draft in the pod never gets one."""
    claim, shown, observed = v.get("claim"), v.get("shown"), v.get("observed")
    reasoning, cross = str(v.get("reasoning") or "").strip(), str(v.get("cross_note") or "").strip()
    return (f"{REVIEW_HEAD}Verdict: {v['verdict']}\n" + (f"Severity: {v['severity']}\n" if v.get("severity") else "")
            + (f"Duplicate of: {v['duplicate_of']}\n" if v.get("duplicate_of") else "")
            + (f"Claim: {claim}" + (f" (shows {shown}: {str(observed).strip()})" if shown and observed else "") + "\n"
               if claim else "")
            + f"{reasoning}\n" + (f"{cross}\n" if cross else ""))


_RATING = re.compile(r"^(Verdict: \w+\n)Severity: .*\n", re.MULTILINE)      # the rating a review block states


def rerated(text: str, severity: str) -> str:
    """The promoted draft `text` once the operator rated it `severity`: the one rating its review blocks then state."""
    version, head, reviews = text.partition(REVIEW_HEAD)
    verdict, _, rest = _RATING.sub(r"\1", reviews).partition("\n")
    return f"{version}{head}{verdict}\nSeverity: {severity} (the operator's rating)\n{rest}" if head else text


def reviewed(content: str, v: Mapping[str, Any]) -> str:
    """Draft `content` with the review block of verdict `v` after it."""
    return content.rstrip("\n") + review_block(v)


def finding_key(f: dict) -> str:
    """What identifies a recorded finding: its draft's pod key, else (a row recorded without one) its
    artifact's."""
    return ident(f.get("draft") or f.get("container_artifact") or "")


def by_draft(st: dict, key: str) -> dict | None:
    """The finding recorded under `key` (`finding_key`), None when none is. An instance's draft is no
    finding's own (`instance_of`)."""
    return next((f for f in findings(st) if finding_key(f) == key), None)


def root_cause(f: dict) -> str:
    """The slug the author of finding `f` declared, else its key: one registered at its review declares
    none."""
    return f.get("root_cause") or finding_key(f)


def fix_site_form(fix_site: str) -> str:
    """The form in which fix sites are compared: lower case, the path before the first `:` normalised with
    `/`. A finding's row keeps its author's spelling; an instance or an entry point keeps this form."""
    path, colon, function = fix_site.strip().partition(":")
    if path:
        path = posixpath.normpath(path.replace("\\", "/"))
    return (path + colon + function).casefold()


def _site(rec: dict) -> str | None:
    """The normal form of the fix site `rec` is filed at, None when it is filed at none."""
    if rec.get("site"):
        return rec["site"]
    return fix_site_form(rec["fix_site"]) if rec.get("fix_site") else None


def _occurrences(f: dict) -> list[dict]:
    """The records of finding `f` a later draft may enter: its own draft and its instances, detached ones
    apart."""
    return [f, *(i for i in f.get("instances") or () if i["status"] != DETACHED)]


def same_flaw(f: dict, root: str | None, fix_site: str | None) -> bool:
    """Whether a draft declaring `root` and `fix_site` is finding `f`'s flaw: it has the finding's root cause,
    or the fix site of its own draft or of an instance that is not detached."""
    if root and root_cause(f) == root:
        return True
    site = fix_site_form(fix_site) if fix_site else None
    return site is not None and (_site(f) == site or site in instance_facts(f).get("sites", ()))


def _occurrence(st: dict, f: dict, si: str, site: str) -> dict | None:
    """The occurrence of finding `f` that a new draft on row `si` enters as an entry point: the first filed at
    `site` (normal form) on the draft's own host. With None the draft is the finding's next instance."""
    host = TR.handler_host(st, si)
    return next((r for r in _occurrences(f) if r.get("scope_item") and _site(r) == site
                 and TR.handler_host(st, r["scope_item"]) == host), None)


def _placed(f: dict, key: str) -> tuple[dict, dict | None] | None:
    """(record, occurrence) of finding `f`'s instance or entry point whose draft is pod key `key`, detached or
    not. A row whose instances are not loaded shows its own draft's entry points alone."""
    for e in entry_points(f):
        if ident(e["draft"]) == key:
            return e, f
    for i in f.get("instances") or ():
        if ident(i["draft"]) == key:
            return i, None
        for e in entry_points(i):
            if ident(e["draft"]) == key:
                return e, i
    return None


def _record(f: dict, key: str) -> dict | None:
    """Finding `f`'s instance or entry point whose draft is pod key `key`, detached or not; None when it has
    none."""
    hit = _placed(f, key)
    return None if hit is None else hit[0]


def is_entry(rec: dict) -> bool:
    """Whether `rec` is an entry point, which its id tells (`<occurrence id>.e<n>`)."""
    return _ENTRY_ID.fullmatch(str(rec.get("id"))) is not None


def _kind(rec: dict) -> str:
    """What instance or entry point `rec` is, as a refusal names it."""
    return "an entry point" if is_entry(rec) else "an instance"


def instance_of(st: dict, key: str) -> tuple[dict, dict] | None:
    """(finding, record) of the instance or entry point whose draft is pod key `key`; a detached draft is no
    finding's. It sees only instances the rows of `st` carry; `Instances.of_draft` reads the store."""
    return next(((f, i) for f in st["findings"] if (i := _record(f, key)) is not None and i["status"] != DETACHED),
                None)


def draft_record(st: dict, key: str, instances: Instances | None = None) -> dict | None:
    """What draft `key` is recorded as: a finding's row, an instance or an entry point; None for none of them.
    `instances` is needed where the rows of `st` do not carry theirs."""
    if (f := by_draft(st, key)) is not None:
        return f
    hit = instance_of(st, key) if instances is None else instances.of_draft(st, key)
    return hit[1] if hit is not None else None


def draft_row(st: dict, key: str) -> dict | None:
    """The versions of draft `key`: `sha` the latest, `shas` all, `verdict` the last on the latest, `accepted`
    the one a first review accepted, `writers` and `served` the models behind them, `owed` a review due."""
    return RW.find(st.get("drafts") or [], "draft", key)


def _instance_parent(st: dict, fid: str) -> dict | None:
    """The finding an instance-shaped id `<finding id>.<k>` names; None for any other id."""
    m = _INSTANCE_ID.fullmatch(fid)
    return RW.find(st["findings"], "id", m.group(1)) if m else None


def _entry_parent(st: dict, fid: str) -> tuple[dict, dict] | None:
    """(finding, occurrence) that an id `<occurrence id>.e<n>` names, the finding itself being the occurrence
    of its own draft; None for any other id."""
    m = _ENTRY_ID.fullmatch(fid)
    hit = resolve(st, m.group(1)) if m else None
    if hit is None or (hit[1] is not None and is_entry(hit[1])):
        return None
    return hit[0], hit[1] or hit[0]


def located(st: dict, fid: str) -> tuple[dict, dict | None, dict | None] | None:
    """(finding, record, occurrence) for `fid`: a finding's own id has no record, and only an entry point has
    an occurrence, the one it enters (the finding for its own draft's). None when `fid` names none."""
    if (f := RW.find(st["findings"], "id", fid)) is not None:
        return f, None, None
    if (occ := _entry_parent(st, fid)) is not None:
        e = RW.find(entry_points(occ[1]), "id", fid)
        return (occ[0], e, occ[1]) if e is not None else None
    f = _instance_parent(st, fid)
    inst = RW.find(instance_records(f), "id", fid) if f is not None else None
    return (f, inst, None) if f is not None and inst is not None else None


def resolve(st: dict, fid: str, instances: Instances | None = None) -> tuple[dict, dict | None] | None:
    """(finding, record) for `fid`, the record None for a finding's own id. Given `instances`, the finding is
    a copy that carries its own; without, the rows of `st` must carry them."""
    if instances is not None:
        held = instances.of(named(fid))
        st = {"findings": [{**f, db.INSTANCES: held[f["id"]]} if f["id"] in held else f for f in st["findings"]]}
    hit = located(st, fid)
    return None if hit is None else (hit[0], hit[1])


def _row_id(fid: str) -> str:
    """The finding row id `fid` names: its own, an instance's finding's, an entry point's occurrence's finding's."""
    m = _ENTRY_ID.fullmatch(fid)
    fid = m.group(1) if m else fid
    m = _INSTANCE_ID.fullmatch(fid)
    return m.group(1) if m else fid


def _rows_of(*ids: str | None) -> set[str]:
    """The ids themselves and, for an instance's or an entry point's, its finding's."""
    return {x for i in ids if i for x in (i, _row_id(i))}


def _refuted_by(st: dict, mp: dict, ev: M.FindingReviewEv) -> list[str]:
    """The dead ends refuted by the finding `ev.id` names, which a merge hands to the finding it goes into."""
    hit = resolve(st, ev.id)
    return [] if hit is None else [d["id"] for d in st["dead_ends"] if d.get("refuted_by") == hit[0]["id"]]


def flaw_host(st: Mapping, si: str | None, about: str | None = None) -> str | None:
    """The host a finding on row `si`, or a lead there, is one root cause on: a target's source repository when it has one,
    else the host that holds its address (`placement.holder`). On a container's row a lead is on the host `about` it names.
    Which hosts have rows is not asked, since a finding's write reads no coverage."""
    if not si:
        return None
    at = about if about and RW.container_kind(st, TR.host_of(si)) is not None else si
    return TR.code_of(st, at) or TR.finding_host(st, PL.holder(st, TR.handler_host(st, at)) or at)


def on_host(st: dict, si: str | None, root: str | None, fix_site: str | None, about: str | None = None) -> list[dict]:
    """The findings and leads, in ledger order, on the host of row `si`, or on that of host `about` which a lead there
    names, whose flaw is the one `root` and `fix_site` declare."""
    host = flaw_host(st, si, about)
    if not host:
        return []
    return [f for f in st["findings"] if same_flaw(f, root, fix_site)
            and flaw_host(st, f.get("scope_item"), f.get("affected") if is_lead(f) else None) == host]


def accepted_twin(st: dict, f: dict) -> dict | None:
    """The accepted finding of `f`'s flaw on its host, other than `f`. One a review told apart from it, by
    detaching the draft of either from the other, is no twin."""
    key = finding_key(f)
    return next((g for g in on_host(st, f.get("scope_item"), root_cause(f), f.get("fix_site"))
                 if g is not f and accepted(g) and _record(g, key) is None and _record(f, finding_key(g)) is None), None)


def revise_capped(st: dict, f: dict) -> int | None:
    """The mode's cap on revise rounds once finding `f` has used it, which leaves its reviewer to accept or
    reject; None while a round is left."""
    limit = MODES[st["engagement"]["mode"]].revise_rounds
    return limit if f.get("revise_rounds", 0) + 1 > limit else None


def review_severity_refusal(verdict: str, severity: str | None) -> str | None:
    """Why a review verdict may not carry `severity`: a rating rides only on an `accept`. None when it may."""
    if severity is None or verdict == "accept":
        return None
    return f"severity rides only on an accept, never on a {verdict}: rate the finding when you accept it"


def verdict_refusal(st: dict, verdict: str, f: dict | None, inst: dict | None, duplicate_of: str | None, *,
                    si: str | None = None) -> str | None:
    """Why `verdict` may not be recorded on a draft of finding `f` (None: nobody recorded it) or on its record
    `inst`. A first accept names the accepted finding of its flaw, so no flaw is accepted twice."""
    if f is not None and is_lead(f):
        return f"{f['id']} is a lead: it owes a proof in this run and has no draft to review"
    if inst is not None and verdict not in ("accept", "detach"):
        return (f"{inst['id']} is {_kind(inst)} of {inst['id'].rpartition('.')[0]}: accept it (it holds) or detach it "
                "(another root cause: it is then judged as a finding of its own) — a draft that does not show the "
                "flaw is detached")
    if inst is None and verdict == "detach":
        return ("detach takes an instance (F-NNN.k) or an entry point (….e<n>) off its finding: this draft is a "
                "finding of its own")
    if duplicate_of is None:
        twin = accepted_twin(st, f) if verdict == "accept" and f is not None and inst is None and not accepted(f) else None
        return None if twin is None else (
            f"{twin['id']} is the accepted finding of this flaw on the same host (root cause {root_cause(twin)}"
            + (f", fix site {twin['fix_site']}" if twin.get("fix_site") else "") + "): a finding is one root cause on "
            f"one host — accept the draft as an occurrence of it with duplicate_of={twin['id']}")
    if verdict != "accept":
        return f"duplicate_of rides only on an accept, never on a {verdict}: accept the draft as an occurrence of it"
    return _duplicate_refusal(st, f, inst, duplicate_of, si)


def confirmation_refusal(f: dict, inst: dict | None, verdict: str, duplicate_of: str | None) -> str | None:
    """Why a confirmation may not be recorded: it is the second review a finding's own draft owes, and it
    accepts or sends back, nothing else."""
    if inst is not None:
        return f"a confirmation reviews a finding's own draft; {inst['id']} is {_kind(inst)}"
    if not unconfirmed(f):
        return (f"{f['id']} owes no confirmation: only an accepted high or critical finding not confirmed since its "
                "accept takes one")
    if verdict not in ("accept", "revise"):
        return f"a confirmation accepts the finding or sends it back (revise), never {verdict}"
    if duplicate_of is not None:
        return "a confirmation folds nothing in: give no duplicate_of"
    return None


def _duplicate_refusal(st: dict, f: dict | None, inst: dict | None, dup: str, si: str | None) -> str | None:
    """Why an accept may not fold its draft into `dup`, which must be another finding on the draft's host."""
    target = RW.find(findings(st), "id", dup)
    if target is None:
        return f"duplicate_of {dup!r} names no finding: name the finding by its id (F-NNN), never an instance's"
    if inst is None and f is not None and (target is f or not f.get("draft")):
        return f"duplicate_of {dup} cannot take {f['id']}: " + ("it is that finding" if target is f else "it has no draft")
    here, there = flaw_host(st, (inst or f or {}).get("scope_item") or si), flaw_host(st, target.get("scope_item"))
    if here and there and here != there:
        return (f"{dup} is a finding on {there} and this draft is on {here}: a finding is one root cause on one host — "
                "accept the draft as a finding of its own")
    return None


def is_draft(path: str) -> bool:
    """A finding draft's path: `findings/<file>.md` in the workspace, however spelled (`pod_key`)."""
    return bool(_DRAFT.fullmatch(pod_key(path) or ""))


def judged_as(ev: M.FindingAdd) -> str | None:
    """The pod key a review names the finding by when `ev` records a finding draft as its artifact alone, else
    None. The secret gate reads it as that draft, so a finding it admits is one whose verdict it admits."""
    return pod_key(ev.artifact) if ev.draft is None and is_draft(ev.artifact) else None


def _stem(name: str, si: str) -> int:
    """The length of the longest stem of target `si` that draft file `name` opens with
    (`<scope-item>-<what>.md`); 0 for none."""
    return max((len(stem) for stem in RW.file_stems(si) if name.startswith(f"{stem}-")), default=0)


def own_draft(st: dict, si: str, path: str, instances: Instances | None = None) -> str | None:
    """The pod key of `path` when it is target `si`'s draft, else None. The row it is recorded for decides,
    else its name, by the longest stem: `web-dev-sqli.md` is `web`'s only where no row `web-dev` exists."""
    key = pod_key(path)
    if key is None or not _DRAFT.fullmatch(key):
        return None
    rec = draft_record(st, key, instances)
    if rec is not None and rec.get("scope_item"):
        return key if rec["scope_item"] == si else None
    name = posixpath.basename(key)
    mine = _stem(name, si)
    return key if mine and not any(_stem(name, r["scope_item"]) > mine for r in st["coverage"]) else None


def _next_finding_id(st: dict) -> str:
    """One past the highest F-NNN ever given: the id of a finding merged into another is never given again."""
    ids = [f["id"] for f in st["findings"]] + [m for f in st["findings"] for m in instance_facts(f).get("merged", ())]
    n = max((int(m.group(1)) for x in ids if (m := FINDING_ID.fullmatch(str(x)))), default=0)
    return f"F-{n + 1:03d}"


def _next_instance_id(f: dict) -> str:
    """The id of finding `f`'s next instance. Instances are never removed, detached ones included, so it
    counts them."""
    return f"{f['id']}.{len(instance_records(f)) + 1}"


def _instances_of(f: dict) -> list[dict]:
    """Finding `f`'s list of instances, to append to; raises when it has some that the store did not load."""
    instance_records(f)
    return f.setdefault("instances", [])


def _next_entry_id(occ: dict) -> str:
    """The id of occurrence `occ`'s next entry point. None is ever removed, detached ones included, so it
    counts them."""
    return f"{occ['id']}.e{len(entry_points(occ)) + 1}"


def named(*ids: str | None) -> set[str]:
    """The findings whose instances or entry points `ids` name; a finding's own id gives none."""
    return {r for i in ids if i and (r := _row_id(i)) != i}


def _add_hydrates(st: dict, mp: dict, ev: M.FindingAdd, owners: Callable[[str], Iterable[str]]) -> set[str]:
    """The findings whose instances the record reads: the one its id names, those that hold its draft and, for
    a draft that is no finding's own, those it may be filed under."""
    key_ = ident(ev.draft or ev.artifact)
    ids = set(owners(key_)) | named(ev.id)
    if by_draft(st, key_) is None:
        ids |= {f["id"] for f in on_host(st, ev.scope_item, ev.root_cause, ev.fix_site)}
    return ids


def _review_hydrates(st: dict, mp: dict, ev: M.FindingReviewEv, owners: Callable[[str], Iterable[str]]) -> set[str]:
    """The findings whose instances a verdict reads: the one it is on, the one it folds into and, for an
    accept, those that may be its twin."""
    ids = _rows_of(ev.id, ev.duplicate_of)
    if (f := RW.find(st["findings"], "id", _row_id(ev.id))) is not None and ev.verdict == "accept":
        ids |= {g["id"] for g in on_host(st, f.get("scope_item"), root_cause(f), f.get("fix_site"))}
        ids |= set(owners(finding_key(f)))
    return ids


hydrates("finding.add", _add_hydrates)
hydrates("finding.review", _review_hydrates)
hydrates("finding.proof", lambda st, mp, ev, owners: {*owners(ident(ev.draft)), *named(ev.id)})
hydrates("finding.promote", lambda st, mp, ev, owners: named(ev.id))
hydrates("lead.add", lambda st, mp, ev, owners: named(ev.source, *ev.basis))


def _add_refusal(ev: M.FindingAdd) -> str | None:
    """Why a `finding.add` is refused by its own fields alone."""
    if ev.draft is not None and not is_draft(ev.draft):
        return (f"draft {ev.draft!r} is not a finding draft: name the findings/<file>.md that holds this one finding "
                "(a writeup or summary goes to handlers/<scope-item>-notes.md, never findings/)")
    if not ev.actor.startswith("worker:"):
        return None
    if ev.id is not None:
        return ("finding ids are allocated by the store — omit `id`; the reply names the id it recorded (recording the "
                "same draft again refers to the same finding)")
    if ev.severity is None:
        return f"a finding needs `severity`: one of {'|'.join(M.SEVERITIES)}"
    if ev.root_cause is None:
        return ("a finding needs `root_cause`: the one flaw it is about, as a slug (lower-case words joined by dashes); "
                "a later draft with the same root cause on your host is an instance of it")
    return None


def _explicit_id(st: dict, fid: str, draft: str) -> None:
    """Refuse an explicit id that already names another draft, or an instance or entry point the store never
    allocated."""
    hit = resolve(st, fid)
    if hit is None and (_instance_parent(st, fid) is not None or _entry_parent(st, fid) is not None):
        raise Refused(f"{fid} names no instance or entry point: their ids are allocated by the store")
    if hit is None:
        return
    recorded = ident(hit[1]["draft"]) if hit[1] is not None else finding_key(hit[0])
    if recorded != draft:
        raise Refused(f"finding {fid} is already recorded for {recorded!r}, not {draft!r}")


def _home(st: dict, si: str | None, root: str | None, fix_site: str | None, key: str) -> dict | None:
    """The first finding or lead on the host with the declared flaw that draft `key` was never detached from,
    else None."""
    return next((f for f in on_host(st, si, root, fix_site) if _record(f, key) is None), None)


def claimed_lead(st: dict, si: str | None, draft: str, root: str | None, fix_site: str | None) -> dict | None:
    """The lead whose id a record of `draft` would take; None for a draft recorded already or a flaw that is
    no lead's."""
    key = ident(draft)
    home = _home(st, si, root, fix_site, key) if draft_record(st, key) is None else None
    return home if home is not None and is_lead(home) else None


def _new_id(st: dict, ev: M.FindingAdd, key: str) -> str:
    """The id new draft `key` is recorded under: that of the lead it proves, an entry point's where an
    occurrence matches, else the next instance's; the next F-NNN when no row of its host has its flaw."""
    home = _home(st, ev.scope_item, ev.root_cause, ev.fix_site, key) if ev.draft else None
    if home is None:
        return _next_finding_id(st)
    if is_lead(home):
        return home["id"]
    occ = _occurrence(st, home, ev.scope_item, fix_site_form(ev.fix_site)) if ev.fix_site and ev.scope_item else None
    return _next_entry_id(occ) if occ is not None else _next_instance_id(home)


def _defaults(ev: M.FindingAdd) -> dict:
    """The fields a new finding row takes when its record names none."""
    out: dict = {}
    if ev.status is None:
        out["status"] = "open"
    if ev.affected is None and ev.scope_item:
        out["affected"] = TR.host_of(ev.scope_item)
    return out


def _own_target(st: dict, ev: M.FindingAdd, host: str, admission: str) -> bool:
    """Whether `host` is a target of its own: the record's own host, or one that a scope.in entry for a single
    host names. Under inventory admission an entry that names a host makes no target."""
    key = hostkey(host)
    return key == hostkey(ev.scope_item or "") or any(
        x["section"] == "in" and x["kind"] != "domain" and RW.container(x["value"]) is None and hostkey(x["value"]) == key
        and not (admission == IV.BY_INVENTORY and IV.names_host(x["kind"], x["value"]))
        for x in st.get("scope") or ())


def _hosts_refusal(st: dict, mp: dict, ev: M.FindingAdd, admission: str) -> str | None:
    """Why record `ev` may not name its `hosts`: each must be in scope and on the map, and no target of its
    own. Whether it belongs to the cluster of the row's host is not checked here."""
    why: list[str] = []
    for h in dict.fromkeys(ev.hosts):
        if _own_target(st, ev, h, admission):
            why.append(f"{h} is a target of its own")
        elif not names_in_scope(st, h):
            why.append(f"{h} is not in scope")
        elif RW.mapped(mp, h) is None:
            why.append(f"the map holds no host {h}")
    return f"hosts: {'; '.join(why)} — name only the siblings your brief lists, as it lists them" if why else None


@admit("finding.add")
def _finding_add_admit(st, mp, ev: M.FindingAdd) -> M.FindingAdd | None:
    """Stamps the id the draft is recorded under, the normal form of its fix site and `withdraws`. An explicit
    id never relabels another draft's record, and a worker's finding stays its row's."""
    if (why := _add_refusal(ev)) is not None:
        raise Refused(why)
    if unknown := DE.unknown(st, ev.refutes):
        raise Refused(f"refutes {', '.join(unknown)}: no dead end has that id — name the DE-n of a recorded one")
    draft = ident(ev.draft or ev.artifact)
    rec = draft_record(st, draft)
    if ev.actor.startswith("worker:") and rec is not None and rec.get("scope_item") not in (None, ev.scope_item):
        raise Refused(f"{draft} is the draft of {rec['id']}, recorded for {rec['scope_item']}: a finding of your target "
                      "has a draft of its own, findings/<scope-item>-<what>.md")
    if ev.id is not None:
        _explicit_id(st, ev.id, draft)
        fid, stamp = ev.id, {}
    else:
        fid = rec["id"] if rec is not None else _new_id(st, ev, draft)
        stamp = {"id": fid}
    row = RW.find(st["findings"], "id", fid)
    if row is not None and is_lead(row) and ev.proof is None:
        raise Refused(f"{fid} is a lead {lead_origin(row)}: it owes a proof "
                      "in this run — record it with `proof`, the exec job or evidence file of this run whose output "
                      "shows it")
    if resolve(st, fid) is None and _instance_parent(st, fid) is None and _entry_parent(st, fid) is None:
        stamp |= _defaults(ev)                                                  # a new finding row
    if (site := fix_site_form(ev.fix_site) if ev.fix_site else None) != ev.site:
        stamp["site"] = site
    hit = resolve(st, fid)
    cited = None if hit is None or ev.proof is None else _cited(hit[1] or hit[0], ev.proof)
    if (withdraws := _unbinds(hit, cited)) != ev.withdraws:
        stamp["withdraws"] = withdraws
    return ev.model_copy(update=stamp) if stamp else None


@admit_projected("finding.add", SETTINGS)
def _finding_add_hosts(st, mp, ev: M.FindingAdd, projected: Projected) -> None:
    if ev.hosts and (why := _hosts_refusal(st, mp, ev, projected(SETTINGS).admission())) is not None:
        raise Refused(why)


def proof_pointer(proof: Mapping[str, Any]) -> dict:
    """The part of a finding's proof the worker cited, without what the harness's check and a review added."""
    return {k: proof[k] for k in M.FindingProof.model_fields if proof.get(k) is not None}


def _bound(pointer: Mapping[str, Any], state: str | None, digest: str | None, grade: str | None) -> str:
    """The sha256 that stands for one proof as a review judges it: a change in any of the four makes another
    proof."""
    return hashlib.sha256(json.dumps([dict(pointer), state, digest, grade], sort_keys=True).encode()).hexdigest()


def proof_binding(rec: Mapping[str, Any]) -> str:
    """The proof `rec` cites now as one value, which an accept is bound to; a record that cites none has one
    too. The claim check and the check's note are no part of it."""
    proof = rec.get("proof") or {}
    return _bound(proof_pointer(proof), rec.get("proof_state"), proof.get("digest"), proof.get("grade"))


def _cited(rec: dict, proof: M.FindingProof) -> str:
    """The binding `rec` has once a record citing `proof` is folded: a new pointer starts as `claimed`."""
    pointer = proof.model_dump(exclude_none=True)
    return proof_binding(rec) if proof_pointer(rec.get("proof") or {}) == pointer else _bound(pointer, "claimed", None, None)


def _unbinds(hit: tuple[dict, dict | None] | None, binding: str | None) -> Literal[True] | None:
    """The `withdraws` stamp: True when record `hit` is accepted and the event leaves it another proof
    (`binding`; None: the one it has) than its accept judged."""
    if hit is None or binding is None:
        return None
    f, inst = hit
    stands = inst["status"] == HOLDS if inst is not None else accepted(f)
    return True if stands and binding != proof_binding(inst or f) else None


def _withdraw(st: dict, fid: str) -> str:
    """Put the draft `fid` names back to pending, owing its review again, and return what the delta says of
    it. The severity of its finding follows."""
    hit = located(st, fid)
    if hit is None:
        return ""
    f, inst, occ = hit
    if inst is None:
        f["review"], f["promoted"] = "pending", False
        for k in ("reviewer", "note", "confirmation", "confirmer"):
            f.pop(k, None)
    else:
        with editing(f, inst, occ):
            inst["status"] = PENDING
        for k in ("reviewer", "promoted"):
            inst.pop(k, None)
        _rollup(f)
    row = draft_row(st, finding_key(inst or f))
    if row is not None:
        if row.pop("accepted", None) == row["sha"]:
            row.pop("verdict", None)             # it was the accept now withdrawn
        row["owed"] = True
    return "; its accept is withdrawn: it judged another proof"


def _cite(rec: dict, proof: M.FindingProof | None) -> None:
    """Give `rec` the proof pointer `proof`; a new one is `claimed` until the harness's check says more."""
    if proof is not None and proof_pointer(rec.get("proof") or {}) != (pointer := proof.model_dump(exclude_none=True)):
        rec["proof"], rec["proof_state"] = pointer, "claimed"


def _join(rec: dict, key: str, values: Iterable[str]) -> None:
    """Append to the list `rec[key]` each value it lacks, stripped, in the order first named; a blank one is
    left out."""
    have = rec.get(key) or []
    if new := [v for v in dict.fromkeys(x.strip() for x in values) if v and v not in have]:
        rec[key] = [*have, *new]


def _settles(rec: dict, pairs: Iterable[Sequence[str]]) -> None:
    """Join `pairs` to the `facets` of a finding or a chain link, each once: [recording row, facet, record
    id], the last absent for a link."""
    have = rec.get("facets") or []
    if new := [list(p) for p in pairs if list(p) not in have]:
        rec["facets"] = [*have, *new]


def _proven(f: dict, ev: M.FindingAdd, sev: str) -> None:
    """Turn lead `f` into the pending finding its record drafts, with the lead's id and origin. The record's
    fix site replaces the lead's, and so does its root cause when it names one."""
    f.update(title=ev.title, severity=sev, review="pending", container_artifact=ev.artifact)
    f.pop("fix_site", None)
    if ev.root_cause is not None:
        f.pop("root_cause", None)


def _add_finding(st: dict, ev: M.FindingAdd) -> tuple[dict, str]:
    """Add finding row `ev.id`, or update it: its title, rating, draft, root cause and fix site stay once
    recorded, its asset, status and proof follow the newest record."""
    before = len(st["findings"])
    sev = ev.severity or M.UNRATED
    f = RW.find_or_add(st["findings"], "id", ev.id,
                       {"title": ev.title, "severity": sev, "review": "pending", "container_artifact": ev.artifact,
                        "promoted": False})
    how = "added" if len(st["findings"]) > before else "exists"
    if is_lead(f):
        _proven(f, ev, sev)
        how = "recorded from its lead"
    for k in ("scope_item", "affected", "status"):
        v = getattr(ev, k)
        if v is not None:
            f[k] = v
    if ev.draft is not None and not f.get("draft"):
        f["draft"] = ev.draft                    # the path form first recorded; a later form names the same draft
    if ev.root_cause is not None and not f.get("root_cause"):
        f["root_cause"] = ev.root_cause
    if ev.fix_site is not None and not f.get("fix_site"):
        f["fix_site"] = ev.fix_site
    _cite(f, ev.proof)
    said = f"finding {ev.id} {how}: {sev} {ev.title!r}"
    return f, said + (f" (root cause {f['root_cause']})" if f.get("root_cause") else "")


def _file(rec: dict, ev: M.FindingAdd) -> None:
    """File instance or entry point `rec` at the record's fix site, with the page or route it names (`path`).
    The first of each stays."""
    if ev.site is None:
        return
    rec.setdefault("site", ev.site)
    if ev.affected is not None:
        rec.setdefault("path", ev.affected)


def _add_occurrence(f: dict, occ: dict | None, ev: M.FindingAdd) -> tuple[dict, str]:
    """Add instance `ev.id` to finding `f`, or with `occ` an entry point to that occurrence of it, pending, or update
    its filing and proof. From the first one on, `draft_severity` keeps the severity of `f`'s own draft."""
    rec = RW.find(instance_records(f) if occ is None else entry_points(occ), "id", ev.id)
    said = "exists"
    if rec is None:
        f.setdefault("draft_severity", f["severity"])
        rec = {"id": ev.id, "draft": ev.draft or ev.artifact, "artifact": ev.artifact,
               "severity": ev.severity or M.UNRATED, "status": PENDING,
               **({"scope_item": ev.scope_item} if ev.scope_item else {})}
        _file(rec, ev)
        _cite(rec, ev.proof)
        (_instances_of(f) if occ is None else occ.setdefault("entry_points", [])).append(rec)
        instance_added(f, rec, occ)
        said = "added"
    else:
        with editing(f, rec, occ):
            _file(rec, ev)
            _cite(rec, ev.proof)
    rated = f"{rec['severity']} {ev.title!r}"
    if occ is None:
        return rec, f"finding {ev.id} {said}: an instance of {f['id']} (root cause {root_cause(f)}), {rated}"
    return rec, (f"finding {ev.id} {said}: an entry point of {occ['id']}" + (f" (fix site {rec['site']})" if rec.get("site") else "")
                 + f", {rated}" + (f" through {rec['path']}" if rec.get("path") else ""))


@fold("finding.add", findings=lambda st, mp, ev: _rows_of(ev.id), dead_ends=lambda st, mp, ev: ev.refutes,
      drafts=lambda st, mp, ev: (ident(ev.draft or ev.artifact),) if ev.withdraws else ())
def _finding_add(st, mp, ev: M.FindingAdd, ts: str) -> str:
    """The id says what is recorded: a finding, an instance (`<id>.<k>`) or an entry point (`<occurrence
    id>.e<n>`). Preconditions and facet join the finding, the other hosts its occurrence."""
    assert ev.id is not None, "finding.add is recorded with its allocated id"
    row = RW.find(st["findings"], "id", ev.id) is not None
    occ = None if row else _entry_parent(st, ev.id)
    parent = None if row or occ else _instance_parent(st, ev.id)
    if occ is not None:
        (f, home), said = occ, _add_occurrence(*occ, ev)[1]
    elif parent is not None:
        f, (home, said) = parent, _add_occurrence(parent, None, ev)
    else:
        f, said = _add_finding(st, ev)
        home = f
    _join(f, "preconditions", ev.preconditions)
    if ev.hosts:
        with editing(f, home):
            _join(home, "hosts", ev.hosts)
        said += f"; {home['id']} also on {', '.join(home['hosts'])}"
    refuted = DE.refute(st, ev.refutes, f["id"])
    if ev.facet and ev.scope_item:
        at = handler_row(ev) or ev.scope_item        # a handler's finding settles from its own row, never the host's
        _settles(f, [[at, ev.facet, ev.id]])
        said += f"; it settles facet {ev.facet} of {at}"
    return (said + (_withdraw(st, ev.id) if ev.withdraws else "")
            + (f"; refutes {', '.join(refuted)}" if refuted else ""))


def _known(st: dict, si: str, root: str | None, fix_site: str | None, about: str | None = None) -> str | None:
    """What refuses a lead on row `si`, or about host `about`, whose flaw a row on that host records already; None when
    none does."""
    if not (have := on_host(st, si, root, fix_site, about)):
        return None
    return (f"{have[0]['id']} already records that flaw on the host of {about or si} "
            f"({'a lead' if is_lead(have[0]) else 'a finding'})")


def _lead_row(title: str, severity: str, si: str, affected: str | None = None) -> dict:
    """A new findings row in review state `lead` on row `si`, with no draft, evidence or proof of its own."""
    return {"title": title, "severity": severity, "review": LEAD, "container_artifact": "", "promoted": False,
            "scope_item": si, "affected": affected or TR.host_of(si), "status": "open"}


@admit("finding.lead")
def _finding_lead_admit(st, mp, ev: M.FindingLead) -> M.FindingLead:
    """Stamps the next F-NNN and the row the lead is addressed to. That row is a label: the ledger may hold no
    row of the host, and then no row owes the lead."""
    if ev.id is not None:
        raise Refused("lead ids are allocated by the store — omit `id`")
    if not (ev.root_cause or ev.fix_site):
        raise Refused("a lead names its flaw: a `root_cause` or a `fix_site`")
    if (known := _known(st, ev.scope_item, ev.root_cause, ev.fix_site, ev.affected)) is not None:
        raise Refused(f"{known}: nothing to import")
    return ev.model_copy(update={"id": _next_finding_id(st), "scope_item": _address(st, ev.scope_item)})


@fold("finding.lead", findings=key("id"))
def _finding_lead(st, mp, ev: M.FindingLead, ts: str) -> str:
    """A row in review state `lead` with what the import carries. Which row owes it an answer is not stored
    but read (`facets.owing`)."""
    assert ev.id is not None, "finding.lead is recorded with its allocated id"
    sev = ev.severity or M.UNRATED
    f = RW.find_or_add(st["findings"], "id", ev.id,
                       _lead_row(ev.title, sev, ev.scope_item, ev.affected) | {"lead_from": ev.lead_from})
    for k in ("root_cause", "fix_site"):
        if getattr(ev, k) is not None:
            f.setdefault(k, getattr(ev, k))
    _join(f, "preconditions", ev.preconditions)
    return (f"lead {ev.id} added from {ev.lead_from}: {sev} {ev.title!r} on {ev.scope_item}"
            + (f" (root cause {f['root_cause']})" if f.get("root_cause") else ""))


@fold("lead.picked", findings=key("id"))
def _lead_picked(st, mp, ev: M.LeadPicked, ts: str) -> str:
    """From now on the lead is the picked host's, whichever row recorded it, and its origin says the operator
    picked it."""
    f = RW.find(st["findings"], "id", ev.id)
    if f is None:
        return f"lead {ev.id}: no such lead"
    f.update(scope_item=ev.host, affected=ev.host, lead_by={**f["lead_by"], "picked": True, "on": ev.on})
    return f"lead {ev.id} is about {ev.host}, picked by the operator"


def settling(st: dict, w: Worker, row: str | None, named: Iterable[str | None], hosts: Iterable[str] = ()) -> bool:
    """Whether a scout's session concludes on the host the operator picked for it; False for a handler's. Any
    other scout's finding or dead end is refused, and one about another row or host, or two leads."""
    if w.role == "handler":
        return False
    if FC.picked(st, w.target) is None:
        raise Refused(f"a {w.role} concludes nothing: record a lead (record_lead) or say it in your hand-back — only the "
                      "scout of a host the operator picked records a finding or a dead end")
    host = TR.host_of(w.target)
    leads = [FC.goes_by(st, i) for i in {*filter(None, named)}]
    if row != w.target or {hostkey(h) for h in hosts} - {host} or len(leads) > 1 or not all(
            f is not None and f.get("lead_by") and host in FC.about(f) for f in leads):
        raise Refused(f"your session works {host} and nothing else: name the row {w.target} and one lead of that host as the "
                      "facet, or none for what no lead names. Each lead has a record of its own, and what you see of another "
                      "host is a lead there (record_lead)")
    return True


def _finding_scout(st: dict, mp: dict, ev: M.FindingAdd, w: Worker) -> None:
    """A scout's finding is about its picked host and cites the proof of it."""
    if settling(st, w, ev.scope_item, [ev.facet], ev.hosts) and ev.proof is None:
        raise Refused("a scout's finding is true only once it is shown: record it with `proof`, the exec job of your session "
                      "whose output shows it")


worker_kind("finding.add", target="scope_item", helpers=("scout",), check=_finding_scout)
observes("finding.add", hosts=lambda st, mp, ev: ev.hosts)


def _lead_helper(st, mp, ev: M.LeadAdd, w: Worker) -> None:
    """A helper's lead lands on its handler's row and names no class: only the handler hands a lead to another
    class."""
    if w.role == "handler":
        return
    if ev.scope_item != w.target:
        raise Refused(f"a {w.role}'s lead lands on its handler's row, {w.target or 'none'}, not {ev.scope_item or 'none'}")
    if ev.for_class is not None:
        raise Refused(f"a {w.role}'s lead lands on its handler's row: the hand-over to another class is the handler's "
                      "(name the class in your hand-back)")


worker_kind("lead.add", target=None, helpers=M.HELPER_ROLES, check=_lead_helper)


def _finding_row(st: dict, fid: str) -> str | None:
    """The row of the finding or lead `fid` names, an instance's or an entry point's own when it has one."""
    if (hit := resolve(st, fid)) is None:
        return None
    return (hit[1] or {}).get("scope_item") or hit[0].get("scope_item")


# What a planner's lead may name as its basis, asked in this order: the refusal's word for it, and its reader:
# the row of the record named, "" for one of no row, None for none. A row and a facet are labels alone.
_BASES: tuple[tuple[str, Callable[[dict, Messages, str], str | None]], ...] = (
    ("finding or lead", lambda st, said, b: _finding_row(st, b)),
    ("dead end", lambda st, said, b: (RW.find(st.get("dead_ends") or [], "id", b) or {}).get("target")),
    ("credential", lambda st, said, b: next((c.get("found_on") or b for c in st.get("cred_approvals") or ()
                                             if c["cred"] == b), None)),
    ("row", lambda st, said, b: b if names_row(st, b) else None),
    ("facet", lambda st, said, b: "" if FC.FACET_ID.fullmatch(b) else None),
    ("message of the operator's", lambda st, said, b: "" if said.taken(b) else None),
)


def _cap_refusal(st: dict, ev: M.LeadAdd, si: str) -> str | None:
    """Why the recorder of lead `ev` may record no more now: a session has a cap, the planner one per host,
    the operator none. Leads that ended without a finding count too."""
    who = ev.actor.removeprefix("worker:")
    if who == "operator":
        return None
    host = TR.host_of(si) if who == "planner" else None
    cap = M.SESSION_LEADS_MAX if host is None else M.PLANNER_LEADS_MAX
    held = sum(1 for f in st["findings"] if is_lead(f) and (f.get("lead_by") or {}).get("session") == who
               and (host is None or TR.host_of(f.get("scope_item") or "") == host))
    if held < cap:
        return None
    return (f"{f'the planner has recorded {cap} leads for {host}' if host else f'session {who} has recorded {cap} leads'}, "
            "those that ended included: the most it may")


def _address(st: dict, si: str, for_class: str | None = None) -> str:
    """The row a lead from or for row `si` is addressed to: the host's own row on a host; on a repository `si`
    itself or, with `for_class`, the surface of that class, whether or not the ledger holds its row."""
    host, kind = TR.host_of(si), TR.kind_of(st, si)
    if for_class is None:
        return host if kind.leads_home else si
    if kind.leads_home:
        raise Refused(f"{host} is a host, which takes no class: omit `for_class`, the lead is the host's")
    if not kind.child(for_class):
        raise Refused(f"{host} takes no surface of {for_class}: name one it takes ({kind.takes}), or omit `for_class` for "
                      "a lead on your own row")
    return TR.track_key(host, for_class)


def _picked_on(st: dict, host: str) -> str | None:
    """The row of picked host `host`, as the newest lead recorded on it says; None for a host nobody
    picked."""
    return next((on for f in reversed(st["findings"]) if TR.host_of(on := (f.get("lead_by") or {}).get("on") or "") == host), None)


def _stamped(st: dict, ev: M.LeadAdd, si: str, by: str, origin: str) -> M.LeadAdd:
    """The lead as recorded, refused when a row of the host records its site already or its recorder holds its
    cap. One made of a picked lead for another host (`asset`) gets `on` from the pick that follows it."""
    host = hostkey(ev.host or "") or ev.host
    if ev.site is not None and (known := _known(st, si, None, ev.site, host)) is not None:
        raise Refused(f"{known}: nothing to hand over. Another doubt about the same place is a lead of its own: leave "
                      "`site` out and name the place in the claim")
    if (why := _cap_refusal(st, ev, si)) is not None:
        raise Refused(why)
    return ev.model_copy(update={"id": _next_finding_id(st), "by": by, "scope_item": si, "origin": origin, "host": host,
                                 "on": None if ev.asset else _picked_on(st, host or TR.host_of(si))})


def _planner_lead(st: dict, ev: M.LeadAdd, said: Messages) -> M.LeadAdd:
    """The planner's lead, on a label the ledger may hold no row of. `by` is the row of the first record its
    `source` and `basis` name, the lead's own when that record is of none."""
    if ev.id or ev.by:
        raise Refused("a lead's id and its recorder are the store's")
    basis = [*([ev.source] if ev.source else []), *ev.basis]
    if not ev.scope_item or not basis:
        raise Refused("the planner's lead names the row it goes to and the records it comes from (`basis`)")
    slug = TR.split(ev.scope_item)[1]
    if ev.for_class is not None and slug is not None and ev.for_class != slug:
        raise Refused(f"a lead on {ev.scope_item} is for its class, {slug}, not {ev.for_class}")
    rows = [next((row for _, read in _BASES if (row := read(st, said, b)) is not None), None) for b in basis]
    if unknown := [b for b, row in zip(basis, rows) if row is None]:
        raise Refused(f"{', '.join(unknown)} names no {', '.join(what for what, _ in _BASES[:-1])} or {_BASES[-1][0]}: "
                      "a lead comes from a record you read")
    return _stamped(st, ev, _address(st, ev.scope_item, ev.for_class), rows[0] or ev.scope_item, "planner")


def _operator_lead(st: dict, ev: M.LeadAdd) -> M.LeadAdd:
    """The operator's lead, addressed by the row it names, which the ledger need not hold."""
    if ev.id or ev.by:
        raise Refused("a lead's id and its recorder are the store's")
    if not ev.scope_item:
        raise Refused("a lead names the row it goes to")
    return _stamped(st, ev, _address(st, ev.scope_item, ev.for_class), "operator", "operator")


def _session_lead(st: dict, ev: M.LeadAdd) -> M.LeadAdd:
    """A handler's lead goes out from its own row. A helper's names its handler's row, which is recorded as
    `by`."""
    if ev.id or ev.by or ev.origin:
        raise Refused("a lead is handed over by a handler from its own row (record_lead): its id, its recorder and "
                      "its origin are the store's")
    by = handler_row(ev)
    if by is None:
        if not ev.scope_item:
            raise Refused("a helper's lead names its handler's row (`scope_item`)")
        if ev.source or ev.basis:
            raise Refused("a helper's lead comes from what it saw: its source and basis are the planner's")
        about = hostkey(ev.host or "") if RW.container_kind(st, ev.scope_item) is None else ""     # a picked host's scout names another
        return _stamped(st, ev, about or _address(st, ev.scope_item), ev.scope_item, "session")
    if ev.scope_item or ev.source or ev.basis:
        raise Refused("a lead is handed over by a handler from its own row (record_lead): the row it is addressed to "
                      "is the store's")
    return _stamped(st, ev, _address(st, by, ev.for_class), by, "session")


@admit_projected("lead.add", MESSAGES)
def _lead_add_admit(st, mp, ev: M.LeadAdd, projected: Projected) -> M.LeadAdd:
    if ev.actor == "planner":
        return _planner_lead(st, ev, projected(MESSAGES))
    if ev.actor == "operator":
        return _operator_lead(st, ev)
    return _session_lead(st, ev)


@fold("lead.add", findings=key("id"))
def _lead_add(st, mp, ev: M.LeadAdd, ts: str) -> str:
    """An unrated row in review state `lead`. `lead_by` keeps its origin: who recorded it, what they saw, the
    records it came from (`source`, `basis`) and the row of its picked host (`on`)."""
    assert ev.id and ev.by and ev.scope_item, "lead.add is recorded with its id, its recorder and its row"
    given = {"name": ev.name, "for_class": ev.for_class, "topic": ev.topic, "source": ev.source, "basis": list(ev.basis), "on": ev.on}
    origin = {"row": ev.by, "session": ev.actor.removeprefix("worker:"), "saw": ev.saw, **{k: v for k, v in given.items() if v}}
    RW.find_or_add(st["findings"], "id", ev.id, _lead_row(ev.claim, M.UNRATED, ev.scope_item, ev.host)
                   | ({"fix_site": ev.site} if ev.site else {}) | {"lead_by": origin})
    planner = f" (the planner, from {ev.source or ', '.join(ev.basis)})" if ev.origin == "planner" or ev.source else ""
    return (f"lead {ev.id} added{f' for {ev.for_class}' if ev.for_class else ''}"
            f"{f' about {ev.topic}' if ev.topic else ''}, addressed to {ev.scope_item}; "
            f"recorded by {ev.by}{planner}: {ev.claim!r}" + (f" at {ev.site}" if ev.site else ""))


def _need_finding(st: dict, fid: str) -> tuple[dict, dict | None]:
    """Admission: `fid` names a finding, an instance or an entry point."""
    if (hit := resolve(st, fid)) is None:
        raise Refused(f"findings[{fid}] not found")
    return hit


def claim_refusal(ev: M.FindingReviewEv, rec: dict) -> str | None:
    """Why the claim check of `ev` may not be recorded on `rec`: it rides an accept alone, on a checked proof,
    and may lower the proof's grade but never raise it."""
    if ev.claim is None:
        return "shown and observed belong to an overstated claim" if ev.shown or ev.observed else None
    if ev.verdict != "accept":
        return f"a claim check rides an accept, not a {ev.verdict}: output that supports nothing of the claim is a revise"
    if (grade := proof_grade(rec)) is None:
        return "a claim check needs a checked proof on the draft"
    if ev.claim == "supported":
        return "a supported claim names no shown or observed" if ev.shown or ev.observed else None
    if ev.shown is None or ev.observed is None:
        return "an overstated claim names `shown`, the grade the output supports, and `observed`, the corrected account"
    if M.PROOF_SHOWS.index(ev.shown) > M.PROOF_SHOWS.index(grade):
        return f"shown {ev.shown} is above the proof's grade {grade}: a claim check only lowers it"
    return None


def _review_proof(rec: dict, ev: M.FindingReviewEv) -> None:
    """Record the claim check of `ev` on `rec`'s proof. A grade once lowered is never raised by a later
    check."""
    if ev.claim is None or not rec.get("proof"):
        return
    was = rec["proof"].get("reviewed") or {}
    grades = [g for g in (was.get("grade"), ev.shown) if g in M.PROOF_SHOWS]
    reviewed: dict[str, Any] = {"claim": ev.claim}
    if ev.reviewer is not None:
        reviewed["by"] = ev.reviewer
    if grades:
        reviewed["grade"] = min(grades, key=M.PROOF_SHOWS.index)
    if observed := ev.observed or was.get("observed"):
        reviewed["observed"] = observed
    rec["proof"] = {**rec["proof"], "reviewed": reviewed}


@admit("finding.review")
def _finding_review_admit(st, mp, ev: M.FindingReviewEv) -> M.FindingReviewEv | None:
    """Stamps an accept with the proof it judged, and refuses it when the record cites another by now. The cap
    on revise rounds binds the reviewers, not the operator."""
    f, inst = _need_finding(st, ev.id)
    why = ((confirmation_refusal(f, inst, ev.verdict, ev.duplicate_of) if ev.confirms else None)
           or review_severity_refusal(ev.verdict, ev.severity) or verdict_refusal(st, ev.verdict, f, inst, ev.duplicate_of)
           or claim_refusal(ev, inst or f))
    if why is not None:
        raise Refused(f"{ev.id}: {why}")
    if ev.verdict == "revise" and ev.reviewer and (limit := revise_capped(st, f)) is not None:
        raise Refused(f"{ev.id} has already been revised {limit}x — decide instead: accept "
                      "with the shortfall noted, reject and log why, or checkpoint it to the operator.")
    if ev.draft and (row := draft_row(st, ident(ev.draft))) is not None and ev.draft_sha not in row["shas"]:
        raise Refused(f"{ev.id}: the verdict names no version of {ev.draft} the ledger holds: a review judges a version "
                      "recorded for its draft (draft.version)")
    cited = proof_binding(inst or f) if ev.verdict == "accept" else None
    if cited is not None and ev.proof_sha not in (None, cited):
        raise Refused(f"{ev.id}: the accept judged a proof its record no longer cites (it was recorded again with "
                      "another one, or its check changed): the draft is reviewed on the proof it cites now")
    site = fix_site_form(f["fix_site"]) if ev.duplicate_of and inst is None and f.get("fix_site") else None
    stamp = {k: v for k, v in (("site", site), ("proof_sha", cited)) if v != getattr(ev, k)}
    return ev.model_copy(update=stamp) if stamp else None


def _rollup(f: dict) -> None:
    """A finding with instances or entry points has the highest severity among its own draft's and those a
    review holds."""
    if "draft_severity" in f:
        f["severity"] = min((f["draft_severity"], *(i["severity"] for i in holding(f))), key=severity_rank)


def _stamp_reviewer(rec: dict, ev: M.FindingReviewEv) -> None:
    """`reviewer` is the binding of the last verdict on the draft of `rec` (a finding, an instance or an entry
    point), absent when that named none. A confirmation's accept leaves it."""
    if ev.reviewer is not None:
        rec["reviewer"] = ev.reviewer
    else:
        rec.pop("reviewer", None)


def _review_finding(f: dict, ev: M.FindingReviewEv) -> str:
    """A verdict on finding `f`'s own draft. Any but a confirmation's accept leaves it unconfirmed."""
    if ev.verdict == "detach":
        return f"finding {ev.id}: detach takes an instance off its finding — nothing changed"
    if ev.confirms and ev.verdict == "accept":
        return _confirm(f, ev)
    if ev.verdict == "revise":
        f["revise_rounds"] = f.get("revise_rounds", 0) + 1
    if accepted(f) and ev.verdict != "accept":
        f["promoted"] = False
    f["review"] = ev.verdict
    _stamp_reviewer(f, ev)
    f.pop("confirmation", None)
    f.pop("confirmer", None)
    if ev.note:
        f["note"] = ev.note
    if ev.promoted:
        f["promoted"] = True
    if ev.severity is not None:
        f["draft_severity" if "draft_severity" in f else "severity"] = ev.severity
        _rollup(f)
    return (f"finding {ev.id}: {ev.verdict}" + (f" as {ev.severity}" if ev.severity else "")
            + (" promoted" if ev.promoted else ""))


def _confirm(f: dict, ev: M.FindingReviewEv) -> str:
    """A confirmation's accept leaves the first review and its `reviewer` in place, and may only lower the
    rating."""
    was = own_severity(f)
    lowered = ev.severity is not None and severity_rank(ev.severity) > severity_rank(was)
    if lowered:
        f["draft_severity" if "draft_severity" in f else "severity"] = ev.severity
        _rollup(f)
    f["confirmation"] = LOWERED if lowered else CONFIRMED
    if ev.reviewer is not None:
        f["confirmer"] = ev.reviewer
    else:
        f.pop("confirmer", None)
    if ev.promoted:
        f["promoted"] = True
    return (f"finding {ev.id}: {f['confirmation']}" + (f" from {was} to {ev.severity}" if lowered else f" as {was}")
            + (f" by {ev.reviewer}" if ev.reviewer else ""))


def _review_instance(f: dict, inst: dict, occ: dict | None, ev: M.FindingReviewEv) -> str:
    """A verdict on the draft of an instance or an entry point holds or detaches it. The entry points of an
    instance keep the standing their own verdicts gave them."""
    if ev.verdict not in ("accept", "detach"):
        return f"finding {ev.id}: {_kind(inst)} is held or detached, never {ev.verdict} — nothing changed"
    with editing(f, inst, occ):
        inst["status"] = HOLDS if ev.verdict == "accept" else DETACHED
    _stamp_reviewer(inst, ev)
    if ev.severity is not None and ev.verdict == "accept":
        inst["severity"] = ev.severity
    if ev.promoted:
        inst["promoted"] = True
    _rollup(f)
    return (f"finding {ev.id}: {inst['status']}" + (f" as {ev.severity}" if ev.severity else "")
            + f" — {f['id']} is {f['severity']}")


# what a draft folded in keeps beyond its draft and artifact
_CARRIED = ("scope_item", "proof", "proof_state", "reviewer", "promoted", "site", "path", "hosts")


def _hold(target: dict, src: dict, was: str, ev: M.FindingReviewEv) -> dict:
    """Make `src` a holding record of `target`: the one it has for that draft, else a new instance that names
    the id it had. One held again takes the proof the accept judged and its reviewer, or none when `src` has
    none."""
    target.setdefault("draft_severity", target["severity"])
    held = _placed(target, ident(src["draft"]))
    if held is None:
        inst = {"id": _next_instance_id(target), "draft": src["draft"], "artifact": src["artifact"],
                "severity": src["severity"], "status": HOLDS, "merged_from": was,
                **{k: src[k] for k in _CARRIED if src.get(k)}}
        if ev.severity is not None:
            inst["severity"] = ev.severity
        _instances_of(target).append(inst)
        instance_added(target, inst)
        return inst
    inst, occ = held
    with editing(target, inst, occ):
        for k in ("proof", "proof_state", "reviewer"):
            if src.get(k):
                inst[k] = src[k]
            else:
                inst.pop(k, None)
        inst["status"] = HOLDS
        if occ is None and "id" not in src:      # only a finding's own draft comes without an id
            inst.setdefault("merged_from", was)
        if ev.severity is not None:
            inst["severity"] = ev.severity
    home = occ or inst
    with editing(target, home):
        _join(home, "hosts", src.get("hosts") or ())
    return inst


def _home_of(target: dict, key: str) -> dict:
    """The occurrence of `target` that draft `key` is, or is an entry point of; `target` itself when there is
    none."""
    for occ in (target, *instance_records(target)):
        if finding_key(occ) == key or any(ident(e["draft"]) == key for e in entry_points(occ)):
            return occ
    return target


def _fold_in(st: dict, f: dict, target: dict) -> None:
    """Move what finding `f` holds into `target` and remove its row. Each moved record names the id it first
    had; one whose draft `target` has already stays there as it is."""
    for i in instance_records(f):
        if _record(target, ident(i["draft"])) is None:
            was = i.get("merged_from") or i["id"]
            have = {**{k: v for k, v in i.items() if k != "entry_points"},
                    "id": _next_instance_id(target), "merged_from": was}
            _instances_of(target).append(have)
            instance_added(target, have)
    for occ in (f, *instance_records(f)):
        home = _home_of(target, finding_key(occ))
        for e in entry_points(occ):
            if _record(target, ident(e["draft"])) is None:
                have = {**e, "id": _next_entry_id(home), "merged_from": e.get("merged_from") or e["id"]}
                home.setdefault("entry_points", []).append(have)
                instance_added(target, have, home)
    _join(target, "preconditions", f.get("preconditions") or [])
    _settles(target, f.get("facets") or ())
    for d in st["dead_ends"]:
        if d.get("refuted_by") == f["id"]:
            d["refuted_by"] = target["id"]
    st["findings"].remove(f)


def _merge(st: dict, f: dict, inst: dict | None, occ: dict | None, target: dict, ev: M.FindingReviewEv) -> str:
    """An accept with `duplicate_of`: the draft becomes a holding instance of `target`. A finding goes with
    all it holds; an instance goes alone, detached from its finding, where its entry points stay."""
    _stamp_reviewer(inst or f, ev)
    if inst is not None:
        with editing(f, inst, occ):
            inst["status"] = DETACHED
        _rollup(f)
        moved = _hold(target, inst, inst.get("merged_from") or inst["id"], ev)
    else:
        own = {**{k: f[k] for k in _CARRIED if f.get(k)}, "draft": f["draft"], "artifact": f["container_artifact"],
               "severity": f.get("draft_severity", f["severity"]),
               **({"site": ev.site, **({"path": f["affected"]} if f.get("affected") else {})} if ev.site else {})}
        moved = _hold(target, own, f["id"], ev)
        _fold_in(st, f, target)
    _rollup(target)
    return (f"finding {ev.id}: accept as {moved['id']}, an instance of {target['id']} — {target['id']} is "
            f"{target['severity']}")


@admit("draft.version")
def _draft_version_admit(st, mp, ev: M.DraftVersion) -> None:
    if not is_draft(ev.draft):
        raise Refused(f"{ev.draft!r} is no finding draft (findings/<file>.md)")


@fold("draft.version", drafts=lambda st, mp, ev: (ident(ev.draft),))
def _draft_version(st, mp, ev: M.DraftVersion, ts: str) -> str:
    """New content becomes the latest version, with no verdict yet. One accepted or rejected already owes no
    review, and `owed` None leaves the debt as it stands."""
    row = RW.find_or_add(st.setdefault("drafts", []), "draft", ident(ev.draft), {"shas": [], "writers": []})
    row["scope_item"] = ev.scope_item
    if ev.draft_sha != row.get("sha"):
        row["sha"] = ev.draft_sha
        row.pop("verdict", None)
        if ev.draft_sha not in row["shas"]:
            row["shas"].append(ev.draft_sha)
    for field, names in (("writers", ev.writers), ("served", ev.served)):
        if new := [n for n in names if n not in row.get(field, ())]:
            row[field] = [*row.get(field, ()), *new]
    if ev.owed is False or row.get("verdict") in ("accept", "reject"):
        row.pop("owed", None)
    elif ev.owed:
        row["owed"] = True
    return f"draft {ev.draft}: version {ev.draft_sha[:12]}" + (" owes a review" if row.get("owed") else "")


def _judge_version(st: dict, ev: M.FindingReviewEv) -> None:
    """The verdict settles the version it names, and an older one leaves the latest as it stands. A detached
    draft still owes its review, as a finding of its own."""
    row = draft_row(st, ident(ev.draft)) if ev.draft and ev.draft_sha else None
    if row is None:
        return
    if ev.verdict == "accept":
        if not ev.confirms:
            row["accepted"] = ev.draft_sha
    elif row.get("accepted") == ev.draft_sha:
        del row["accepted"]
    if ev.draft_sha == row["sha"]:
        row["verdict"] = ev.verdict
        if ev.verdict == "detach":
            row["owed"] = True
        else:
            row.pop("owed", None)


@fold("finding.review", findings=lambda st, mp, ev: _rows_of(ev.id, ev.duplicate_of), dead_ends=_refuted_by,
      drafts=lambda st, mp, ev: (ident(ev.draft),) if ev.draft else ())
def _finding_review(st, mp, ev: M.FindingReviewEv, ts: str) -> str:
    """A verdict on the draft `id` names; an accept with `duplicate_of` folds that draft into the finding it
    names."""
    hit = located(st, ev.id)
    if hit is None:
        return f"finding {ev.id}: no such finding"
    f, inst, occ = hit
    with editing(f, inst or f, occ):             # the claim check lands on the record the verdict is about, before a merge
        _review_proof(inst or f, ev)
    _judge_version(st, ev)
    target = RW.find(st["findings"], "id", ev.duplicate_of) if ev.duplicate_of and ev.verdict == "accept" else None
    if target is not None and target is not f and (inst is not None or f.get("draft")):
        return _merge(st, f, inst, occ, target, ev)
    return _review_instance(f, inst, occ, ev) if inst is not None else _review_finding(f, ev)


@admit("finding.promote")
def _finding_promote_admit(st, mp, ev: M.FindingPromote) -> None:
    f, inst = _need_finding(st, ev.id)
    if inst is not None and inst["status"] != HOLDS:
        raise Refused(f"{ev.id} is {inst['status']}: only a holding instance's or entry point's draft is promoted")
    if inst is None and not accepted(f):
        raise Refused(f"{ev.id} is {f.get('review')}: only an accepted finding's draft is promoted")


@fold("finding.promote", findings=lambda st, mp, ev: _rows_of(ev.id))
def _finding_promote(st, mp, ev: M.FindingPromote, ts: str) -> str:
    hit = resolve(st, ev.id)
    if hit is None:
        return f"finding {ev.id}: no such finding"
    (hit[1] or hit[0])["promoted"] = True
    return f"finding {ev.id}: promoted"


@admit("finding.proof")
def _finding_proof_admit(st, mp, ev: M.FindingProofSet) -> M.FindingProofSet:
    """Refused unless the record still cites the pointer checked and, when `proof_sha` is given, that very
    proof. The stamps `withdraws` and `drops_claim` mark a check that changes what a review judged."""
    key_ = ident(ev.draft)
    rec = draft_record(st, key_)
    if rec is None:
        raise Refused(f"no finding is recorded for draft {key_!r}: there is nothing to check")
    pointer = ev.proof.model_dump(exclude_none=True)
    if proof_pointer(rec.get("proof") or {}) != pointer:
        raise Refused(f"{rec['id']} no longer cites the proof that was checked: it was recorded again with another one")
    cited = proof_binding(rec)
    if ev.proof_sha is not None and ev.proof_sha != cited:
        raise Refused(f"{rec['id']}'s proof changed since it was read for this record (checked again, or its file found "
                      "changed in the pod): nothing was recorded — record it again on the proof it cites now")
    checked = _bound(pointer, ev.state, ev.digest, ev.grade if ev.state == "checked" else None)
    drops = True if checked != cited and rec["proof"].get("reviewed") else None
    return ev.model_copy(update={"id": rec["id"], "withdraws": _unbinds(resolve(st, rec["id"]), checked),
                                 "drops_claim": drops})


@fold("finding.proof", findings=lambda st, mp, ev: _rows_of(ev.id),
      drafts=lambda st, mp, ev: (ident(ev.draft),) if ev.withdraws else ())
def _finding_proof(st, mp, ev: M.FindingProofSet, ts: str) -> str:
    """The result replaces that of the check before. A review's claim check stays unless this one is stamped
    `drops_claim`."""
    assert ev.id is not None, "finding.proof is recorded with the id of its finding"
    hit = located(st, ev.id)
    if hit is None or not (rec := hit[1] or hit[0]).get("proof"):
        return f"finding {ev.id}: no proof to check"
    with editing(hit[0], rec, hit[2]):
        rec["proof_state"] = ev.state
        rec["proof"] = {**proof_pointer(rec["proof"]), **({"digest": ev.digest} if ev.digest else {}),
                        **({"stream": ev.stream} if ev.stream else {}), **({"note": ev.note} if ev.note else {}),
                        **({"grade": ev.grade} if ev.grade and ev.state == "checked" else {}),
                        **({"reviewed": rec["proof"]["reviewed"]}
                           if rec["proof"].get("reviewed") and not ev.drops_claim else {})}
    return f"finding {ev.id}: proof {ev.state}" + (_withdraw(st, ev.id) if ev.withdraws else "")


def _report_text(st, ev: Any, names: tuple[str, ...]) -> None:
    """Refuse a text that would change the structure of the document it is printed in, or that holds an
    internal name."""
    slug = st["engagement"]["slug"]
    for name in names:
        if (why := RP.refusal(getattr(ev, name), slug)) is not None:
            raise Refused(f"{name}: {why}")


session_kind("finding.report", "reporter")


@admit("finding.report")
def _finding_report_admit(st, mp, ev: M.FindingReport) -> None:
    """Report text names an accepted finding by its own id: an instance and an entry point have none of their own."""
    f = RW.find(st["findings"], "id", ev.id)
    if f is None:
        raise Refused(f"findings[{ev.id}] not found: report text names an accepted finding by its own id, never an "
                      "instance or an entry point")
    if not accepted(f):
        raise Refused(f"{ev.id} is {f.get('review')}: only an accepted finding takes report text")
    _report_text(st, ev, RP.FIELDS)


@fold("finding.report", findings=key("id"))
def _finding_report(st, mp, ev: M.FindingReport, ts: str) -> str:
    """The fields a deliverable prints for the finding, replacing the earlier ones."""
    f = RW.find(st["findings"], "id", ev.id)
    if f is None:
        return f"finding {ev.id}: no such finding"
    f["report"] = {name: getattr(ev, name) for name in RP.FIELDS}
    return f"finding {ev.id}: report text recorded"


session_kind("report.summary", "reporter")


@admit("report.summary")
def _report_summary_admit(st, mp, ev: M.ReportSummary) -> None:
    _report_text(st, ev, (RP.SUMMARY,))


@fold("report.summary", report_text=lambda st, mp, ev: (RP.SUMMARY,))
def _report_summary(st, mp, ev: M.ReportSummary, ts: str) -> str:
    """The engagement's executive summary, replacing the earlier one."""
    RW.find_or_add(st.setdefault("report_text", []), "field", RP.SUMMARY, {})["text"] = ev.summary
    return f"executive summary recorded ({len(ev.summary)} characters)"


@fold("deliverable.review", deliverable_reviews=appended("deliverable_reviews"))
def _deliverable_review(st, mp, ev: M.DeliverableReview, ts: str) -> str:
    row: dict = {"artifact": ev.artifact, "round": ev.round, "verdict": ev.verdict, "ts": ts}
    for k in ("note", "author", "reviewer"):
        v = getattr(ev, k)
        if v is not None:
            row[k] = v
    st.setdefault("deliverable_reviews", []).append(row)
    return f"deliverable {ev.artifact} round {ev.round}: {ev.verdict}"


def _target_keys(st: dict) -> dict[str, str]:
    """The names a credential entry may use for a target, normalised, each to its recorded spelling: the
    scope.in entries, then the host of each. A coverage row is no key."""
    keys: dict[str, str] = {}
    for x in st.get("scope") or []:
        if x["section"] == "in":
            keys.setdefault(hostname(x["value"]), x["value"])
    for v in list(keys.values()):
        if h := hostkey(v):
            keys.setdefault(hostname(h), h)
    return keys


class _Names(NamedTuple):
    """The names the ledger knows its targets by, normalised; `scope` holds the host of every scope entry, in
    or out."""
    targets: frozenset[str]
    scope: frozenset[str]


_kept: tuple[Any, Any, _Names] | None = None      # the last lent scope and coverage sections read and their names


def _names(st: dict) -> _Names:
    """The names of `st`, kept until its scope or its coverage changes, so that a text asked about costs only
    its words."""
    global _kept
    scope, coverage = st.get("scope"), st["coverage"]
    if (kept := _kept) is not None and kept[0] is scope and kept[1] is coverage:
        return kept[2]
    hosts = {hostkey(x["value"]) for x in scope or ()}
    built = _Names(frozenset({*_target_keys(st), *(hostname(n) for r in coverage for n in RW.names_of(r["scope_item"]))}),
                   frozenset(hosts | {h.removeprefix("*.") for h in hosts}))
    if isinstance(scope, FrozenList) and isinstance(coverage, FrozenList):
        _kept = (scope, coverage, built)
    return built


def named_targets(st: dict, words: Collection[str], mapped: Collection[str], *, document: bool = False) -> set[str]:
    """Those of `words` (normalised) that name a known target, or a mapped host in scope: a worker records any
    text as a host's name, so the map alone does not do. A `document` may name any scope entry's host."""
    known = _names(st)
    return {w for w in words if w in known.targets or (document and w in known.scope)
            or (w in mapped and names_in_scope(st, w))}


def _target(keys: dict[str, str], host: str) -> str | None:
    """The key a credential names `host` by, as the scope records it; None when the scope does not name it."""
    return keys.get(hostname(host))


def _word_host(word: str) -> tuple[str, str | None]:
    """(host, service) of one word: the host of a URL, `user@host` or `host:port`, and its scheme and port
    (None: neither). An IPv6 address without brackets has no port."""
    scheme, rest = word.split("://", 1) if "://" in word else ("", word)
    hostport = rest.split("/")[0].rsplit("@", 1)[-1]           # user@host: the user is the credential's, not a target
    port = hostport.partition("]:")[2] if hostport.startswith("[") else \
        (hostport.partition(":")[2] if hostport.count(":") == 1 else "")
    return hostkey(hostport), ":".join(x for x in (scheme.lower(), port) if x) or None


def _host_key(target: Callable[[str], str | None], mp: dict, word: str) -> tuple[str, str | None] | None:
    """(key, service) of one word: the key of the target its host names, else of the mapped host; None for
    neither."""
    host, service = _word_host(word)
    k = target(host) or RW.mapped(mp, host)
    return None if k is None else (k, service)


def _cred_names(st: dict, mp: dict, ev: M.CredSet) -> set[str]:
    """The names `cred_target` may look up on the map for the entries of `ev`, whose hosts the store then
    loads."""
    out: set[str] = set()
    for raw in (*ev.suspected_on, *ev.services):
        s = raw.strip()
        for spelled in (s, *((m.group(1).strip(),) if (m := _PAREN_SERVICE.fullmatch(s)) else ())):
            out |= {spelled, _word_host(spelled.partition(" ")[0])[0]}
    return out


observes("cred.set", hosts=_cred_names)


def cred_target(st: dict, mp: dict, raw: str, field: str) -> tuple[str, list[str]]:
    """(target key, services) of one entry, which opens with its target: a scope name as written, or its first
    word as a host. What follows (a `(service)` suffix, a scheme or port, other words) is services."""
    keys = _target_keys(st)

    def target(host: str) -> str | None:
        return _target(keys, host)

    s, suffix = raw.strip(), None
    k = target(s)
    if k is None and (m := _PAREN_SERVICE.fullmatch(s)):
        s, suffix = m.group(1).strip(), m.group(2).strip()
        k = target(s)
    if k is not None:
        return k, [suffix] if suffix else []
    head, _, rest = s.partition(" ")
    if hit := _host_key(target, mp, head):
        return hit[0], [x for x in (hit[1], " ".join(rest.split()), suffix) if x]
    shown = sorted(keys.values())
    names = ", ".join(shown[:20]) + (f", … ({len(shown)} in all)" if len(shown) > 20 else "")
    raise Refused(f"{field} entry {raw!r} names no target: start each entry with a scope item or a mapped host "
                  f"({names or 'none recorded yet'}), then the service or user if any — a credential known to work "
                  "nowhere yet names no entry")


@normalise("cred.set")
def cred_targets(st, mp, ev: M.CredSet) -> M.CredSet:
    """The entries become target keys, what they carried beyond the key goes to `services`, and a `username`
    that is one account name fills `identity`."""
    if ev.identity is None and ev.username is not None and (found := accounts.named(ev.username)) is not None:
        ev = ev.model_copy(update={"identity": found})
    if not (ev.suspected_on or ev.services):
        return ev
    services: dict[str, list[str]] = {}
    suspected: list[str] = []
    for raw in ev.suspected_on:
        k, svcs = cred_target(st, mp, raw, "suspected_on")
        if k not in suspected:
            suspected.append(k)
        have = services.setdefault(k, [])
        have.extend(s for s in svcs if s not in have)
    for raw, svcs in ev.services.items():
        k, named = cred_target(st, mp, raw, "services")
        have = services.setdefault(k, [])
        have.extend(s for s in [*named, *svcs] if s and s not in have)
    return ev.model_copy(update={"suspected_on": suspected, "services": {k: v for k, v in services.items() if v}})


def _cred_set_worker(st, mp, ev: M.CredSet, w: Worker) -> None:
    """A worker records no credential as provided by the client, and only a handler says what it derived one
    from. A helper's is no test account and names no target but its own."""
    if ev.found_on == PROVIDED_FOUND_ON:
        raise Refused(f"found_on={PROVIDED_FOUND_ON} marks a credential the client supplied — {ev.actor} names the host")
    if ev.derived_from is not None and w.role != "handler":
        raise Refused(f"{ev.actor} is a helper: derived_from is claimed by the handler that logged in")
    if w.role == "handler":
        return
    if ev.test_account:
        raise Refused(f"{ev.actor} is a helper: a test account is recorded by the handler that created it")
    own = RW.names_of(w.target) - {""}
    named = [*ev.suspected_on, *((ev.found_on,) if ev.found_on else ())]
    other = [t for t in named if t not in own and hostkey(t) not in own]
    if other:
        raise Refused(f"{ev.actor} is a helper on {w.target!r}: its credential may name only that target, not {other} — "
                      "hand the other targets back to the handler")


def _identity_refusal(st: dict, ev: M.CredSet, c: dict | None) -> None:
    """Refuse a record, whoever makes it, that would put a second account row on one identity: a new row, or a
    changed username."""
    if c is not None and (ev.username is None or ev.username == c.get("username")):
        return
    row = {**(c or {}), "cred": ev.cred, **{k: v for k in ("type", "username", "found_on", "test_account")
                                            if (v := getattr(ev, k)) is not None}}
    if (other := LS.recorded_as(st, row)) is not None:
        raise Refused(f"{row.get('username')} is already recorded as {other['cred']}: use that reference")


worker_kind("cred.set", target=None, helpers=("screen",), check=_cred_set_worker)


@admit("cred.set")
def _cred_set_admit(st, mp, ev: M.CredSet) -> M.CredSet:
    """Stamps the row that creates a test account and the account the credential is a session of. Only its
    first record makes a credential a test account and names its `fixture`."""
    if ev.valid_on:
        raise Refused("valid_on is no field of a credential's record: say where it logged in, and how far, with record_outcome")
    c = RW.find(st["cred_approvals"], "cred", ev.cred)
    if ev.username is not None and ev.identity is None and ev.actor.startswith("worker:"):
        raise Refused("username names no single account and identity is not given — give `identity` as one account "
                      "(`REALM\\name`, `name@realm` or `name`), or name only one account in `username`")
    _cred_set_refusal(st, ev, c)
    _identity_refusal(st, ev, c)
    created = c is None and ev.test_account
    return ev.model_copy(update={"owner": handler_row(ev) if created else None,
                                 "fixture": ev.fixture if created else None, "session_of": _session_of(st, c, ev)})


def _cred_set_refusal(st: dict, ev: M.CredSet, c: dict | None) -> None:
    if ev.derived_from is not None:
        if ev.derived_from == ev.cred:
            raise Refused(f"{shown_cred({'cred': ev.cred})[0]} cannot be derived from itself")
        if RW.find(st["cred_approvals"], "cred", ev.derived_from) is None:
            raise Refused(f"derived_from {shown_cred({'cred': ev.derived_from})[0]!r} is no recorded credential — record "
                          "the source first")
        if (c is not None and (was := c.get("session_of"))
                and (a := LS.account_of(st, ev.derived_from)) is not None and a["cred"] != ev.cred
                and not LS.same_account(st, a["cred"], was)):
            raise Refused(f"{ev.cred} is a session of {was}: record a session of {a['cred']} under another reference")
    if c is not None:
        if ev.test_account and not c.get("test_account"):
            raise Refused(f"{ev.cred} was recorded as a found credential: a captured or provided credential is never "
                          "a test account — record the account you created under its own reference")
        if ev.actor.startswith("worker:") and LS.account_row(c):
            for k in ("type", "found_on", "username"):
                if (v := getattr(ev, k)) is not None and c.get(k) and v != c[k]:
                    raise Refused(f"{ev.cred} is an account row: {ev.actor} cannot change its {k} ({c[k]!r}) — "
                                  "the account's rules rest on it; record what you observed under another reference")
        return
    check_ref("cred", ev.cred)
    if not ev.type or not ev.found_on:
        raise Refused("new credential needs type and found_on (the account rules rest on them)")
    if ev.test_account and ev.found_on == PROVIDED_FOUND_ON:
        raise Refused("a provided credential is in use as it is: it is never recorded as a test account")


def _session_of(st: dict, c: dict | None, ev: M.CredSet) -> str | None:
    """The account that `ev`'s source makes the credential a session of, never itself. A session recorded
    under another reference of that same account stays on that one."""
    a = LS.account_of(st, ev.derived_from) if ev.derived_from is not None else None
    if a is None or a["cred"] == ev.cred:
        return None
    was = c.get("session_of") if c is not None else None
    return was if was and LS.same_account(st, a["cred"], was) else a["cred"]


@fold("cred.set", cred_approvals=key("cred"))
def _cred_set(st, mp, ev: M.CredSet, ts: str) -> str:
    """The credential as observed. A session a handler records keeps the row and position of that record, by
    which the pass gives the login turn back."""
    c = RW.find_or_add(st["cred_approvals"], "cred", ev.cred,
                       {"type": ev.type or "password", "username": ev.username, "found_on": ev.found_on or "",
                        "valid_on": [], "suspected_on": [], "use": ev.use or ""})
    for k in ("type", "username", "found_on", "use", "test_account", "fixture", "owner", "session_of"):
        v = getattr(ev, k)
        if v is not None:
            c[k] = v
    if ev.identity is not None:
        c["identity"] = ev.identity.model_dump(exclude_none=True)
    for t in ev.valid_on:
        if t not in c["valid_on"]:
            c["valid_on"].append(t)
        if t in c["suspected_on"]:
            c["suspected_on"].remove(t)
    for t in ev.suspected_on:
        if t not in c["suspected_on"] and t not in c["valid_on"]:
            c["suspected_on"].append(t)
    for t, svcs in ((k, v) for k, v in ev.services.items() if v):
        have = c.setdefault("services", {}).setdefault(t, [])
        have.extend(s for s in dict.fromkeys(svcs) if s not in have)
    if ev.derived_from is not None and (mine := handler_row(ev)) is not None:
        c["session_by"], c["session_after"] = mine, st["last_seq"]
    out = f"cred {ev.cred} ({c['type']}, {c.get('username') or '-'}) valid_on={c['valid_on']} suspected_on={c['suspected_on']}"
    if ev.owner:
        out += f" {ev.owner}'s own test account"
    if ev.session_of:
        out += f" a session of {ev.session_of}"
    return out


observes("chainlink", hosts=lambda st, mp, ev: {x.host for x in (ev.start, ev.end) if isinstance(x, M.LinkEnd)})


@admit_projected("chainlink", FH.FOOTHOLDS)
def _chainlink_admit(st, mp, ev: M.ChainLink, projected: Projected) -> M.ChainLink:
    """A link names its credential by reference, and a finding, accepted or awaiting review, where one makes it. Its ends are what the
    ledger holds (`footholds.link_refusal`), and it is stamped with what it gives for the first time."""
    if ev.credential:
        check_ref("chainlink.credential", ev.credential)
    if ev.finding is not None:
        f = RW.find(st["findings"], "id", ev.finding)
        if f is None:
            raise Refused(f"no finding {ev.finding} — `finding` names the id (F-n) a finding's record reply gave")
        if f.get("review") in (LEAD, "reject"):
            raise Refused(f"{ev.finding} is {f.get('review')}, not a finding that can make a hop")
    view = projected(FH.FOOTHOLDS)
    if ev.end is not None and ev.status != "failed" and (why := FH.link_refusal(st, mp, view, ev.start, ev.end)) is not None:
        raise Refused(why)
    return ev.model_copy(update={"gained": FH.news(st, mp, view, FH.given(ev)),
                                 "gains": True if any(g["kind"] == "result" for g in GL.in_force(st))
                                 and CL.gains(st, ev.model_dump(by_alias=True)) else None})


def _link(st, mp, ev: M.ChainLink) -> tuple[tuple[str, str, str], ...]:
    return ((ev.from_, ev.to, ev.via),)


@fold("chainlink", attack_chain=_link, chain_reaches=lambda st, mp, ev: _link(st, mp, ev) if ev.reaches else (),
      chain_ends=lambda st, mp, ev: _link(st, mp, ev) if ev.end else ())
def _chainlink(st, mp, ev: M.ChainLink, ts: str) -> str:
    """A link is its `from`, `to` and `via`: recorded again, its row is updated in place, and keeps what the record leaves
    out."""
    chain = st["attack_chain"]
    ends = (ev.from_, ev.to, ev.via)
    n, link = next(((n, x) for n, x in enumerate(chain, 1) if (x["from"], x["to"], x["via"]) == ends), (0, None))
    if link is None:
        link = {"from": ev.from_, "to": ev.to, "via": ev.via, "credential": ev.credential}
        chain.append(link)
    elif ev.credential:
        link["credential"] = ev.credential
    if ev.status:
        link["status"] = ev.status
    if ev.finding:
        link["finding"] = ev.finding
    if ev.reaches:
        if (held := CL.reaching(st, link)) is None:
            st.setdefault(CL.REACHES, []).append({"from": ev.from_, "to": ev.to, "via": ev.via, "reaches": list(ev.reaches)})
        else:
            held["reaches"] = list(ev.reaches)
    if ev.end is not None:
        at = {"outside": True} if ev.start == "outside" else {"start": ev.start.model_dump(exclude_none=True)} if ev.start else {}
        row = {"from": ev.from_, "to": ev.to, "via": ev.via, **at, "end": ev.end.model_dump(exclude_none=True)}
        if (was := CL.ended(st).get(CL.ends(link))) is None:
            st.setdefault(CL.ENDS, []).append(row)
        else:
            was.update(row)
    if ev.facet and (at := handler_row(ev)) is not None:
        _settles(link, [[at, ev.facet]])
    shown = (f"{ev.from_} -> {ev.to} via {ev.via}" + (f" (finding {link['finding']})" if link.get("finding") else "")
             + (f" [{link['status']}]" if link.get("status") else "")
             + ("; waiting for the finding's acceptance" if link.get("finding") and not accepted(
                 RW.find(st["findings"], "id", link["finding"]) or {}) else ""))
    return f"chain hop {n} updated: {shown}" if n else f"chain hop {len(chain)}: {shown} ({len(chain)} hops)"


INSTANCE_ROWS, INSTANCE_DRAFTS = "instance_rows", "instance_drafts"
_NO_ROW = ""     # the `scope_item` of a record of no row, told from a row named "" by its `rowless` column


class InstanceRows:
    """The view of `instance_rows`: instances, and the entry points of instances, by the row each was recorded
    for."""
    __slots__ = ("_ask",)

    def __init__(self, ask: PR.Ask) -> None:
        self._ask = ask

    def ids(self, si: str | None = None) -> set[str]:
        """The ids of the records of row `si`; of every row when None."""
        if si is None:
            return self._ask(lambda conn: {r[0] for r in conn.execute("SELECT id FROM p_instance_rows")})
        return self._ask(lambda conn: {r[0] for r in conn.execute(
            "SELECT id FROM p_instance_rows WHERE rowless = 0 AND scope_item = ?", (si,))})


class InstanceDrafts:
    """The view of `instance_drafts`: which findings hold an instance, or an entry point of one, by its draft
    and by its id."""
    __slots__ = ("_ask",)

    def __init__(self, ask: PR.Ask) -> None:
        self._ask = ask

    def owners(self, key: str) -> list[str]:
        """The ids of the findings that hold a record whose draft is pod key `key`, each once, by id."""
        return self._ask(lambda conn: [r[0] for r in conn.execute(
            "SELECT DISTINCT finding FROM instance_drafts WHERE draft_key = ? ORDER BY finding", (key,))])

    def owner(self, rid: str) -> str | None:
        """The finding that holds the record whose id is `rid`; None when none does."""
        hit = self._ask(lambda conn: conn.execute(
            "SELECT finding FROM instance_drafts WHERE id = ? ORDER BY finding LIMIT 1", (rid,)).fetchone())
        return None if hit is None else hit[0]


def _records(conn: sqlite3.Connection, col: str) -> Iterable[tuple[str, str, Any]]:
    """(finding, id, `col`) of every stored instance and of every entry point of one."""
    for fid, iid, value, entries in db.instance_narrow(conn, ("finding", "id", col, "entry_points")):
        yield fid, iid, value
        for e in json.loads(entries or "[]"):
            yield fid, e["id"], e.get(col)


def _carried(rows: Iterable[dict]) -> Iterable[tuple[str, dict]]:
    """(finding, record) of every instance, and every entry point of one, of the finding `rows` that carry them."""
    for f in rows:
        for i in f.get(db.INSTANCES) or ():
            for rec in (i, *entry_points(i)):
                yield f["id"], rec


def _reindexed(conn: sqlite3.Connection, table: str, d: PR.Delta) -> list[dict]:
    """Drop from `table` the rows of each finding the event removed or whose instances it carries; return the
    latter, to index again. A finding that carries none kept its instances, so its rows stay."""
    after = d.after.get(db.FINDINGS, {})
    carried = [r for r in after.values() if db.INSTANCES in r]
    gone = d.before.get(db.FINDINGS, {}).keys() - after.keys()
    conn.executemany(f"DELETE FROM {table} WHERE finding = ?", [(k,) for k in (*(r["id"] for r in carried), *gone)])
    return carried


def _instance_rows_rows(conn: sqlite3.Connection) -> PR.Rows:
    got = dict.fromkeys((si or _NO_ROW, iid, fid, int(si is None)) for fid, iid, si in _records(conn, "scope_item"))
    return {"p_instance_rows": list(got)}


def _instance_rows_update(conn: sqlite3.Connection, d: PR.Delta) -> None:
    conn.executemany("INSERT OR IGNORE INTO p_instance_rows(scope_item, id, finding, rowless) VALUES (?, ?, ?, ?)",
                     [(rec.get("scope_item") or _NO_ROW, rec["id"], fid, int(rec.get("scope_item") is None))
                      for fid, rec in _carried(_reindexed(conn, "p_instance_rows", d))])


def _instance_drafts_rows(conn: sqlite3.Connection) -> PR.Rows:
    got = dict.fromkeys((ident(draft), fid, iid) for fid, iid, draft in _records(conn, "draft"))
    return {INSTANCE_DRAFTS: list(got)}


def _instance_drafts_update(conn: sqlite3.Connection, d: PR.Delta) -> None:
    conn.executemany("INSERT OR IGNORE INTO instance_drafts(draft_key, finding, id) VALUES (?, ?, ?)",
                     [(ident(rec["draft"]), fid, rec["id"])
                      for fid, rec in _carried(_reindexed(conn, INSTANCE_DRAFTS, d))])


# Both are the instances' table read through `rows.ident` and `findings.entry_points`: a change to either, or to where a
# fold files a record, changes the rows a ledger's events give, and bumps `version`.
PR.table(INSTANCE_ROWS, reads=(db.FINDINGS,), before=(db.FINDINGS,), version=2,
         ddl=(("CREATE TABLE IF NOT EXISTS p_instance_rows(scope_item TEXT NOT NULL, id TEXT NOT NULL, "
               "finding TEXT NOT NULL, rowless INTEGER NOT NULL, PRIMARY KEY(scope_item, id, finding, rowless)) "
               "WITHOUT ROWID"),
              "CREATE INDEX IF NOT EXISTS p_instance_rows_finding ON p_instance_rows(finding)"),
         tables=(("p_instance_rows", "scope_item, id, finding, rowless"),), rows=_instance_rows_rows,
         update=_instance_rows_update, view=InstanceRows)
PR.table(INSTANCE_DRAFTS, reads=(db.FINDINGS,), before=(db.FINDINGS,), version=1,
         ddl=(("CREATE TABLE IF NOT EXISTS instance_drafts(draft_key TEXT NOT NULL, finding TEXT NOT NULL, "
               "id TEXT NOT NULL, PRIMARY KEY(draft_key, finding, id)) WITHOUT ROWID"),
              "CREATE INDEX IF NOT EXISTS instance_drafts_id ON instance_drafts(id)",
              "CREATE INDEX IF NOT EXISTS instance_drafts_finding ON instance_drafts(finding)"),
         tables=((INSTANCE_DRAFTS, "draft_key, finding, id"),), rows=_instance_drafts_rows,
         update=_instance_drafts_update, view=InstanceDrafts)


DRAFTS = "drafts"
DRAFT_KINDS = ("draft.version", "finding.review", "finding.add")      # the records whose positions `DRAFTS` keeps


class Drafts:
    """The view of `DRAFTS`: where the log holds the records a draft's review reads. It keeps positions, never
    content."""
    __slots__ = ("_ask",)

    def __init__(self, ask: PR.Ask) -> None:
        self._ask = ask

    def versions(self, key: str, sha: str) -> list[int]:
        """The positions of the `draft.version`s of draft `key` (its pod key) at the content `sha`, oldest first."""
        return self._ask(lambda conn: [seq for (seq,) in conn.execute(
            "SELECT seq FROM p_drafts_version WHERE key = ? AND sha = ? ORDER BY seq", (key, sha))])

    def review(self, key: str) -> int | None:
        """The position of the last `finding.review` that names draft `key` (its pod key); None when none does."""
        return self._one("SELECT seq FROM p_drafts_review WHERE key = ?", key)

    def rated(self, key: str, sha: str) -> int | None:
        """The position of the operator's last rating of draft `key` (its pod key) at the content `sha`; None when he gave
        it none."""
        return self._one("SELECT seq FROM p_drafts_rated WHERE key = ? AND sha = ?", key, sha)

    def author(self, fid: str) -> int | None:
        """The position of the first `finding.add` of finding `fid`; None when none recorded it."""
        return self._one("SELECT seq FROM p_drafts_author WHERE finding = ?", fid)

    def _one(self, sql: str, *args: str) -> int | None:
        hit = self._ask(lambda conn: conn.execute(sql, args).fetchone())
        return None if hit is None else hit[0]


def _drafts_rows(conn: sqlite3.Connection) -> PR.Rows:
    """The rows computed from the log alone, which `_drafts_update` must equal."""
    versions: list[tuple[str, str, int]] = []
    reviews: dict[str, int] = {}
    rated: dict[tuple[str, str], int] = {}
    authors: dict[str, int] = {}
    for e in db.events(conn, kinds=DRAFT_KINDS):
        if e["kind"] == "draft.version":
            if (k := pod_key(e["draft"])) is not None:
                versions.append((k, e["draft_sha"], e["seq"]))
        elif e["kind"] == "finding.review":
            if e.get("draft") and (k := pod_key(e["draft"])) is not None:
                reviews[k] = e["seq"]
                if e["actor"] == "operator" and e.get("severity") and e.get("draft_sha"):
                    rated[k, e["draft_sha"]] = e["seq"]
        elif e.get("id") is not None:
            authors.setdefault(e["id"], e["seq"])
    return {"p_drafts_version": versions, "p_drafts_review": list(reviews.items()),
            "p_drafts_rated": [(*version, seq) for version, seq in rated.items()], "p_drafts_author": list(authors.items())}


def _drafts_update(conn: sqlite3.Connection, d: PR.Delta) -> None:
    """The rows after record `d`: a draft's newest review and a version's newest rating by the operator
    replace the ones before, and a finding keeps its first record."""
    ev = d.ev
    if ev.kind == "draft.version":
        if (k := pod_key(ev.draft)) is not None:
            conn.execute("INSERT INTO p_drafts_version VALUES (?, ?, ?)", (k, ev.draft_sha, d.seq))
    elif ev.kind == "finding.review":
        if ev.draft and (k := pod_key(ev.draft)) is not None:
            conn.execute("INSERT OR REPLACE INTO p_drafts_review VALUES (?, ?)", (k, d.seq))
            if ev.actor == "operator" and ev.severity and ev.draft_sha:
                conn.execute("INSERT OR REPLACE INTO p_drafts_rated VALUES (?, ?, ?)", (k, ev.draft_sha, d.seq))
    elif ev.id is not None:
        conn.execute("INSERT OR IGNORE INTO p_drafts_author VALUES (?, ?)", (ev.id, d.seq))


_DRAFTS_DDL = (
    ("CREATE TABLE IF NOT EXISTS p_drafts_version(key TEXT NOT NULL, sha TEXT NOT NULL, seq INTEGER NOT NULL, "
     "PRIMARY KEY(key, sha, seq)) WITHOUT ROWID"),
    "CREATE TABLE IF NOT EXISTS p_drafts_review(key TEXT PRIMARY KEY, seq INTEGER NOT NULL) WITHOUT ROWID",
    ("CREATE TABLE IF NOT EXISTS p_drafts_rated(key TEXT NOT NULL, sha TEXT NOT NULL, seq INTEGER NOT NULL, "
     "PRIMARY KEY(key, sha)) WITHOUT ROWID"),
    "CREATE TABLE IF NOT EXISTS p_drafts_author(finding TEXT PRIMARY KEY, seq INTEGER NOT NULL) WITHOUT ROWID",
)
# A draft's rows are keyed by its pod key (`rows.pod_key`): a change to it changes the rows a ledger's events give, and
# bumps `version`.
PR.table(DRAFTS, reads=(), kinds=DRAFT_KINDS, version=2, ddl=_DRAFTS_DDL,
         tables=(("p_drafts_version", "key, sha, seq"), ("p_drafts_review", "key"), ("p_drafts_rated", "key, sha"),
                 ("p_drafts_author", "finding")),
         rows=_drafts_rows, update=_drafts_update, view=Drafts)
