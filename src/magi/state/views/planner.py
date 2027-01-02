"""The joins across the ledger (`chain`), a line per target (`seed_summary`), a repository's audit surfaces (`surfaces`)
and what the planner's session reads of the rows (`reading`, `open_facets`) and of the dead ends that wait (`conditions`).

With `planner=True`, `chain` names what a worker's text is about in place of the text (`neutral`). It shows three such
texts: what the scouts read of a list or a range, the preconditions of accepted findings, and the service a login went
over. A credential's origin is its host, and a saved stage is its author and its facets. Directory objects appear as
counts and fixed flags, never by name. A host that awaits a promotion is told in the words of `content/rank.yaml`, never
in the target's.

A planner lens prints each of `SECTIONS` alone and uncut, a page at a time (`section_page`)."""
from __future__ import annotations

import json
from collections import Counter
from collections.abc import Callable, Collection, Iterator, Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime
from itertools import accumulate
from typing import Any, Literal, get_args

from magi.addresses import hostname
from magi.redaction import looks_like_secret

from .. import access as AC
from .. import capability as CP
from .. import chain_links as CL
from .. import dead_ends as DE
from .. import directory as D
from .. import environment as EN
from .. import facets as FC
from .. import footholds as FH
from .. import gates as GT
from .. import goals as GL
from .. import helpers as HS
from .. import landing as LD
from .. import leases as LS
from .. import lifecycle as LC
from .. import neutral as N
from .. import paths as P
from .. import placement as HP
from .. import rank as RK
from .. import reach as R
from .. import rows as RW
from .. import staged as SG
from .. import standing as SDG
from .. import tracks as TR
from .. import wakes as W
from ..findings import accepted, lead_name, ranked_findings
from ..fold.scope import names_in_scope
from ..leases import PROVIDED_FOUND_ON
from ..models import PRECONDITIONS_MAX, SEVERITIES, UNRATED
from ..queries import map_component, map_host
from ..secret_gate import shown_cred
from ..surfaces import gui_surface
from ..text import cut, fitted, on_lines, one_line, short_name
from ..tracks import hostkey
from . import plan as PL
from .common import bounded, live_grants, some
from .directory import domain_summary, shares_summary
from .status import Digest, budget_line, fmt_next


def _surface(st: dict, mp: Mapping, si: str) -> tuple[dict | None, str]:
    """The map host of row `si` and its mapped surface as one phrase."""
    h = map_host(mp, si)
    comp = map_component(st, mp, si)
    if h:
        ports = ", ".join("%s/%s%s" % (p["port"], p["proto"], f":{p['service']}" if p.get("service") else "")
                          for p in h.get("ports", [])[:8])
        extra = len(h.get("ports", [])) - 8
        text = (ports or "no ports mapped") + (f" (+{extra} more)" if extra > 0 else "")
        if held := HP.recorded(st, h["host"]):
            text += "  addresses: " + ", ".join(held)
        if surf := gui_surface(h.get("ports", [])):
            text += "  screen: " + "; ".join(surf)
    elif comp:
        text = f"component ({comp.get('kind') or '?'}), {len(comp.get('entrypoints', []))} entrypoint(s) mapped"
    else:
        text = "nothing mapped yet"
    return h, text


def _seed_line(st: dict, mp: Mapping, si: str) -> str:
    types = _type_states(EN.types(st, mp, si))
    return f"{si}: {_surface(st, mp, si)[1]}" + (f"; business object types: {types}" if types else "")


def seed_summary(st: dict, mp: Mapping) -> str:
    """Each coverage row on a line: its mapped surface and its business object types."""
    return on_lines(_seed_line(st, mp, r["scope_item"]) for r in st["coverage"]) or "(no coverage rows)"


LINKS_SHOWN = 200        # the chain's links the operator's lens lists
PLANNER_ROWS = 40        # rows the planner's lens lists of a section, the findings apart
PLANNER_FINDINGS = 30    # findings it lists, and leads
CHAIN_LENS = "planner-chain"
SectionName = Literal["footholds", "reach", "environment", "inventory", "readings", "findings"]
SECTIONS: tuple[str, ...] = get_args(SectionName)    # the sections a planner lens prints alone (`section_page`)


def _read_on(lens: str, section: str, offset: int) -> str:
    """The call that reads `section` on from row `offset`, as the planner types it."""
    return f'ledger_view(lens="{lens}", section="{section}", offset={offset})'


def _host_rows(st: dict) -> list[dict]:
    """The coverage rows but the child rows and the decomposed parents."""
    return [r for r in st["coverage"] if not TR.is_track(r) and not LC.decomposed(r)]


def live_hosts(st: dict) -> list[str]:
    """The host rows a test account is used on: a repository takes none."""
    return [r["scope_item"] for r in _host_rows(st) if not TR.is_repo(st, r["scope_item"])]


def shown_hosts(st: dict, mp: Mapping) -> dict[str, str]:
    """Each normalised name a free text can give a host, with the host the planner's lines show for it: the key of the
    first row it belongs to, else the map host's own."""
    names: dict[str, str] = {}
    for r in _host_rows(st):
        for name in (hostname(hostkey(r["scope_item"])), AC.host_key(r["scope_item"])):      # the second of a range
            names.setdefault(name, hostkey(r["scope_item"]))
    rows = RW.Names(st, mp)
    for h in RW.hosts(mp):
        row = next(iter(rows.rows_of(h)), None)
        shown = hostkey(row) if row is not None else h["host"]
        for alias in (hostname(h["host"]), *RW.listed(h)):
            names.setdefault(alias, shown)
    return names


def _origin(found_on: str | None, names: dict[str, str]) -> str:
    """The host a credential was found on, or `provided` for one the client gave."""
    if found_on == PROVIDED_FOUND_ON:
        return found_on
    return N.end_parts(found_on, names, {})[0] or "?"


FOOTHOLDS_HEAD = "-- footholds (a line a host: what the run holds there and the accounts that do, then what it lost) --"
HELD_SHOWN, HOLDERS_SHOWN = 8, 4         # the footholds a line names of its host, and the accounts of each


def _foothold_rows(st: dict, mp: Mapping, names: Mapping[str, str]) -> list[str]:
    """A line for each host on which something was ever held, the oldest first; the strongest of it first."""
    on: dict[str, list[FH.Held]] = {}
    for h in FH.held(st, mp):
        on.setdefault(h.at.host, []).append(h)
    out = []
    for host, of in on.items():
        told = [FH.words(h, HOLDERS_SHOWN) for h in FH.strongest(of)]
        more = f" (+{len(told) - HELD_SHOWN} more)" if len(told) > HELD_SHOWN else ""
        out.append(f"  {cut(names.get(host, host), FH.HOST_MAX)}: {'; '.join(told[:HELD_SHOWN])}{more}")
    return out


def _foothold_lines(st: dict, mp: Mapping, names: Mapping[str, str]) -> list[str]:
    rows = _foothold_rows(st, mp, names)
    more = len(rows) - PLANNER_ROWS
    return [FOOTHOLDS_HEAD, *(rows[:PLANNER_ROWS] or ["  none"]),
            *([f"  (+{more} more: {_read_on(CHAIN_LENS, 'footholds', PLANNER_ROWS)})"] if more > 0 else [])]


def _reach_line(st: dict, mp: Mapping, si: str) -> str:
    h, surface = _surface(st, mp, si)
    return f"  {si}: " + (f"reach {R.current(st, mp, h, si).text}; " if h else "") + surface


REACH_HEAD = "-- mapped services and reach (per host row) --"


def _reach_lines(st: dict, mp: Mapping) -> list[str]:
    rows = [r["scope_item"] for r in _host_rows(st)]
    more = len(rows) - PLANNER_ROWS
    out = [REACH_HEAD, *[_reach_line(st, mp, si) for si in rows[:PLANNER_ROWS]],
           *([f"  (+{more} more: {_read_on(CHAIN_LENS, 'reach', PLANNER_ROWS)})"] if more > 0 else [])]
    return out if len(out) > 1 else out + ["  none"]


TYPES_SHOWN = 16         # business object types a planner line lists per row, then "(+N more)"


def _type_states(states: dict[str, str]) -> str:
    """Business object types with their states in fixed words, never how a state was seen. A slug that looks like a
    secret is withheld."""
    shown = [f"{name} {EN.WORDS[state]}" for name, state in states.items() if looks_like_secret(name) is None]
    more = len(shown) - TYPES_SHOWN
    return "; ".join(shown[:TYPES_SHOWN]) + (f" (+{more} more)" if more > 0 else "")


ENVIRONMENT_HEAD = "-- environment (per host row: each business object type and whether one can be created there) --"


def _environment_rows(st: dict, mp: Mapping, rows: Sequence[str]) -> list[str]:
    """Those of `rows` whose map names a business object type, each with its types."""
    return [f"  {si}: {types}" for si in rows if (types := _type_states(EN.types(st, mp, si)))]


def _environment_lines(st: dict, mp: Mapping) -> list[str]:
    """The business object types among the first PLANNER_ROWS host rows; the rows past those are not counted."""
    lines = _environment_rows(st, mp, [r["scope_item"] for r in _host_rows(st)[:PLANNER_ROWS]])
    return [ENVIRONMENT_HEAD, *lines] if lines else []


def _served_by(st: dict, d: dict, names: dict[str, str]) -> str:
    """The hosts in scope that served domain row `d`; one out of scope is not named."""
    hosts: list[str] = [names.get(h.lower()) or h for h in d["hosts"] if names_in_scope(st, h)]
    return ", ".join(dict.fromkeys(hosts)) or "-"


def _directory_lines(st: dict, names: dict[str, str]) -> list[str]:
    """The domains and the shares per host, in counts and fixed flags: never the name of an object."""
    doms, shares = st.get("directory") or [], st.get("shares") or []
    if not doms and not shares:
        return []
    return ["-- directory (per domain: counts and fixed flags; per host: shares) --",
            *(f"  domain {d['domain']} (served by {_served_by(st, d, names)}): "
              f"{domain_summary(d, D.flagged_users(d))}" for d in doms),
            *(f"  shares on {names.get(r['host'].lower(), r['host'])}: {shares_summary(r)}" for r in shares)]


INVENTORY_HEAD = ("-- what awaits a promotion, the first to promote first (name each by the key its line gives, by its host where "
                  "it gives none; a cluster's key makes its first host the target, the others are confirmed on that row, "
                  "and it is one target of the budget) --")
ABOVE_FLOOR = "  above the floor:"
FLOOR = "  -- the floor: what stands below it is yours to ask for, with a reason --"
MEMBERS_SHOWN = 5         # the hosts a line names of those its first host stands for


def _waiting_line(w: RK.Waiting) -> str:
    """What awaits a promotion, with the key that promotes it where that is not the host. A cluster's label is never
    shown: it holds page titles a target wrote."""
    h, others = w.first, w.members[1:]
    left = len(others) - MEMBERS_SHOWN
    return " · ".join([
        f"  {h.place}. {h.host}: {h.told}",
        *([f"key {w.key}"] if w.key != h.host else []),
        *([f"stands for {len(w.members)} hosts, also {', '.join(others[:MEMBERS_SHOWN])}" + (f" (+{left})" if left > 0 else "")]
          if others else []),
        *([f"not reached by {', '.join(h.missed)}"] if h.missed else []),
        *([f"labels: {', '.join(x.says for x in h.labels)}"] if h.labels else [])])


def _inventory_lines(st: dict, digest: Digest | None) -> list[str]:
    """The first PLANNER_ROWS of what awaits a promotion, and the run's budget."""
    if digest is None or not digest.waiting:
        return []
    more = len(digest.waiting) - PLANNER_ROWS
    return [INVENTORY_HEAD, *_rows(_waiting_parts(digest.waiting), 0, PLANNER_ROWS),
            *([f"  ({more} more: {_read_on(CHAIN_LENS, 'inventory', PLANNER_ROWS)})"] if more > 0 else []),
            budget_line(st, digest)]


READ_PARTS_HEAD = "-- what each scout handed back of its part of a list or a range, whole (the scout's words) --"
READINGS_HEAD = "-- the reading of each host, in the order of the list (the scout's words) --"


def _reading_parts(digest: Digest | None) -> tuple[_Part, ...]:
    """What the scouts read, in their words: what each said of its part, then the reading of each host."""
    parts, read = (digest.parts, digest.readings) if digest is not None else ((), ())

    def part(p: RK.PartRead) -> str:
        return one_line(f"  {len(p.hosts)} host(s), {', '.join(p.hosts)}: {p.said}")
    return (_Part(READ_PARTS_HEAD, len(parts), lambda lo, hi: [part(p) for p in parts[lo:hi]]),
            _Part(READINGS_HEAD, len(read), lambda lo, hi: [
                one_line(f"  {h.place}. {h.host} ({h.stands}): {says}") for h, says in read[lo:hi]]))


def _reading_lines(digest: Digest | None) -> list[str]:
    parts = _reading_parts(digest)
    more = sum(p.count for p in parts) - PLANNER_ROWS
    return [*_rows(parts, 0, PLANNER_ROWS),
            *([f"  ({more} more: {_read_on(CHAIN_LENS, 'readings', PLANNER_ROWS)})"] if more > 0 else [])]


def _readings_section(st: dict, mp: Mapping, digest: Digest | None) -> _Section:
    return _Section(None, _reading_parts(digest), PLANNER_ROWS)


def _finding_line(f: dict, names: dict[str, str]) -> str:
    sev = f.get("severity")
    line = "  %s [%s%s] %s review=%s%s category=%s" % (
        f["id"], sev if sev in SEVERITIES else UNRATED, f"/{f['status']}" if f.get("status") else "",
        N.asset(f.get("affected") or f.get("scope_item"), names, f.get("scope_item") or "-"), f.get("review"),
        " promoted" if f.get("promoted") else "", N.category(f.get("title"), f.get("scope_item")))
    if cves := N.cve_ids(f.get("title")):
        line += " cve=" + ",".join(cves)
    if (decision := CP.standing(f)) is not None:
        line += f" capability={decision}"
    return line


def _lead_line(st: dict, f: dict, names: dict[str, str]) -> str:
    """Lead `f` as a finding is listed, with the row that owes it an answer."""
    return f"{_finding_line(f, names)} row={FC.owing(st, f) or '-'}"


def _precondition_lines(f: dict) -> list[str]:
    """The first PRECONDITIONS_MAX preconditions of an accepted finding, whose records may name more between them: a
    worker's text, so JSON data, and one that looks like a secret is withheld."""
    pre = [p for p in f.get("preconditions") or () if looks_like_secret(p) is None][:PRECONDITIONS_MAX]
    return [f"    preconditions: {json.dumps(pre, ensure_ascii=False)}"] if pre and accepted(f) else []


FINDINGS_HEAD = "-- findings (id [severity/status] asset, review, category) --"
LEADS_HEAD = ("-- leads (imported from another engagement or recorded in this run: no finding until a handler proves "
              "it) --")


def _finding_rows(found: Sequence[dict], names: dict[str, str], proves: Mapping[str, Sequence[str]]) -> list[str]:
    """Each of `found` with the leads it proves under an id of its own (`proves`), and its preconditions."""
    return [x for f in found for x in (
        _finding_line(f, names) + (f" proves={','.join(proves[f['id']])}" if f["id"] in proves else ""),
        *_precondition_lines(f))]


def _lead_lines(st: dict, names: dict[str, str], start: int) -> list[str]:
    """The leads that still owe an answer. The findings section holds them from row `start` on."""
    found = FC.unanswered(st)
    more = len(found) - PLANNER_FINDINGS
    if not found:
        return []
    return [LEADS_HEAD, *[_lead_line(st, f, names) for f in found[:PLANNER_FINDINGS]],
            *([f"  ({more} more: {_read_on(CHAIN_LENS, 'findings', start + PLANNER_FINDINGS)})"] if more > 0 else [])]


def _finding_lines(st: dict, names: dict[str, str]) -> list[str]:
    """The findings, then the leads under their own heading. A title is never shown, only its category and CVE ids."""
    ranked = ranked_findings(st)
    more = len(ranked) - PLANNER_FINDINGS
    out = [FINDINGS_HEAD, *_finding_rows(ranked[:PLANNER_FINDINGS], names, FC.proves(st)),
           *([f"  (+{more} more: {_read_on(CHAIN_LENS, 'findings', PLANNER_FINDINGS)})"] if more > 0 else [])]
    return (out if ranked else out + ["  none"]) + _lead_lines(st, names, len(ranked))


def _cred_ref(c: dict, planner: bool) -> str:
    """A credential's reference. The planner's view withholds one that is malformed or looks like a secret."""
    return shown_cred(c)[0] if planner else c["cred"]


def _found_on(c: dict, planner: bool, names: dict[str, str]) -> str | None:
    """Where a credential was found: the recorded text, in the planner's view only the host it names."""
    return _origin(c.get("found_on"), names) if planner else c.get("found_on")


def _unused_cred_lines(st: dict, rights: Mapping[str, Sequence[AC.Right]], planner: bool, names: dict[str, str]) -> list[str]:
    return ["-- unused credentials (no right stands by them) --",
            *["  %s (%s, %s) found_on=%s -> suspected %s [%s]" %
              (_cred_ref(c, planner), c.get("type"), c.get("username") or "-", _found_on(c, planner, names),
               ",".join(c.get("suspected_on") or []) or "nothing", LS.status(st, c))
              for c in st["cred_approvals"] if c["cred"] not in rights]]


def _untried(st: dict, mp: Mapping, ways: Sequence[AC.Way], creds: Collection[str]) -> dict[str, list[str]]:
    """The rows on whose host each of `creds` was neither tried nor suspected, by any name of the host."""
    at: dict[str, set[str]] = {c["cred"]: {*map(AC.host_key, c.get("suspected_on") or ())} - {""}
                               for c in st["cred_approvals"] if c["cred"] in creds}
    for w in ways:
        if w["cred"] in at and w["host"]:
            at[w["cred"]].add(w["host"])
    names, rows = AC.names_on(st, mp, {h for hosts in at.values() for h in hosts}), {r["scope_item"]: AC.own_names(r["scope_item"]) for r in st["coverage"]}
    known = {cred: {n for h in hosts for n in names[h]} for cred, hosts in at.items()}
    return {cred: [si for si, own in rows.items() if own.isdisjoint(on)] for cred, on in known.items()}


def _reuse_lines(st: dict, mp: Mapping, ways: Sequence[AC.Way], rights: Mapping[str, Sequence[AC.Right]], planner: bool) -> list[str]:
    untried = _untried(st, mp, ways, rights.keys())
    lines = ["  %s (%s) works on %s -> untried: %s" %
             (_cred_ref(c, planner), c.get("username") or "-", some([*dict.fromkeys(r.host for r in rights[c["cred"]])]), some(left))
             for c in st["cred_approvals"] if (left := untried.get(c["cred"]))]
    return ["-- untried credential reuse (a credential a right stands by x in-scope host it was not tried on) --", *(lines or ["  none"])]


def _try_line(w: AC.Way) -> str:
    """The newest answer of one way, and the right that stands by it where that is not what the answer says."""
    ref, user = shown_cred({"cred": w["cred"], "username": AC.account_text(w)})
    at = AC.place_text(w["host"], w["place"], w["service"]) if w["place"] == AC.SERVICE else (
        f"{w['host'] or 'destination not recorded'} {AC.service_label(w['service'])}")
    stands = [text for r in AC.rights([w]) if (text := AC.strength_text(r)) != w["answer"]]
    return (f"  {ref if w['cred'] else 'no recorded credential'}{user} on {at}: {w['answer']}"
            f" ({w['count']}, last {w['last_ts'] or 'time not recorded'})" + "".join(f"; holds {text}" for text in stands))


def _try_lines(ways: Sequence[AC.Way]) -> list[str]:
    if not ways:
        return []
    more = len(ways) - PLANNER_ROWS
    return ["-- recorded login tries (newest answer per pair, then the right it holds where that is another) --",
            *[_try_line(w) for w in ways[:PLANNER_ROWS]],
            *([f"  (+{more} more pairs)"] if more > 0 else [])]


def _open_use_lines(uses: Sequence[AC.Use]) -> list[str]:
    return bounded("-- used with no outcome on record (a credential, or an account a tool showed logging in with none) --",
                   [f"  {x}" for x in AC.use_lines(uses, some)], PLANNER_ROWS)


def _lockout_section(st: dict, mp: Mapping, now: datetime | None) -> list[str]:
    """The refused logins against each known lockout policy at `now`; without a time none can be counted."""
    lines = AC.lockout_lines(AC.lockouts(st, mp, None, now), PLANNER_ROWS) if now is not None else []
    return [f"-- account lockout ({AC.SEEN_NOTE}) --", *(f"  {line}" for line in lines)] if lines else []


def _unowned_host_lines(st: dict, mp: Mapping) -> list[str]:
    rows = RW.Names(st, mp)
    return ["-- mapped hosts with no coverage row --",
            "  " + (", ".join(h["host"] for h in RW.hosts(mp) if not rows.rows_of(h)
                               and not rows.owners_of(HP.holder(st, h["host"]) or "")) or "none")]


def _barren_lines(st: dict, planner: bool, names: dict[str, str]) -> list[str]:
    harvested = {_found_on(c, planner, names) for c in st["cred_approvals"]}
    barren = [r["scope_item"] for r in st["coverage"] if LC.state(r) == LC.COVERED
              and RW.names_of(r["scope_item"]).isdisjoint(harvested)]
    return ["-- covered hosts that yielded no credential (incomplete harvest?) --", "  " + (", ".join(barren) or "none")]


def _revisit_candidate_lines(st: dict) -> list[str]:
    return ["-- re-visit candidates (closed on budget/transient, not clean) --",
            "  " + (", ".join(f"{r['scope_item']}({r.get('verdict')})" for r in st["coverage"]
                             if r.get("verdict") in ("exhausted_budget", "exhausted_transient")) or "none")]


def _credential_revisit_lines(st: dict) -> list[str]:
    """The reopened rows, each with what reopened it: the keys of its grants not yet consumed."""
    return ["-- reopened by a new account, a met dead end, a CVE proved elsewhere or a new port, product or domain "
            + "(state=revisit) --",
            "  " + (", ".join(f"{r['scope_item']}(<-{','.join(g['cred'] for g in live_grants(r))})"
                             for r in st["coverage"] if LC.state(r) == LC.REVISIT) or "none")]


def chain(st: dict, mp: Mapping, *, planner: bool = False, inventory: Digest | None,
          places: Sequence[FC.FacetPlace] = FC.FACET_ORIGINS, now: datetime | None = None) -> str:
    """The joins across the ledger; the module docstring says how `planner` words them. `places` is the `order.facets`
    of the kind of work, and only the planner's lens reads `inventory`."""
    names = shown_hosts(st, mp) if planner else {}
    ways = AC.tried(st, mp)
    held, rights = AC.rights(ways), AC.by_cred(ways)
    return on_lines([
        *([*_foothold_lines(st, mp, names), *_reach_lines(st, mp),
           *_environment_lines(st, mp), *_directory_lines(st, names), *_inventory_lines(st, inventory),
           *_reading_lines(inventory)]
          if planner else []),
        *_unused_cred_lines(st, rights, planner, names),
        *_reuse_lines(st, mp, ways, rights, planner),
        *_open_use_lines(AC.unanswered(st, mp, ways=ways)),
        *_try_lines([w for w in ways if w["basis"] or not w["host"]]),      # a use on a known host stands above
        *_lockout_section(st, mp, now),
        *_unowned_host_lines(st, mp),
        *_barren_lines(st, planner, names),
        *_revisit_candidate_lines(st),
        *_credential_revisit_lines(st),
        *([] if planner else bounded("-- attack chain links (numbered) --", [f"  {CL.fmt_link(n, h)}" for n, h in P.shown_links(st, CL.links(st, waiting=True))], LINKS_SHOWN)),
        *(_finding_lines(st, names) if planner else []),
        "-- ranked next --",
        *fmt_next(st, mp, held, places, SG.closed_words if planner else SG.words, now=now).split("\n"),
    ])


@dataclass(frozen=True)
class _Part:
    """A run of a section's rows under a heading of its own."""
    head: str
    count: int                                  # the rows it holds
    lines: Callable[[int, int], list[str]]      # the lines of its rows [lo, hi), rendered when asked


@dataclass(frozen=True)
class _Section:
    """A section as a page reads it."""
    head: str | None            # the heading over its parts; None where the first part's heading is the section's
    parts: tuple[_Part, ...]
    size: int                   # the rows of a page, which is also where the lens cuts the section


def _reach_section(st: dict, mp: Mapping, digest: Digest | None) -> _Section:
    rows = [r["scope_item"] for r in _host_rows(st)]
    return _Section(None, (_Part(REACH_HEAD, len(rows), lambda lo, hi: [_reach_line(st, mp, si) for si in rows[lo:hi]]),),
                    PLANNER_ROWS)


def _environment_section(st: dict, mp: Mapping, digest: Digest | None) -> _Section:
    """Its rows are the host rows, though only one whose map names a business object type has a line."""
    rows = [r["scope_item"] for r in _host_rows(st)]
    return _Section(None, (_Part(ENVIRONMENT_HEAD, len(rows), lambda lo, hi: _environment_rows(st, mp, rows[lo:hi])),),
                    PLANNER_ROWS)


def _waiting_parts(waiting: Sequence[RK.Waiting]) -> tuple[_Part, ...]:
    """What awaits a promotion in the order of the list, cut in two at the floor."""
    above = sum(w.first.band.promotes for w in waiting)

    def part(head: str, rows: Sequence[RK.Waiting]) -> _Part:
        return _Part(head, len(rows), lambda lo, hi: [_waiting_line(w) for w in rows[lo:hi]])
    return part(ABOVE_FLOOR, waiting[:above]), part(FLOOR, waiting[above:])


def _inventory_section(st: dict, mp: Mapping, digest: Digest | None) -> _Section:
    return _Section(INVENTORY_HEAD, _waiting_parts(digest.waiting if digest is not None else ()), PLANNER_ROWS)


def _findings_section(st: dict, mp: Mapping, digest: Digest | None) -> _Section:
    """Its rows are the findings, then the leads that still owe an answer."""
    names, ranked, found, proves = shown_hosts(st, mp), ranked_findings(st), FC.unanswered(st), FC.proves(st)
    return _Section(None, (_Part(FINDINGS_HEAD, len(ranked), lambda lo, hi: _finding_rows(ranked[lo:hi], names, proves)),
                           _Part(LEADS_HEAD, len(found), lambda lo, hi: [_lead_line(st, f, names) for f in found[lo:hi]])),
                    PLANNER_FINDINGS)


def _footholds_section(st: dict, mp: Mapping, digest: Digest | None) -> _Section:
    rows = _foothold_rows(st, mp, shown_hosts(st, mp))
    return _Section(None, (_Part(FOOTHOLDS_HEAD, len(rows), lambda lo, hi: rows[lo:hi]),), PLANNER_ROWS)


_SECTION_VIEWS: dict[str, Callable[[dict, Mapping, Digest | None], _Section]] = {
    "footholds": _footholds_section, "reach": _reach_section, "environment": _environment_section, "inventory": _inventory_section,
    "readings": _readings_section,
    "findings": _findings_section}


def _spans(parts: Sequence[_Part], offset: int, end: int) -> Iterator[tuple[_Part, int, int]]:
    """(part, lo, hi) for each part with rows among the section's [offset, end); lo and hi count the part's own rows."""
    at = 0
    for p in parts:
        lo, hi = max(offset - at, 0), min(end - at, p.count)
        if lo < hi:
            yield p, lo, hi
        at += p.count


def _rows(parts: Sequence[_Part], offset: int, end: int) -> list[str]:
    """The lines of the section's rows [offset, end), under the headings of their parts."""
    return [ln for p, lo, hi in _spans(parts, offset, end) for ln in (p.head, *p.lines(lo, hi))]


def _page_end(lens: str, section: str, offset: int, end: int, total: int) -> str:
    """Where a page stands in its section, and the call that reads on while rows are left."""
    if not total:
        return "  none"
    if offset >= total:
        return f"  (the section holds {total} rows: none from row {offset})"
    if end < total:
        return f"  (rows {offset + 1}-{end} of {total}; read on: {_read_on(lens, section, end)})"
    return f"  (rows {offset + 1}-{end} of {total}: the section's end)"


def section_page(st: dict, mp: Mapping, lens: str, section: str, offset: int, *, inventory: Digest | None) -> str:
    """One page of `section`, one of SECTIONS, from its row `offset`. `lens` is the planner lens the page's last line
    names to read on. Only the page's rows are rendered."""
    s = _SECTION_VIEWS[section](st, mp, inventory)
    total = sum(p.count for p in s.parts)
    end = min(offset + s.size, total)
    body = _rows(s.parts, offset, end)
    head = [s.head] if s.head is not None else [] if body else [s.parts[0].head]
    return on_lines([*head, *body, _page_end(lens, section, offset, end, total)])


def _surface_rows(st: dict, si: str) -> list[str]:
    rows = TR.track_rows(st, si)
    out = [f"surfaces ({len(rows)}):"]
    for r in rows:
        verdict = r.get("verdict")
        out.append(f"  {r['track']}: {r['state']}" + (f", {verdict}" if verdict not in (None, "not_reached") else ""))
    return out


def _landing_lines(landing: Mapping[str, Any] | None, have: list[str]) -> list[str]:
    """The sink surfaces and the business modules of a repository's newest landing that are not among its surfaces
    `have`. A module is named only by the slug its surface takes."""
    if landing is None:
        return ["landing: none recorded (its scout has not landed)"]
    sinks = LD.sinks_line(landing.get("proposed") or {}, have)
    return [f"landing #{landing['seq']} {landing['ts']} (the gate census as read then):",
            f"  sink surfaces its gate census proposes, with no surface yet: {sinks or 'none'}",
            f"  {LD.modules_text(landing, have) or 'business modules with no surface: none'}"]


def _open_lines(st: dict, si: str) -> list[str]:
    """The lead classes and the preconditions no surface of repository row `si` holds, under the slug a surface would
    take. A precondition is shown as JSON data, and one that looks like a secret is withheld."""
    leads_open = LD.uncovered_leads(st, si)
    pre = {slug: (fid, text) for slug, (fid, text) in LD.open_preconditions(st, si).items()
           if looks_like_secret(text) is None}
    when = "" if TR.core_placed(st, si) else ", each opened once every other surface has had its first handler"
    return ["lead classes no surface holds (slug: lead): "
            + ("; ".join(f"{slug}: {fid}" for slug, fid in leads_open.items()) or "none"),
            f"preconditions no surface covers (slug: finding or dead end, precondition{when}): "
            + ("; ".join(f"{slug}: {fid}, {json.dumps(text, ensure_ascii=False)}" for slug, (fid, text) in pre.items())
               or "none")]


def surfaces(st: dict, si: str | None, landing: Mapping[str, Any] | None) -> str:
    """The audit surfaces of repository row `si` and what they leave open. ValueError for any other row."""
    if not si or TR.coverage_row(st, si) is None or not TR.is_repo(st, si):
        raise ValueError(f"the surfaces lens takes a repository row as its target, not {si or 'none'}")
    whole = any(h["scope_item"] == si for h in st["handlers"])
    head = (f"SURFACES {si}: room for {TR.room(st, si)} more ({TR.SURFACES_MAX} in all)"
            + ("; a handler of its own audits it whole: it takes no surface" if whole else ""))
    have = [r["track"] for r in TR.track_rows(st, si)]
    return on_lines([head, *_surface_rows(st, si), *_landing_lines(landing, have), *_open_lines(st, si)])


# ---------------------------------------------------------------- the reading (a turn's prompt)

READING_ROWS = 12           # the rows one reading holds a part of; the rest are only counted
READING_MAX = 8_000         # characters of one reading
FACETS_SHOWN = 20           # the facets a row's block lists of each state, and the lead rows
CONDITIONS_MAX = 4_000      # characters of the dead ends that wait for a condition
OPEN_MAX = 6_000            # characters of the open facets a fresh session reads
GAINED_MAX, GOALS_MAX = 6_000, 2_000        # characters of the footholds a turn's records gave, and of the open goals read backwards
LEGS_SHOWN, STEPS_SHOWN, UNTRIED_SHOWN = 4, 5, 5        # what the line of a foothold names of its way, of the open steps and of the credentials
GOAL_HOSTS = 4              # the hosts a goal's line names of each standing


def _facet_named(f: Mapping) -> str:
    """A facet by its id, its subject, its origin and its declaration's title, else its name."""
    subject = f.get("subject") or {}
    about = subject.get("per", "row") + (f" {subject['key']}" if subject.get("key") else "")
    title = (f.get("decl") or {}).get("title")
    named = title if title is not None else FC.shown_name(f)
    return f"{f['id']} ({about}, {f['origin']})" + (f" {named!r}" if named else "")


def _facet_open(f: Mapping, rank: Mapping[str, int]) -> str:
    needs = (f.get("decl") or {}).get("needs") or ()
    at = rank.get(str(f.get("id")))
    return (f"    {FC.WORDS[FC.OPEN]} {_facet_named(f)}" + (f" rank {at + 1}" if at is not None else "")
            + (f" needs {', '.join(needs)}" if needs else ""))


def _facet_waiting(f: Mapping, said: Mapping) -> str:
    return (f"    {FC.WORDS[FC.WAITING]} {_facet_named(f)} {FC.why_words(FC.WAITING, said, 'planner')}"
            f": {said['reason']!r}")


def _facet_ruled(st: dict, f: Mapping) -> str:
    ruling = FC.ruling(st, f, FC.RULED_OUT)
    return f"    {FC.WORDS[FC.RULED_OUT]} {_facet_named(f)} {FC.why_words(ruling['how'], ruling, 'planner')}"


def _failed_words(st: dict, at: HS.Lookup) -> str:
    """What follows the name of the facet that a product whose lookups failed is ruled on (`at`)."""
    ended = ", ".join(x.ended for x in FC.lookups_failed(st, FC.product(at.facet)))
    return f"; not looked up by {ended}; a ruling out of {at.facet['id']} holds for the product on every row"


def facet_block(st: dict, mp: Mapping, si: str, *, planner: bool) -> list[str]:
    """Row `si`'s facets counted, then those open, waiting and ruled out. `planner`: whether a planner directs. Of the
    open facets about a product whose lookups failed, only the one it is ruled on (`facets.to_rule`) is listed."""
    held = [(f, s) for f, s in FC.states(st, si, mp) if s != FC.WITHDRAWN]
    if not held:
        return []
    rank = {fid: i for i, fid in enumerate(FC.ranked(st, planner=planner))}
    shown = FC.by_rank(st, held, planner=planner)
    failed = {f["id"]: at for f, s in shown if s in FC.OWES and (at := FC.to_rule(st, FC.product(f))) is not None}
    said = {fid: _failed_words(st, at) for fid, at in failed.items() if at.facet["id"] == fid}
    lines = [_facet_open(f, rank) + said.get(f["id"], "") for f, s in shown
             if s == FC.OPEN and (f["id"] in said or f["id"] not in failed)][:FACETS_SHOWN]
    lines += [_facet_waiting(f, FC.held(st, si, f)["said"]) + said.get(f["id"], "")
              for f, s in shown if s == FC.WAITING][:FACETS_SHOWN]
    lines += [_facet_ruled(st, f) for f, s in shown if s == FC.RULED_OUT][:FACETS_SHOWN]
    return [f"  facets: {PL.row_words(held)}", *lines]


def _gained_ids(gained: Sequence[Mapping], *kinds: str, key: str = "id") -> list[str]:
    return list(dict.fromkeys(str(e[key]) for e in gained if e["kind"] in kinds and e.get(key)))


def _row_findings(st: dict, gained: Sequence[Mapping], names: dict[str, str]) -> list[str]:
    ids = set(_gained_ids(gained, "finding.add", "finding.review", "lead.add"))
    return [f"  finding {_finding_line(f, names).strip()}" for f in ranked_findings(st) if f["id"] in ids]


def _row_dead_ends(st: dict, gained: Sequence[Mapping]) -> list[str]:
    ids = set(_gained_ids(gained, "deadend.add"))
    return [f"  dead end {d['id']} [{d.get('deadend_kind') or d.get('kind') or '-'}]"
            f" {short_name(d.get('objective') or '', d.get('name'))!r}"
            for d in st.get("dead_ends") or () if d.get("id") in ids]


def _row_creds(gained: Sequence[Mapping]) -> list[str]:
    return ["  credential %s%s" % shown_cred(e) for e in gained if e["kind"] == "cred.set"]


def _saved_line(s: W.Saved, now: datetime) -> str:
    return f"next, {SG.WHOSE[s.entry['by']]}: {str(s.entry.get('objective') or '')[:200]!r} ({s.words(now)})"


def _row_stage(st: dict, si: str, saved: Mapping[str, W.Saved], now: datetime) -> list[str]:
    """The stage in course while the row's handler is active, else the next one saved."""
    h = RW.find(st.get("handlers") or (), "scope_item", si) or {}
    if h.get("status") == "active":
        return [f"  stage in course: {str(h.get('objective') or '')[:200]!r}"]
    return [f"  {_saved_line(saved[si], now)}"] if si in saved else []


def _row_asks(st: dict, history: GT.History, si: str) -> list[str]:
    """The row's open gates, each with its standing in the planner's words."""
    return [f"  ask, {g['kind']}: {GT.worded(GT.standing(st, history, g), 'planner')}"
            f": {str(g['next_step'])[:120]!r}" for g in GT.of(st, si)]


def _row_orders(st: dict, gained: Sequence[Mapping], planner: bool) -> list[str]:
    """The standing orders in force among what the row gained. An order for the whole engagement names no row, so it is
    in no row's part."""
    ids = set(_gained_ids(gained, "order.add"))
    return [f"  order {SDG.order_line(o)}" for o in SDG.in_force(st, planner=planner) if o["id"] in ids]


def _row_goals(st: dict, si: str) -> list[str]:
    return [f"  goal {g['id']} ({g['kind']}): {g['text'][:120]}" for g in GL.unmet(st) if si in (g.get("rows") or ())]


def lead_rows(st: dict, si: str) -> list[str]:
    """The rows opened for host row `si`'s leads: counted, then the first FACETS_SHOWN, the open ones first."""
    rows = [r for r in TR.track_rows(st, si) if TR.is_lead_slug(r["track"])]
    if not rows:
        return []
    opened = [r for r in rows if not LC.done(r)]
    cap = st["control"]["max_handlers_per_host"]
    out = [f"  lead rows: {len(rows)} ({len(opened)} open; at most {cap} rows of this host run at once)"]
    for r in [*opened, *(r for r in rows if LC.done(r))][:FACETS_SHOWN]:
        f = FC.lead_of(st, r)
        said = f" {lead_name(f)!r}" + (f" at {f['fix_site']}" if f.get("fix_site") else "")
        out.append(f"    {r['scope_item']} [{LC.state(r)}] {f['id']}{FC.proven_words(f)}{said}")
    return out


def _row_part(st: dict, mp: Mapping, history: GT.History, si: str, gained: Sequence[Mapping], names: dict[str, str], *,
              saved: Mapping[str, W.Saved], planner: bool, now: datetime) -> list[str]:
    """One row's part of the reading: the unmet goals that name it, what it gained, and where its work stands."""
    body = [*_row_goals(st, si), *_row_orders(st, gained, planner), *_row_findings(st, gained, names),
            *_row_dead_ends(st, gained), *_row_creds(gained), *_row_stage(st, si, saved, now),
            *_row_asks(st, history, si), *facet_block(st, mp, si, planner=planner), *lead_rows(st, si)]
    return [f"{si}:", *(body or ["  nothing gained"])]


def reading(st: dict, mp: Mapping, history: GT.History, gained: Mapping[str, Sequence[Mapping]], *,
            saved: Mapping[str, W.Saved], planner: bool, now: datetime) -> str:
    """What the rows of `gained` gained since the planner's session last read: each has its events tagged
    `kinds.GAINED`, oldest first. `history` is the gate history at the snapshot's head. The `saved` stages of the rows
    with no part of their own, those that wait on the same hosts, follow with a line each. What passes READING_MAX is cut
    at a line, and the rows not shown whole are counted."""
    if not gained:
        return ""
    names = shown_hosts(st, mp)
    rows = list(gained)[:READING_ROWS]
    parts = [_row_part(st, mp, history, si, gained[si], names, saved=saved, planner=planner, now=now) for si in rows]
    waits = [f"  {si}: {_saved_line(s, now)}" for si, s in saved.items() if si not in rows]
    lines = [*(line for part in parts for line in part), *(["Stages that wait on these hosts:", *waits] if waits else [])]
    ends = [*accumulate(map(len, parts)), *range(len(lines) - len(waits) + 1, len(lines) + 1)]     # each row's last line
    later = len(gained) - len(rows)

    def more(left: int) -> str:
        shown = len(lines) + later - left
        return (f"(+{later + sum(end > shown for end in ends)} rows left out whole or in part: "
                'ledger_view(lens="spawn-brief", target=<row>) reads one)')
    return "\n".join(fitted(lines, READING_MAX, more, later=later))


def conditions(st: dict) -> str:
    """The dead ends that wait for a condition: in one line how many wait for what the pass meets alone, with the three oldest, then
    those that wait for a judgement, the newest first, each with its row and its numbered conditions."""
    judged, met = list[dict](), list[dict]()
    for d in filter(DE.conditional, st["dead_ends"]):
        (judged if any(w["kind"] == DE.JUDGEMENT for *_, w in DE.conditions(d)) else met).append(d)
    oldest = "; ".join(f"{d['id']} on {d['target']} ({' or '.join(DE.wait_words(w) for *_, w in DE.conditions(d))})" for d in met[:3])
    return "\n".join(fitted(
        [*([f"  {len(met)} that the harness meets itself, the oldest first: {oldest}"] if met else []),
         *(f"  {d['target']}: {short_name(d['objective'], d.get('name'))!r}, {DE.waiting_words([d])}" for d in reversed(judged))],
        CONDITIONS_MAX, lambda n: f'  (+{n} older: ledger_view(lens="spawn-brief", target=<row>) lists a row\'s)'))


def gained(st: dict, mp: Mapping, news: Sequence[Mapping]) -> str:
    """The footholds that the records of a turn gave (`news`, the `gained` of each), one a line: who holds it, the last accesses of the
    way there, the steps open on its host, and the credentials the run holds that nobody tried there. What covers a foothold by now
    stands for it."""
    if not news:
        return ""
    at, tries = AC.machines(st, mp, {g["host"] for g in news}), AC.tried(st, mp)
    held, ways, leads = FH.strongest(FH.held(st, mp, at.keys())), FH.Ways(st, mp), FC.leads_by_row(st)
    untried = _untried(st, mp, tries, AC.by_cred(tries).keys())

    def line(h: FH.Held) -> str:
        called = next(m for m in at.values() if m.key == h.at.host).called
        rows = [si for r in st["coverage"] if AC.host_key(TR.host_of(si := r["scope_item"])) in called]
        legs, steps = FH.legs(ways.way(h.at)), [cut(f["decl"]["title"], FH.HOST_MAX) for si in rows for f, s in FC.states(st, si, mp, leads=leads)
                                                if s == FC.OPEN and FC.declared(f)]
        creds = [cut(shown_cred({"cred": c})[0], FH.ACCOUNT_MAX) for c, left in untried.items() if not {*left}.isdisjoint(rows)]
        before = f"{len(legs) - LEGS_SHOWN} before, " if len(legs) > LEGS_SHOWN else ""
        return "; ".join((
            f"  {cut(h.at.host, FH.HOST_MAX)} {FH.words(h, HOLDERS_SHOWN)}",
            f"way there: {before}{' > '.join(FH.leg_words(st, x, via=False) for x in legs[-LEGS_SHOWN:])}",
            f"open steps: {some(steps, STEPS_SHOWN) or 'none'}", *([f"held and never tried there: {some(creds, UNTRIED_SHOWN)}"] if creds else [])))
    shown = dict.fromkeys(next((h for h in held if FH.covers(h.at, FH.Foothold(at[g["host"]].key, g.get("service") or "", g["level"]))), None)
                          for g in news)
    return "\n".join(fitted([line(h) for h in shown if h is not None], GAINED_MAX,
                            lambda n: f"  (+{n} more: {_read_on(CHAIN_LENS, 'footholds', 0)})"))


def goals_back(st: dict, mp: Mapping) -> str:
    """The open goals read backwards: where the run stands on the hosts of each (`footholds.sorted_hosts`), those of its rows or, where
    it names none, every host that has a row."""
    hosts, out = [si for r in st["coverage"] if RW.own_host(st, si := r["scope_item"]) is not None], []
    for g in GL.unmet(st):
        on = FH.sorted_hosts(st, mp, [si for si in hosts if GL.about(g, si)])
        by = [(s, [cut(TR.host_of(h), FH.HOST_MAX) for h, now in on.items() if now == s]) for s in FH.STANDINGS]
        out.append(f"  {g['id']}: " + ("; ".join(f"{len(of)} {s}" + (f" ({some(of, GOAL_HOSTS)})" if of else "") for s, of in by)
                                       if on else "no host of its own"))
    return "\n".join(fitted(out, GOALS_MAX, lambda n: f"  (+{n} more goals)"))


def open_facets(st: dict, mp: Mapping, *, planner: bool) -> str:
    """The open facets that block their row's close (`facets.blocks`), in the rank in force. Those about a product whose
    lookups failed show as the one it is ruled on (`facets.to_rule`), with how many rows hold it open."""
    held, rows = [], {}
    leads = FC.leads_by_row(st)
    for r in st.get("coverage") or ():
        for f, s in FC.states(st, r["scope_item"], mp, leads=leads):
            rows.setdefault(str(f.get("id")), r["scope_item"])
            if s == FC.OPEN and FC.blocks(f):
                held.append((f, s))
    on = Counter(FC.product(f) for f, _ in held)
    lines: dict[str, str] = {}
    for f, _ in FC.by_rank(st, held, planner=planner):
        at = FC.to_rule(st, key := FC.product(f))
        told = f if at is None else at.facet
        if told["id"] not in lines:
            lines[told["id"]] = (f"  {rows[told['id']]}: {_facet_named(told)}"
                                 + ("" if at is None else f"; open on {on[key]} rows{_failed_words(st, at)}"))
    return "\n".join(fitted([*lines.values()], OPEN_MAX,
                            lambda n: f'  (+{n} more: ledger_view(lens="spawn-brief", target=<row>) lists a row\'s)'))
