"""What the ledger tells a session of its coverage row: the brief it starts from and a handler's lookup in it.

`SECTIONS` is the table of a brief's sections, in their order. `spawn_brief` shows all of them, `stage_brief` what a
handler's stage is sent, and `row_page` one by its name. The three kinds of section are told in
docs/architecture/worker-tools.md ("A handler's brief and its lookup").

A sibling, a host of the row's cluster that is no target itself, gets no finding of its own: the ledger attributes every
record of a row to the row's host. Nothing here reads a clock: the caller gives the time, and a brief without one tells
no account lockout."""
from __future__ import annotations

import json
from collections.abc import Callable, Collection, Iterable, Mapping, Sequence
from dataclasses import dataclass, replace
from datetime import datetime
from functools import cached_property
from types import MappingProxyType
from typing import TYPE_CHECKING, Literal, get_args

from magi.redaction import looks_like_secret

from .. import access as AC
from .. import artifacts as SA
from .. import attempts as AT
from .. import capability as CP
from .. import dead_ends as DE
from .. import directory as D
from .. import environment as EN
from .. import facets as FC
from .. import fixtures as FX
from .. import footholds as FH
from .. import gates as GT
from .. import kinds as K
from .. import leases as LS
from .. import lifecycle as LC
from .. import obligations as OB
from .. import pipeline_runs as RN
from .. import placement as HP
from .. import rank as RK
from .. import reach as R
from .. import rows as RW
from .. import standing as SDG
from .. import tracks as TR
from ..allocation import SWEEP
from ..attempts import CEILING_GRANTORS, attempt_ceiling, effective_cap
from ..facets import owed
from ..findings import accepted, findings, fmt_finding, fmt_lead, handed, is_lead, linked
from ..fold.findings import flaw_host
from ..fold.gates import owed_cleanup
from ..intel import CHANGES_HEAD, change_line, changes, shared_intel
from ..models import FINDING_HOSTS_MAX, LIMITS_MAX, SAID_MAX
from ..queries import latest_facts, map_component, map_host
from ..surfaces import gui_surface
from ..text import cut, on_lines
from . import plan as PL
from .common import (
    bounded,
    built_with,
    capability_words,
    dead_end_line,
    engagement_words,
    goal_lines,
    identity,
    live_grants,
    removal_words,
    some,
)
from .directory import domain_summary, shares_summary
from .lease import lease_brief

if TYPE_CHECKING:
    from ..store import EventStore

# The most lines a brief shows of each list, the rest counted (`accounts`: the most names on one line)
BRIEF_LIMITS = {"footholds": 6, "way": 8, "ports": 30, "facts": 20, "entrypoints": 20, "findings": 10, "host_findings": 60, "leads": 30,
                "creds": 10, "lockout": 10, "dead_ends": DE.SHOWN_MAX, "kept_live": 48,
                "tables": 20, "cleanup": 10, "changes": 10, "listeners": 8, "gates": 8, "siblings": 5, "intel": 10, "accounts": 10}


SIBLINGS_LISTED = FINDING_HOSTS_MAX    # the siblings of a cluster a brief names (as many as one finding's hosts take)


@dataclass(frozen=True)
class ClusterBrief:
    """What the list of hosts says of a row's host."""
    host: RK.Host
    promoted: bool                  # a promotion from the inventory made the row
    cluster: RK.Cluster | None
    siblings: tuple[str, ...]       # the cluster's members that are no target of their own


def cluster_brief(store: EventStore, si: str, admits: Callable[[str], bool] | None = None) -> ClusterBrief | None:
    """What the list of hosts says of row `si`'s host, None when it does not hold it. The siblings are the cluster's
    members without a coverage row, and only those that `admits`, the caller's scope check, holds when given."""
    host = TR.host_of(si)
    with store.pinned():        # the list and the rows at one head: a host promoted since is a row, not a sibling
        ranked, st = store.ranking(), store.state
        if (h := ranked.get(host)) is None:
            return None
        row, cluster = TR.coverage_row(st, host), ranked.cluster(h.cluster)
        rows = {of.host for n in RW.own_names(st) if (of := ranked.get(n)) is not None} | {h.host}
    siblings = tuple(m for m in (cluster.members if cluster is not None else ()) if m not in rows and (admits is None or admits(m)))
    return ClusterBrief(h, row is not None and TR.from_inventory(row), cluster, siblings)


def _cluster_lines(si: str, on: ClusterBrief | None) -> list[str]:
    """Why the row's host was promoted, then its cluster. A confirmed sibling is named in the host's finding and gets
    none of its own, because the ledger attributes every record of the row to its host."""
    if on is None:
        return []
    host, cluster = TR.host_of(si), on.cluster
    seen = [f"what the scans saw of {host} and why it was promoted (none of it recorded as a lead): {on.host.told}"
            + (f"; not reached by {', '.join(on.host.missed)}" if on.host.missed else "")] if on.promoted else []
    if cluster is None or not on.siblings:
        return seen
    own = ("this row's host is its first host" if cluster.members[0] == on.host.host
           else f"its first host is {cluster.members[0]}")
    shown, left = on.siblings[:SIBLINGS_LISTED], len(on.siblings) - SIBLINGS_LISTED
    return [*seen,
            f"cluster {cluster.key} ({cut(cluster.label, 100)}): {len(cluster.members)} hosts that look alike; {own}",
            f"siblings of {host}, no target of their own ({len(on.siblings)}): {', '.join(shown)}"
            + (f", and {left} more" if left > 0 else ""),
            (f"siblings rule: prove a weakness on {host} first. Then confirm it on each sibling with the same "
             "deterministic, non-destructive check (the request or command that proved it, nothing that changes "
             "state), its output saved under evidence/. Record one finding for the root cause, on "
             f"{host}, the row's own: its `affected` is the location it proves on {host} (the route, for an entry "
             "point), never a sibling, its `hosts` names each confirmed sibling as this brief lists it, and its draft "
             "pairs each with the evidence file of its check. Record no finding for a sibling: the ledger attributes "
             f"every record of this row to {host}. A sibling that does not confirm stays out of `hosts` and the draft: "
             "say so in your hand-back. A sibling the scope check refuses is out of scope: leave it.")]


def _surface_lines(r: RowBrief) -> list[str]:
    """An audit surface works its own class of testing; what it finds off that class it records and leaves."""
    slug, repo = r.row["track"], TR.host_of(r.si)
    t = TR.track_of(slug)
    others = [x["track"] for x in TR.track_rows(r.st, repo) if x["scope_item"] != r.si]
    return [f"TRACK {slug} of repo {repo}" + (f" — stage skills: {', '.join(t.families)}" if t else ""),
            "  Work this track's class of testing only. Anything off-track you find is recorded and left to its track"
            + (f" ({', '.join(others)})" if others else "") + ": another class's weakness with record_lead, a new "
            "service as a map fact, a credential with record_cred; do not pursue it in this session."]


# What a session on a lead's row leaves to the other rows of its host (content/roles/handler.md, "A row given to a lead")
LEAD_ROW_RULES = (
    "  The declared steps about the host are the host row's: answer none but those your brief lists.",
    "  A new signal is a lead of the host (`record_lead`, no `for_class`), not work for this session.",
    ("  Another row of the host may be at work: this row's shell, session and test account are its own, and you use "
     "none that another row holds."))


def _lead_lines(r: RowBrief) -> list[str]:
    """The lead the row was opened for, its session's rules, and the sites the host's other leads and findings name."""
    own = FC.lead_of(r.st, r.row)
    host, lead = TR.host_of(r.si), FC.lead_facet(own)
    basis = "; ".join(str(b) for b in lead["basis"] if b)
    at = flaw_host(r.st, host)
    sites = [f"  - {f['id']} {f['fix_site']}: {'lead' if is_lead(f) else 'finding'}{FC.proven_words(f)}, on "
             f"{(FC.owing(r.st, f) if is_lead(f) else None) or f['scope_item']}" for f in r.st["findings"]
             if f["id"] != lead["id"] and f.get("fix_site") and f.get("scope_item")
             and flaw_host(r.st, f["scope_item"], f.get("affected") if is_lead(f) else None) == at]
    return [f"LEAD {lead['id']} of host {host}{FC.proven_words(own)}: {lead['claim']}",
            *([f"  site: {lead['site']}"] if lead.get("site") else []),
            f"  topic: {(own.get('lead_by') or {}).get('topic') or 'other'}",
            f"  recorded by {lead['by']}; what it rests on: {basis or '-'}",
            *LEAD_ROW_RULES,
            *bounded("sites the host records already (a lead at one of them is refused):", sites, BRIEF_LIMITS["leads"])]


# What a child row's brief says of it, by the kind of its row
_TRACK_LINES: Mapping[str, Callable[[RowBrief], list[str]]] = {TR.LIVE: _lead_lines, TR.REPOSITORY: _surface_lines}


def track_brief(r: RowBrief) -> list[str]:
    """The lead or the audit surface that a child row stands for; nothing for any other row."""
    return _TRACK_LINES[TR.child_kind(r.row["track"]).name](r) if TR.is_track(r.row) else []


def _spawn_title(st: dict, si: str) -> str:
    return f"=== SPAWN BRIEF: {si} ({engagement_words(st['engagement'])}) ==="


def _port_line(p: dict) -> str:
    return "  %s/%s %s %s %s %s" % (p["port"], p["proto"], p["state"], p.get("service") or "",
                                    p.get("product") or "", p.get("version") or "")


def _fact_lines(facts: list[dict]) -> list[str]:
    return bounded("  facts (latest per what, newest first):",
                    [f"  fact[{f.get('confidence')}] {f['what']}: {f['value']}" for f in latest_facts(facts)],
                    BRIEF_LIMITS["facts"])


def _port_keys(si: str, h: dict, p: dict) -> tuple[str, str]:
    """The keys by which a facet's subject names port `p` of a map host `h` of row `si`: `rows.port_key`, and
    `<product> <version>` in lower case."""
    product = f"{p.get('product') or ''} {p.get('version') or ''}"
    return RW.port_key(si, h, p), FC.subject_key(product.lower(), product)


def _host_lines(si: str, h: dict, addresses: Sequence[str], ports: frozenset[str] | None = None) -> list[str]:
    """A map host of row `si` with the `addresses` recorded for it, and with only the ports that `ports` names
    (`_port_keys`) when given. Its business object types are left to a section of their own."""
    surf = gui_surface(h.get("ports", []))
    shown = [p for p in h.get("ports", []) if ports is None or not ports.isdisjoint(_port_keys(si, h, p))]
    return ["surface: %s %s os=%s tags=%s" % (h["host"], ",".join(h.get("hostnames", [])) or "-",
                                              h.get("os") or "?", ",".join(h.get("tags", [])) or "-"),
            *([f"  addresses: {', '.join(addresses)}"] if addresses else []),
            *bounded(None, [_port_line(p) for p in shown], BRIEF_LIMITS["ports"]),
            *_fact_lines([f for f in h.get("facts", []) if not EN.is_object_fact(f["what"])]),
            *(["screen surfaces: " + "; ".join(surf) + "  (rules/core.md §5b; one entry point among others)"]
              if surf else [])]


def _entry_line(ep: dict) -> str:
    return "  entry %s  %s  auth=%s %s" % (ep["name"], ep.get("ref") or "-", ep.get("auth") or "?", ep.get("notes") or "")


def _component_lines(comp: dict) -> list[str]:
    return ["component: %s lang=%s kind=%s tags=%s" % (comp["path"], comp.get("language") or "?",
                                                       comp.get("kind") or "?", ",".join(comp.get("tags", [])) or "-"),
            *bounded(None, [_entry_line(ep) for ep in comp.get("entrypoints", [])], BRIEF_LIMITS["entrypoints"]),
            *_fact_lines(comp.get("facts", []))]


def _mapped_lines(r: RowBrief) -> list[str]:
    """The row's map host, those of the addresses it holds, and its component."""
    comp = map_component(r.st, r.mp, r.si)
    if not r.host and not comp:
        return ["surface: nothing mapped yet — cold target, recon first"]
    held = [h for h in RW.machine(r.st, r.mp, r.si) if not RW.is_map_host(h, r.si)]
    return [*(x for h in (*((r.host,) if r.host else ()), *held) for x in _host_lines(r.si, h, HP.recorded(r.st, h["host"]), r.ports)),
            *(_component_lines(comp) if comp else [])]


# What reopened a row, by the reason of its grant (`models.RevisitReason`); `{key}` is the grant's `cred` in words
_REVISIT_WHY: Mapping[str, str] = {"valid_on": "access {key} is confirmed here",
                                   "condition": "a condition of dead end {key} is met",
                                   "cve": "{key} was proved on another host",
                                   "surface": "{key} was found on it after it closed",
                                   "account": "a right on it or in its domain was won after it closed, as {key}"}


def _reopened_lines(row: dict, live: list[dict]) -> list[str]:
    """The live grants that reopened the row; those that only raised its attempt ceiling are `_ceiling_lines`'s."""
    revisits = [g for g in live if g.get("reason") not in CEILING_GRANTORS]
    if not revisits:
        return []
    return [("REOPENED (revisit) — this target was closed; it was reopened for another pass. "
             "Focus this pass on what reopened it:"),
            *[f"  - {_REVISIT_WHY[g['reason']].format(key=FC.subject_words(row, g['cred']))} (+{g['budget']} attempts)" for g in revisits]]


def _ceiling_lines(st: dict, row: dict, live: list[dict]) -> list[str]:
    """The attempt ceiling as approved gates raised it, with who granted how many attempts."""
    granted: dict[str, int] = {}
    for g in live:
        if (by := CEILING_GRANTORS.get(g.get("reason", ""))) is not None:
            granted[by] = granted.get(by, 0) + g["budget"]
    if not granted:
        return []
    raised = ", ".join(f"+{n} attempts by {by}" for by, n in granted.items())
    k = attempt_ceiling(st, row)
    return [f"attempt ceiling raised: {raised} ({k.used}/{k.cap} used)"]


def _reopen_lines(st: dict, row: dict) -> list[str]:
    live = live_grants(row)
    return [*_reopened_lines(row, live), *_ceiling_lines(st, row, live)]


def _work_lines(st: dict, row: dict) -> list[str]:
    """The work the harness observed on the row."""
    used = AT.used(st, row.get("scope_item") or "")
    if not (used or row.get("work_calls")):
        return []
    return [f"work so far: {used}/{effective_cap(st, row)} attempts counted, work calls: {row.get('work_calls', 0)}"]


def _facet_ledger_lines(st: dict, mp: Mapping, row: dict, planner: bool) -> list[str]:
    """The row's facets in the rank in force, then its sessions' own subjects. The withdrawn are left out, and so are
    the leads that owe an answer, which the brief lists with its leads."""
    if (si := row.get("scope_item")) is None:
        return []
    fs = FC.subjects(st, si)
    shown = FC.by_rank(st, ((f, s) for f, s in FC.states(st, si, mp)
                            if s != FC.WITHDRAWN and not (FC.is_lead_facet(f) and s in FC.OWES)), planner=planner)
    own = [{"name": a["facet"], **a} for a in AT.loose(st, si, fs)]
    if not (shown or own):
        return []
    fcap, waits = st["control"]["per_facet_attempt_cap"], DE.dormant(st, si)
    return [("facet ledger (counted attempts on each success condition — continue these counts, don't restart "
             "them; achieved and advanced are not counted):"),
            *["  - " + facet_line(st, si, f, FC.held(st, si, f), fcap,
                                  waits.get(f["id"]) or waits.get(f["name"]), s) for f, s in shown],
            *["  - " + facet_line(st, si, f, FC.held(st, si, f), fcap, waits.get(f["name"])) for f in own]]


HOST_FINDING_TITLE = 80      # characters of a listed finding's title in `_host_finding_rows`


# Which records a section keeps for a stage (`RowBrief.keeps_*`); None: every one.
Keep = Callable[[Mapping], bool] | None


def _finding_rows(st: dict, si: str, keep: Keep = None) -> list[str]:
    return ["  - " + fmt_finding(f) + identity(f) + capability_words(st, f) for f in findings(st)
            if linked(f, si) and (keep is None or keep(f))]


def _lead_rows(st: dict, si: str, keep: Keep = None) -> list[str]:
    """The imported leads that still owe an answer on any row of the host that row `si` shares its findings with
    (`tracks.finding_host`)."""
    host = TR.finding_host(st, si)
    return ["  - " + fmt_lead(f) for f in FC.unanswered(st)
            if not handed(f) and f.get("scope_item") and TR.finding_host(st, f["scope_item"]) == host
            and (keep is None or keep(f))]


def _handed_rows(st: dict, si: str, keep: Keep = None) -> list[str]:
    """The leads that row `si` itself owes an answer."""
    return ["  - " + fmt_lead(o["lead"]) for o in owed(st, si) if keep is None or keep(o)]


def _waiting_rows(st: dict, si: str) -> list[str]:
    """For a child row: the handed leads addressed to a class of its repository that no open surface holds, so that the
    repository's row owes the answer (`facets.owing`)."""
    row = TR.coverage_row(st, si)
    if row is None or not TR.is_track(row):
        return []
    host = row.get("parent") or TR.host_of(si)
    return ["  - " + fmt_lead(f) for f in FC.unanswered(st) if handed(f) and TR.split(f.get("scope_item") or "")[0] == host
            and f["scope_item"] != host and FC.owing(st, f) == host]


def _host_finding_rows(st: dict, si: str) -> list[str]:
    """The accepted findings of the host's other rows. A draft with the same root cause is an instance of that finding,
    and one at the same fix site an entry point of it."""
    host = TR.handler_host(st, si)
    return [f"  - {f['id']} {f.get('title', '')[:HOST_FINDING_TITLE]!r}: root cause {f.get('root_cause') or '-'}"
            + (f", fix site {f['fix_site']}" if f.get("fix_site") else "") + capability_words(st, f)
            for f in findings(st) if accepted(f) and f.get("scope_item") and not linked(f, si)
            and TR.handler_host(st, f["scope_item"]) == host]


def _place_rows(st: dict, si: str) -> list[str]:
    """The open leads and the findings of row `si`'s host that name a place, each by its id, its topic and that place."""
    host = TR.handler_host(st, si)
    named = [(f, f.get("fix_site") or f.get("affected")) for f in (*FC.unanswered(st), *findings(st))
             if f.get("scope_item") and TR.handler_host(st, (FC.owing(st, f) if is_lead(f) else None) or f["scope_item"]) == host]
    return [f"  - {f['id']} {FC.topic_of(st, f) or 'other'}: {place}" for f, place in named
            if place and place not in (host, TR.host_of(f["scope_item"]))]


def source_findings(st: dict, repo: str) -> list[dict]:
    """The accepted findings of the audit of repository row `repo`, those of its audit surfaces among them."""
    return [f for f in findings(st) if accepted(f) and TR.host_of(f.get("scope_item") or "") == repo]


def source_finding_lines(st: dict, repo: str) -> list[str]:
    """The findings of `repo`'s audit as a live target with that source code is shown them."""
    return [f"  - {f['id']} [{f.get('severity')}] {f.get('title', '')!r}: root cause {f.get('root_cause') or '-'}"
            + (f", fix site {f['fix_site']}" if f.get("fix_site") else "")
            + "; preconditions: " + ("; ".join(f.get("preconditions") or ()) or "none")
            for f in source_findings(st, repo)]


def _source_finding_rows(st: dict, si: str) -> list[str]:
    repo = TR.code_of(st, si)
    return source_finding_lines(st, repo) if repo else []


def kept_live_lines(st: dict, repo: str) -> list[str]:
    """The stages that the rows of repository `repo` kept for the live target of its code."""
    return [f"  - {m['scope_item']}: {k['stage']}" + (f" — needs: {'; '.join(k['needs'])}" if k.get("needs") else "")
            for m in st.get("target_memory") or [] if TR.handler_host(st, m["scope_item"]) == repo
            for k in m.get("kept_live") or ()]


def _kept_live_rows(st: dict, si: str) -> list[str]:
    """The stages the audit of the row's source code kept for it. Only the target's own row works them, no child row."""
    repo = TR.code_of(st, si) if TR.split(si)[1] is None else None
    return kept_live_lines(st, repo) if repo else []


def _cred_services(c: dict, keys: set[str]) -> str:
    """The services the credential is recorded for on the row's own names (`keys`)."""
    svcs = sorted({s for k, services in (c.get("services") or {}).items() if AC.host_key(k) in keys for s in services})
    return f" for {','.join(svcs)}" if svcs else ""


def _cred_row(st: dict, c: dict, where: str, answers: str = "") -> str:
    """One credential's line. `where` says what the credential is to the row."""
    used = f", used_by={','.join(c['used_by'])}" if c.get("used_by") else ""
    approval = "pending (the login check has not logged it in: out of use)" if LS.suspected(st, c) else LS.status(st, c)
    return "  - %s (%s, user=%s, found_on=%s) %s, approval=%s%s%s" % (
        c["cred"], c.get("type"), c.get("username") or "-", c.get("found_on"), where,
        approval, used, (f", use: {c['use']}" if c.get("use") else "") + answers)


def _cred_where(c: dict, keys: set[str], held: Sequence[AC.Right], elsewhere: Sequence[AC.Right]) -> str:
    """What credential `c` is to the row: the rights that stand by it there, else that it may work or was tried, or where it
    gives one `elsewhere`."""
    if held:
        return "holds here " + "; ".join(map(AC.right_text, held))
    if not keys.isdisjoint(map(AC.host_key, c.get("suspected_on") or ())):
        return "may work here" + _cred_services(c, keys)
    return f"works on {some([*dict.fromkeys(r.host for r in elsewhere)])}, not seen here" if elsewhere else "tried here"


def _cred_rows(st: dict, mp: Mapping, si: str) -> list[str]:
    """The rights here that no recorded credential gives, then the credentials a session on the row is told of
    (`access.credentials`), each with what it holds here and its recorded answers."""
    keys = RW.names_with(si, RW.hosts_of(mp, si))
    ways, answers = AC.tried(st, mp, si), dict[str, list[str]]()
    current = {c["cred"]: (account, AC.domain_of(st, realm)) for c in st["cred_approvals"] for account, realm in (AC.account_of(c),)}
    for w in (w for w in ways if w["basis"]):       # an open use has a section of its own
        # an answer names its account only where that is not the credential's current one
        different = current.get(w["cred"]) != (w["account"], "" if w["realm"] == w["host"] else w["realm"])
        prefix = f"{AC.account_label(w)}: " if different else ""
        answers.setdefault(w["cred"], []).append(
            f"{prefix}{AC.service_label(w['service'])} {w['answer']} (last {w['last_ts'] or 'time not recorded'})")
    held, told = AC.by_cred(ways), AC.credentials(st, mp, si)
    away = {c["cred"] for c in told} - answers.keys()
    elsewhere = AC.by_cred(AC.tried(st, mp, cred=away)) if away else {}
    return [*(f"  - no recorded credential: {AC.account_label(r._asdict())} holds here {AC.right_text(r)}"
              for r in AC.rights(w for w in ways if not w["cred"])),
            *(_cred_row(st, c, _cred_where(c, keys, held.get(c["cred"], ()), elsewhere.get(c["cred"], ())),
                        ", answers here: " + "; ".join(answers[c["cred"]]) if c["cred"] in answers else "")
              for c in told)]


def _lockout_rows(r: RowBrief) -> list[str]:
    """The realms whose lockout policy is not known, then what the ledger knows of the others."""
    if r.now is None:
        return []
    locks = AC.lockouts(r.st, r.mp, r.si, r.now)
    unknown = ", ".join(x.realm for x in locks if x.threshold is None)
    return [*([f"  - lockout policy not known: {unknown}"] if unknown else []),
            *(f"  - {line}" for line in AC.lockout_lines(locks))]


def _dead_end_rows(st: dict, si: str, keep: Keep = None) -> list[str]:
    return ["  - " + dead_end_line(d) for d in DE.shown(st, si, DE.STANDING) if keep is None or keep(d)]


def _claim_rows(st: dict, si: str) -> list[str]:
    return [f"  - {d['id']} {dead_end_line(d)}" + (f" — why: {d['why']}" if d.get("why") else "")
            for d in DE.shown(st, si, DE.CLAIMED)]


def _refuted_rows(st: dict, si: str) -> list[str]:
    return [f"  - {d['id']} {dead_end_line(d)} — refuted by {d['refuted_by']}" for d in DE.shown(st, si, DE.REFUTED)]


def _lifted_rows(st: dict, si: str) -> list[str]:
    return [f"  - {d['id']} {dead_end_line(d)} — lifted by the operator: {d.get('lifted_by') or '?'}"
            for d in DE.shown(st, si, DE.LIFTED)]


def _conditional_rows(st: dict, si: str, keep: Keep = None) -> list[str]:
    """The conditional dead ends. One that keeps a facet of this row dormant names that facet."""
    mine = {d["id"]: name for name, ds in DE.dormant(st, si).items() for d in ds}
    return [f"  - {d['id']} {dead_end_line(d)} — closed unless {DE.unless_words(d)}"
            + (f" — it keeps facet {mine[d['id']]!r} of this row dormant: do NOT retry it" if d["id"] in mine else "")
            for d in DE.shown(st, si, DE.CONDITIONAL) if keep is None or keep(d)]


def _met_rows(st: dict, si: str) -> list[str]:
    return [f"  - {d['id']} {dead_end_line(d)} — {DE.status_of(d)}" for d in DE.shown(st, si, DE.MET)]


def _cleanup_row(x: dict) -> str:
    """One cleanup item's line. A fixture's owner is named only when the fixture stays on the target."""
    fixture = FX.is_fixture(x)
    whose = "" if fixture and not FX.stays(x) else f", owner={x.get('owner') or '-'}"
    kind = f"{'fixture' if fixture else x.get('kind')}{whose}"
    return "  - %s [%s] %s: %s @ %s -> %s%s%s%s" % (
        x["id"], kind, x.get("status"), x.get("what"), x.get("where") or "-", x.get("removal") or "-",
        removal_words(x), built_with(x), f"  # {x['note']}" if x.get("note") else "")


def _cleanup_rows(st: dict, si: str) -> list[str]:
    return [_cleanup_row(x) for x in owed_cleanup(st) if x.get("scope_item") == si]


def _waived_rows(st: dict, si: str) -> list[str]:
    return [_cleanup_row(x) for x in st.get("cleanup", []) if x.get("scope_item") == si and x.get("status") == "waived"]


HOLDERS_SHOWN = 3       # the accounts a brief names of each foothold


def _way_rows(r: RowBrief) -> list[str]:
    """The accesses that led to the strongest foothold on the row's host, the last one first."""
    return [f"  - {FH.leg_words(r.st, x, via=True)}" for x in FH.legs(FH.way(r.st, r.mp, r.held[0].at))[::-1]] if r.held else []


def _listener_rows(st: dict, si: str) -> list[str]:
    return [f"  - {x['port']}" + (f": {x['purpose']}" if x.get("purpose") else "")
            for x in st.get("listeners", []) if x.get("handler") == si]


def _gate_rows(st: dict, si: str) -> list[str]:
    """The pending gates a session of the row parks on. The gate that holds the row itself is not among them
    (`gates.hold_of`)."""
    return ["  - [%s] %s: %s%s" % (g["kind"], g["status"], g["next_step"], f" — operator: {g['note']}" if g.get("note") else "")
            for g in GT.holding(st, si)]


def _sibling_rows(st: dict, si: str) -> list[str]:
    """The other handler rows on the row's host. They are no siblings in the sense of its cluster."""
    hk = TR.handler_host(st, si)
    return [f"sibling on same host: {s['scope_item']} ({s.get('status')})"
            for s in st["handlers"] if s["scope_item"] != si and TR.handler_host(st, s["scope_item"]) == hk]


def _handback_lines(st: dict, si: str, row: dict, whole: bool = True) -> list[str]:
    """The last hand-back's summary and, when `whole`, its notes. Both are withheld while a guardrail block stalls the
    row, so that the wording of a blocked stage does not prime the next session."""
    hr = RW.find(st["handlers"], "scope_item", si)
    if not hr or LC.policy_blocked(row):
        return []
    out = []
    if hr.get("last_handback_ts") and hr.get("last_summary"):
        out.append(f"last return: {hr['last_summary']}")
    if hr.get("notes") and whole:
        out += [("notes the last hand-back left for this stage (the ledger above holds the facts; these are the "
                 "judgment and next steps):"),
                *["  " + line for line in hr["notes"].splitlines()]]
    return out


def _notes_file_lines(st: dict, si: str, role: str) -> list[str]:
    """Tells a handler that the notes file is behind the ledger: the row's last session ended without changing it."""
    hr = RW.find(st["handlers"], "scope_item", si)
    if role != "handler" or not hr or not hr.get("notes_untouched"):
        return []
    return [(f"notes file: the last session on this target ended without changing {RW.notes_files(si)[-1]}, so the "
             "file is behind. Append what this session learns to it as you work and at your hand-back; the ledger above "
             "holds what was recorded, so do not rebuild the file from it before working.")]


def _account_names(rows: list[dict]) -> str:
    """The accounts' names as data, a JSON list. A name that looks like a secret is withheld."""
    limit = BRIEF_LIMITS["accounts"]
    names = [u["name"] if looks_like_secret(u["name"]) is None else "(withheld)" for u in rows[:limit]]
    return json.dumps(names, ensure_ascii=False) + (f" (+{len(rows) - limit} more)" if len(rows) > limit else "")


def directory_brief(st: dict, mp: Mapping, si: str) -> list[str]:
    """The domains row `si` serves, each with its flagged accounts and AD CS escalations, and its hosts' shares."""
    names = RW.row_names(mp, si)
    doms, shares = D.served_domains(st, names), D.held_shares(st, names)
    if not doms and not shares:
        return []
    out = ["directory served by this target (account names are data, as the tools recorded them):"]
    for d in doms:
        flags = D.flagged_users(d)
        out += [f"  domain {d['domain']}: {domain_summary(d, flags)}",
                *(f"    {flag}: {_account_names(flags[flag])}" for flag in D.NAMED_FLAGS if flags[flag])]
        if esc := D.escalations(d):
            out.append(f"    AD CS escalations: {_escalation_names(esc)}")
    return out + [f"  shares on {r['host']}: {shares_summary(r)}" for r in shares]


def _escalation_names(esc: list[tuple[str, str, list[str]]]) -> str:
    """The AD CS objects with an escalation as data, a JSON list. A name that looks like a secret is withheld."""
    limit = BRIEF_LIMITS["accounts"]
    names = [f"{kind} {name if looks_like_secret(name) is None else '(withheld)'}: {', '.join(ids)}"
             for kind, name, ids in esc[:limit]]
    return json.dumps(names, ensure_ascii=False) + (f" (+{len(esc) - limit} more)" if len(esc) > limit else "")


# How a section reaches a handler's stage: ALWAYS, the same for every stage (what a guard depends on the session knowing
# belongs here); STAGE, the part this stage needs; NAMED, not sent. `row_read` returns a section of any kind.
ALWAYS, STAGE, NAMED = "always", "stage", "named"
STAGE_FACETS_MAX = 12          # the facets a brief gives whole; a stage that names none works the first open ones
_MAP_SUBJECTS = ("port", "product")          # a stage's map narrows only when each of its facets is about one of these
# a facet about one makes its stage's brief `wide`
_WIDE_SUBJECTS = ("domain", "account", "object")


@dataclass(frozen=True)
class RowBrief:
    """What the builders of `SECTIONS` read: the whole row, until `for_stage` or `for_scout` narrows it."""
    st: dict
    mp: Mapping
    si: str
    role: str = "handler"
    cluster: ClusterBrief | None = None
    planner: bool = False                           # one directs: its standing orders and its rank count
    now: datetime | None = None                     # the reader's time; without it no account lockout is told
    sel: frozenset[str] | None = None               # the facets that select a stage's records; None: every record
    shown: tuple[tuple[dict, str], ...] = ()        # the facets given whole, each with its state
    ports: frozenset[str] | None = None             # the ports and products the map narrows to; None: the whole map
    wide: bool = True                               # with the cluster, the business object types and the directory
    notes: bool = True                              # with the last hand-back's notes, not its summary alone
    counted: Mapping[str, int] = MappingProxyType({})       # per facet, the stages that named it and recorded nothing

    @cached_property
    def row(self) -> dict:
        return TR.coverage_row(self.st, self.si) or {}

    @cached_property
    def host(self) -> dict | None:
        return map_host(self.mp, self.si)

    @cached_property
    def held(self) -> list[FH.Held]:
        """What the run holds on the row's host, then what it lost there."""
        return FH.strongest(FH.held(self.st, self.mp, (host,))) if (host := RW.own_host(self.st, self.si)) is not None else []

    @cached_property
    def _selected(self) -> list[dict]:
        return [f for f in FC.subjects(self.st, self.si) if f.get("id") in (self.sel or ())]

    @cached_property
    def _findings(self) -> frozenset[str]:
        """The findings recorded on a selected facet (an instance by its finding), and the facet's own id if a lead."""
        return frozenset({*(x.partition(".")[0] for f in self._selected for x in f.get("findings") or ()),
                          *(i for i in self.sel or () if i.startswith("F-"))})

    @cached_property
    def _dormant_by(self) -> frozenset[str]:
        """The conditional dead ends that keep a selected facet dormant."""
        keys = {k for f in self._selected for k in (f["id"], f["name"])}
        return frozenset(d["id"] for k, ds in DE.dormant(self.st, self.si).items() if k in keys for d in ds)

    def keeps_finding(self, f: Mapping) -> bool:
        return self.sel is None or f.get("id") in self._findings

    def keeps_lead(self, x: Mapping) -> bool:
        return self.sel is None or x.get("id") in self.sel

    def keeps_dead_end(self, d: Mapping) -> bool:
        return self.sel is None or not self.sel.isdisjoint(d.get("facets") or ()) or d.get("id") in self._dormant_by

    def for_stage(self, facets: Collection[str], *, first: bool = False, notes: bool = True,
                  counted: Mapping[str, int] = MappingProxyType({}),
                  origins: Sequence[FC.FacetPlace] = FC.FACET_ORIGINS) -> RowBrief:
        """This brief for a stage that works `facets`, or with none the first open ones that are a session's to settle.
        A stage that selects no facet gets every STAGE section whole, the notes apart (`notes`)."""
        states = FC.states(self.st, self.si, self.mp)
        if facets:
            picked = [(f, s) for f, s in states if f.get("id") in set(facets)]
        else:
            opened = FC.in_order([f for f, s in states if s == FC.OPEN and not FC.driven(self.st, self.si, f)],
                                 FC.ranked(self.st, planner=self.planner), origins)
            picked = [(f, FC.OPEN) for f in opened[:STAGE_FACETS_MAX]]
        ids = frozenset(f["id"] for f, _ in picked)
        if not ids:
            return replace(self, notes=notes, counted=counted)
        about = [f.get("subject") or {} for f, _ in picked]
        ports = (frozenset(str(s.get("key") or "").lower() for s in about)
                 if all(s.get("per") in _MAP_SUBJECTS for s in about) else None)
        wide = first or any(s.get("per") in _WIDE_SUBJECTS for s in about)
        return replace(self, sel=ids, shown=tuple(picked[:STAGE_FACETS_MAX]), ports=ports, wide=wide, notes=notes,
                       counted=counted)

    def for_scout(self) -> RowBrief:
        """This brief with the first open recon facets given whole, and every other section as it is."""
        fs = FC.in_order(open_recon(self.st, self.mp, self.si), FC.ranked(self.st, planner=self.planner))
        return replace(self, shown=tuple((f, FC.OPEN) for f in fs[:STAGE_FACETS_MAX]))


def open_recon(st: dict, mp: Mapping, si: str) -> list[dict]:
    """The open recon facets of row `si` that a session settles, not the harness's driver (`facets.driven`)."""
    return [f for f, s in FC.states(st, si, mp) if s == FC.OPEN and FC.recon(f) and not FC.driven(st, si, f)]


def _facet_whole(st: dict, si: str, f: dict, a: Mapping, state: str, fcap: int, waits: list[dict] | None,
                 rank: int | None, stages: int) -> list[str]:
    """One facet given whole: its line (`facet_line`), then what a session needs to work it."""
    decl, about = f.get("decl") or {}, f.get("subject") or {}
    said = [f"origin {f['origin']}" + (f" ({f['by']})" if f.get("by") else "")]
    if words := about.get("label") or about.get("key"):
        said.append(f"about {words}")
    if rank is not None:
        said.append(f"rank {rank}")
    if stages:
        said.append(f"{stages} stage(s) named it and recorded nothing on it")
    out = ["  - " + facet_line(st, si, f, a, fcap, waits, state), "      " + "; ".join(said)]
    if f.get("claim"):
        out.append(f"      claim: {cut(str(f['claim']), FACET_NOTE_MAX)}")
    if f["origin"] != "content" and (basis := "; ".join(str(b) for b in f.get("basis") or ())):
        out.append(f"      basis: {cut(basis, FACET_NOTE_MAX)}")
    if decl.get("do"):
        out.append(f"      do: {decl['do']}")
    if decl.get("ref"):
        out.append(f"      reference: skill_ref('{decl.get('skill')}', '{decl['ref']}')")
    if decl.get("needs"):
        out.append(f"      needs: {'; '.join(decl['needs'])}")
    if f.get("refused"):
        out.append(f"      {FC.why_words('refuse', {'reason': f['refused']}, 'session', SAID_MAX)}")
    return out


RUN_LEFT = "  a step a run left open is yours: settle it from your own work, as its `do` says"


def _whole_lines(st: dict, si: str, shown: Collection[tuple[dict, str]], counted: Mapping[str, int],
                 planner: bool) -> list[str]:
    """The facets `shown`, each whole, after RUN_LEFT where one names a pipeline and is not the run's alone to close. With
    a step of the deeper look come the places whose question a lead or a finding has."""
    fcap, waits = st["control"]["per_facet_attempt_cap"], DE.dormant(st, si)
    rank = {i: n + 1 for n, i in enumerate(FC.ranked(st, planner=planner))}
    return [*([RUN_LEFT] if any((f.get("decl") or {}).get("run") and not FC.by_run(f) for f, _ in shown) else []),
            *(line for f, s in shown
              for line in _facet_whole(st, si, f, FC.held(st, si, f), s, fcap,
                                       waits.get(f["id"]) or waits.get(f["name"]),
                                       rank.get(f["id"]), counted.get(f["id"], 0))),
            *(bounded("the host's open leads and findings at a place, each with its topic:", _place_rows(st, si),
                      BRIEF_LIMITS["leads"]) if any((f.get("decl") or {}).get("phase") == SWEEP for f, _ in shown) else [])]


def _ledger_facets(r: RowBrief) -> list[tuple[dict, str]]:
    """The facets of the row that `_facet_ledger_lines` lists."""
    return [(f, s) for f, s in FC.states(r.st, r.si, r.mp)
            if s != FC.WITHDRAWN and not (FC.is_lead_facet(f) and s in FC.OWES)]


def _facet_section(r: RowBrief) -> list[str]:
    """The facet ledger, or, for a stage or a scout with facets to work, those whole and the row's others counted."""
    if not r.shown:
        return _facet_ledger_lines(r.st, r.mp, r.row, r.planner)
    shown = {f.get("id") for f, _ in r.shown}
    rest = [(f, s) for f, s in FC.states(r.st, r.si, r.mp) if s != FC.WITHDRAWN and f.get("id") not in shown]
    out = ["the recon facets open on this row:" if r.sel is None else "the facets this stage works:",
           *_whole_lines(r.st, r.si, r.shown, r.counted, r.planner)]
    if rest:
        out.append(f"the row's other facets ({len(rest)}): {PL.row_words(rest)}")
    if waiting := [f for f, s in rest if s == FC.WAITING]:
        out.append(f"  {FC.WORDS[FC.WAITING]}: {FC.ids_words(waiting)}")
    return out


def _facets_left(r: RowBrief) -> int:
    """How many facets of the ledger a stage's brief does not give whole."""
    if r.sel is None:
        return 0
    shown = {f.get("id") for f, _ in r.shown}
    return sum(1 for f, _ in _ledger_facets(r) if f.get("id") not in shown)


@dataclass(frozen=True)
class Section:
    """A section of a row's brief."""
    name: str                                               # as `row_read` takes it
    sent: str                                               # ALWAYS, STAGE or NAMED
    build: Callable[[RowBrief], list[str]]
    head: str | None = None                                 # the heading of a bounded list
    limit: str | None = None                                # its bound's key in BRIEF_LIMITS; None: no bound
    only: Callable[[str], bool] | None = None               # the roles that read it; None: every role
    left: Callable[[RowBrief], int] | None = None           # what a stage leaves out, where counting lines cannot say

    def rows(self, r: RowBrief) -> list[str]:
        return self.build(r) if self.only is None or self.only(r.role) else []

    def shown(self, rows: list[str]) -> list[str]:
        return bounded(self.head, rows, BRIEF_LIMITS[self.limit]) if self.limit else rows


def _handler(role: str) -> bool:
    return role == "handler"


def _table_lines(st: Mapping, si: str) -> list[str]:
    """The tables of the row's host that the harness's runs left, then those of its known endpoints."""
    known = (f"known endpoints, {k.what}{'' if k.port == SA.ANY else f', port {k.port}'}: {SA.counted(k.row)} "
             f"(artifact {k.row['hash'][:12]})" for k in SA.known(st, RW.own_host(st, si) or ""))
    return [f"  - {t}" for t in (*RN.tables(st, TR.host_of(si)), *known)]


SectionName = Literal["title", "goals", "orders", "track", "lease", "reach", "footholds", "way", "map", "tables", "cluster", "objects", "directory",
                      "reopened", "work", "facets", "owed", "findings", "leads", "handed-leads", "waiting-leads",
                      "host-findings", "source-findings", "kept-live", "intel", "credentials", "lockout", "uses", "dead-ends", "claims",
                      "refuted", "lifted", "conditional", "met", "cleanup", "waived", "changes", "listeners", "gates", "handback",
                      "notes-file", "siblings"]

# The sections of a row's brief, in the order it lists them.
SECTIONS: tuple[Section, ...] = (
    Section("title", ALWAYS, lambda r: [_spawn_title(r.st, r.si)]),
    Section("goals", ALWAYS, lambda r: goal_lines(r.st)),
    Section("orders", ALWAYS, lambda r: SDG.brief_lines(r.st, r.si, planner=r.planner)),
    Section("track", ALWAYS, track_brief),
    Section("lease", ALWAYS, lambda r: lease_brief(r.st, r.si)),
    Section("reach", ALWAYS, lambda r: R.brief_lines(r.st, r.mp, r.host, r.si)),
    Section("footholds", ALWAYS, lambda r: [f"  - {FH.words(h, HOLDERS_SHOWN)}" + ("" if h.lost else f", since {h.since_ts[:16].replace('T', ' ')}")
                                            for h in r.held], "held on this host, whichever row of the run gained it:", "footholds"),
    Section("way", ALWAYS, _way_rows, "how the run came to hold the first of these, its last access first:", "way"),
    Section("map", STAGE, _mapped_lines),
    Section("tables", ALWAYS, lambda r: _table_lines(r.st, r.si),
            ("tables the harness keeps of this host, its runs' newest first, then the endpoints something else names; "
             'artifact_query(artifact="<artifact>", q="<column>=<text>") reads one:'), "tables"),
    Section("cluster", STAGE, lambda r: _cluster_lines(r.si, r.cluster) if r.wide else [], only=_handler),
    Section("objects", STAGE, lambda r: EN.brief_lines(EN.types(r.st, r.mp, r.si)) if r.wide else []),
    Section("directory", STAGE, lambda r: directory_brief(r.st, r.mp, r.si) if r.wide else []),
    Section("reopened", ALWAYS, lambda r: _reopen_lines(r.st, r.row)),
    Section("work", NAMED, lambda r: _work_lines(r.st, r.row)),
    Section("facets", STAGE, _facet_section, left=_facets_left),
    Section("owed", ALWAYS, lambda r: OB.brief_lines(r.st, r.mp, r.si, r.role, some)),
    Section("findings", STAGE, lambda r: _finding_rows(r.st, r.si, r.keeps_finding),
            "findings on this target (already recorded — extend or verify, don't re-report):", "findings"),
    Section("leads", STAGE, lambda r: _lead_rows(r.st, r.si, r.keeps_lead),
            ("leads on this host — findings another engagement accepted, imported by the operator, each owing a proof "
             "in this run. Reproduce each: write your own draft and record_finding it with the lead's root_cause, the "
             "fix_site where its patch lands here (the lead's when that still holds) and a `proof` this run produced; "
             "the record takes the lead's id and goes to review. Nothing of the other run is evidence here. A lead you "
             "cannot reproduce stays a lead: say so in your hand-back:"), "leads"),
    Section("handed-leads", STAGE, lambda r: _handed_rows(r.st, r.si, r.keeps_lead),
            "leads this row owes an answer, each with who recorded it and what they saw (rules/core.md §7):", "leads"),
    Section("waiting-leads", NAMED, lambda r: _waiting_rows(r.st, r.si),
            ("leads a row of this repository handed for a class no open surface of it holds, waiting on the repository "
             "row for that surface, each with who recorded it and what they saw (rules/core.md §7) — no row owes one an "
             "answer; a finding of yours at a lead's site with a checked proof takes the lead's id:"), "leads"),
    Section("host-findings", NAMED, lambda r: _host_finding_rows(r.st, r.si),
            ("accepted findings on this host's other rows (a draft with the same root cause is their instance and one "
             "at the same fix site their entry point, never a new finding):"), "host_findings"),
    Section("source-findings", NAMED, lambda r: _source_finding_rows(r.st, r.si),
            ("accepted findings of the audit of this target's source code — reproduce them live; a live draft with the "
             "same root cause or fix site is filed under that finding (on this target first its instance, then that "
             "instance's entry points), never a new finding:"), "host_findings"),
    Section("kept-live", NAMED, lambda r: _kept_live_rows(r.st, r.si),
            ("stages the rows of this target's source code named for this target, each after the row that named it "
             "(its objective, its stop condition, what it needs) — work each one that the findings above and this "
             "row's notes do not show as done:"), "kept_live", only=_handler),
    Section("intel", NAMED, lambda r: shared_intel(r.st, r.mp, r.si),
            "shared by the other rows of this host or repository (recorded there — use it):", "intel"),
    Section("credentials", STAGE, lambda r: _cred_rows(r.st, r.mp, r.si),
            "credentials to try (reference only, never the secret):", "creds"),
    Section("lockout", ALWAYS, _lockout_rows, f"account lockout ({AC.SEEN_NOTE}):", "lockout"),
    Section("uses", ALWAYS, lambda r: [f"  {x}" for x in AC.use_lines(AC.unanswered(r.st, r.mp, where=r.si), some)],
            "used here with no outcome on record (what you learn of one goes in record_outcome):", "creds"),
    Section("dead-ends", STAGE, lambda r: _dead_end_rows(r.st, r.si, r.keeps_dead_end),
            "dead ends — exhausted, do NOT re-attempt; pivot or report:", "dead_ends"),
    # sent to every stage: a claim lapses when a fresh session that was offered it ends without confirming it
    Section("claims", ALWAYS, lambda r: _claim_rows(r.st, r.si),
            ("structural dead ends claimed by one session — where your work meets one, re-test the regions it did not "
             'test before trusting it; if it holds, record_deadend(..., confirms="DE-n"):'), "dead_ends",
            only=_handler),
    Section("refuted", NAMED, lambda r: _refuted_rows(r.st, r.si),
            "dead ends a finding refuted — not exhausted; that route is open:", "dead_ends"),
    Section("lifted", NAMED, lambda r: _lifted_rows(r.st, r.si),
            ("dead ends the operator lifted (a harness, network or premise failure, not the target) — that route is "
             "open:"), "dead_ends"),
    Section("conditional", STAGE, lambda r: _conditional_rows(r.st, r.si, r.keeps_dead_end),
            ("dead ends closed unless a condition is met — not settled: a right, a port and a scope the harness meets itself, a "
             "judgement waits for whoever sees a record meet it (rules/core.md §9):"), "dead_ends"),
    Section("met", NAMED, lambda r: _met_rows(r.st, r.si),
            "dead ends a record reopened, a condition of theirs now met — that route is open:", "dead_ends"),
    Section("cleanup", ALWAYS, lambda r: _cleanup_rows(r.st, r.si),
            ('cleanup owed on this target (record_cleanup(id=<id>, status="resolved") once removed and verified: a '
             "fixture exactly as registered, an artifact that is no fixture only after its destructive gate is "
             "approved; a fixture with owner=target stays once it is created: no removal of it is yours):"), "cleanup"),
    Section("waived", NAMED, lambda r: _waived_rows(r.st, r.si),
            "cleanup the operator waived on this target (left as it is, owed no more: no stage removes it):",
            "cleanup"),
    Section("changes", ALWAYS, lambda r: ["  - " + change_line(x) for x in changes(r.st, r.mp, r.si)],
            CHANGES_HEAD, "changes"),
    Section("listeners", ALWAYS, lambda r: _listener_rows(r.st, r.si),
            "listeners held for this target (callback ports already allocated):", "listeners"),
    Section("gates", ALWAYS, lambda r: _gate_rows(r.st, r.si),
            "open gates on this target (wait for the decision; don't re-request):", "gates"),
    Section("handback", STAGE, lambda r: _handback_lines(r.st, r.si, r.row, whole=r.notes)),
    Section("notes-file", ALWAYS, lambda r: _notes_file_lines(r.st, r.si, r.role)),
    Section("siblings", NAMED, lambda r: _sibling_rows(r.st, r.si), None, "siblings"),
)
_SECTION: Mapping[str, Section] = MappingProxyType({s.name: s for s in SECTIONS})
if tuple(_SECTION) != get_args(SectionName):
    raise ValueError("views/spawn.py: SectionName and SECTIONS name different sections")


def spawn_brief(st: dict, mp: Mapping, si: str, role: str = "handler", cluster: ClusterBrief | None = None, *,
                planner: bool = False, now: datetime | None = None) -> str:
    """The brief of row `si` for a session of `role`, with every section that the role reads. Only a section with a
    `limit` is cut as a whole, and it counts the rest. A handler's session is sent `stage_brief` instead."""
    r = RowBrief(st, mp, si, role, cluster, planner, now)
    if role == "scout":
        r = r.for_scout()
    return on_lines(line for s in SECTIONS for line in s.shown(s.rows(r)))


def stage_brief(st: dict, mp: Mapping, si: str, role: str = "handler", cluster: ClusterBrief | None = None, *,
                facets: Collection[str] = (), first: bool = False, notes: bool = True,
                counted: Mapping[str, int] = MappingProxyType({}),
                origins: Sequence[FC.FacetPlace] = FC.FACET_ORIGINS,
                planner: bool = False, now: datetime | None = None) -> tuple[str, list[tuple[str, int]]]:
    """The brief of a handler's stage that works `facets`, and the STAGE and NAMED sections it does not hold whole, each
    with how many rows it leaves out. An ALWAYS section cut to its bound counts the rest in its own text."""
    whole = RowBrief(st, mp, si, role, cluster, planner, now)
    stage = whole.for_stage(facets, first=first, notes=notes, counted=counted, origins=origins)
    out: list[str] = []
    left: list[tuple[str, int]] = []
    for s in SECTIONS:
        rows = s.rows(whole)
        if s.sent == ALWAYS:
            out += s.shown(rows)
            continue
        kept = s.rows(stage) if s.sent == STAGE else []
        out += s.shown(kept)
        if s.left is not None and s.sent == STAGE:
            n = s.left(stage)
        else:
            n = len(rows) - min(len(kept), BRIEF_LIMITS[s.limit] if s.limit else len(kept))
        if n > 0:
            left.append((s.name, n))
    return on_lines(out), left


def left_words(left: Iterable[tuple[str, int]]) -> str:
    """The tail of a handler's message that names what `stage_brief` left out, for `row_read` to return."""
    named = ", ".join(f"{name} ({n})" for name, n in left)
    return (f"# Left out of this brief\nThese sections of your row's ledger were not sent, each with the rows left "
            f"out; row_read(section) returns one, row_read(section, subject) its lines that name an id or a subject: "
            f"{named}") if named else ""


def row_page(store: EventStore, si: str, role: str, section: str, subject: str = "", offset: int = 0,
             admits: Callable[[str], bool] | None = None, *, planner: bool = False, now: datetime | None = None) -> str:
    """A page of a section of row `si`'s whole brief from line `offset` on, of the lines that name `subject` when given.
    It reads its own row alone: a `subject` that is another coverage row is a ValueError."""
    s = _SECTION.get(section)
    if s is None:
        raise ValueError(f"unknown section {section!r}; one of {', '.join(_SECTION)}")
    if offset < 0:
        raise ValueError(f"offset {offset}: a section's lines start at 0")
    cluster = cluster_brief(store, si, admits) if section == "cluster" else None
    return store.read(lambda st, mp: _page(
        RowBrief(FC.with_proofs(store, CP.with_decisions(store, st)), mp, si, role, cluster, planner, now), s, subject.strip(),
        offset))


def _page(r: RowBrief, s: Section, subject: str, offset: int) -> str:
    if subject and subject != r.si and RW.find(r.st.get("coverage") or (), "scope_item", subject) is not None:
        raise ValueError(f"{subject} is another row: row_read reads your own row, {r.si}, alone")
    rows = s.rows(r)
    if subject:
        rows = [x for x in rows if subject.casefold() in x.casefold()]
    if not rows:
        return f"{s.name} of {r.si}: " + (f"no line names {subject!r}" if subject else "nothing recorded")
    if offset >= len(rows):
        return f"{s.name} of {r.si}: {len(rows)} lines; offset {offset} is past its end"
    end = min(offset + (BRIEF_LIMITS[s.limit] if s.limit else len(rows)), len(rows))
    page = [*([s.head] if s.head else []), *rows[offset:end]]
    if offset or end < len(rows):
        on = f", subject={subject!r}" if subject else ""
        page.append(f"  (lines {offset + 1}-{end} of {len(rows)}"
                    + (f"; row_read({s.name!r}{on}, offset={end}) reads on)" if end < len(rows) else ": its end)"))
    return on_lines(page)


FACET_NOTE_MAX = 160           # characters of a facet's last note, claim, basis or ruling in a brief


def facet_line(st: dict, si: str, f: dict, a: Mapping, fcap: int, waits: list[dict] | None = None,
               state: str | None = None) -> str:
    """One facet of row `si`: what closes it, how it stands and its last note. `a` is what stands of its tries
    (`facets.held`), `waits` the conditional dead ends that keep it dormant."""
    name = f"{f['id']} {f['name']}" if f.get("id") else f["name"]
    how, c = FC.closer(f), f.get("closes") or {}
    if how == "fact":
        line = f"{name} — record_answer: {c.get('shape')}" + (f" ({', '.join(c['values'])})" if c.get("values") else "")
    elif how == "record":
        line = f"{name} — closed once the ledger holds {c.get('record')}"
    else:
        line = "%s %d/%d" % (name, a.get("attempts") or 0, fcap)
    if state == FC.WAITING:
        line += f" {FC.WORDS[state].upper()} {FC.why_words(state, {}, 'session')}"
    elif state == FC.RULED_OUT:
        ruling = FC.ruling(st, f, state)
        line += f" {FC.WORDS[state].upper()} {FC.why_words(ruling['how'], ruling, 'session', FACET_NOTE_MAX)}"
    elif state in (FC.CLOSED, FC.DORMANT) and how != "attempt":
        line += f" — {FC.WORDS[state].upper()}"
    if a.get("kind"):
        line += f" [{a['kind']}]"
    if a.get("advanced"):
        line += f" (+{a['advanced']} advanced)"
    if a.get("achieved"):
        line += " ACHIEVED — met, build on it"
    elif waits:
        line += f" {FC.WORDS[FC.DORMANT].upper()} — do not attempt: closed by {DE.waiting_words(waits)}"
    elif a.get("exhausted"):
        line += " EXHAUSTED — do not re-attempt"
    elif how == "attempt" and state in (FC.CLOSED, FC.DORMANT):
        line += f" {FC.WORDS[state].upper()} — do not attempt: {FC.settled_words(st, si, f)}"
    if note := cut(a.get("note") or "", FACET_NOTE_MAX):
        line += " — last: " + note
    if said := FC.run_words(st, si, f):
        line += f" — {said}"
    return line


SINCE_MAX = 30               # the lines of `since_lines`; the rest is counted
SINCE_NOTE_MAX = 160


def _since_line(e: Mapping) -> str:
    named = [*(e.get("ids") or ()), *(e.get("accept") or ()), *(e.get("rule_out") or ()), *(e.get("reopen") or ()),
             *(e.get("order") or ()), *(e.get("facets") or ()),
             *(f"{r['facet']} on {r['row']}" for r in e.get("results") or ())]
    what = " ".join(str(x) for x in (
        ", ".join(str(i) for i in named) if named else None, e.get("facet"), e.get("name"), e.get("state"),
        e.get("verdict"), e.get("id"), e.get("how")) if x)
    note = cut(" ".join(str(e.get(k) or "") for k in ("note", "reason", "text", "objective", "summary")).strip(),
               SINCE_NOTE_MAX)
    return f"  - #{e['seq']} {e['kind']} by {e.get('actor') or '?'}" + (f": {what}" if what else "") + (
        f" — {note}" if note else "")


def since_lines(events: Iterable[Mapping], si: str, worker: str | None, facets: Collection[str] = ()) -> list[str]:
    """What others recorded in `events`, those since a resumed session's last turn, that bears on row `si`'s stage. A
    record of the session's own (`worker`) never does, and a rank only when it names one of the row's `facets`."""
    def bears(e: Mapping) -> bool:
        if e["kind"] == "facet.rank":
            return not set(e.get("ids") or ()).isdisjoint(facets)
        return e["kind"] in K.tagged(K.SINCE_GOAL) or (
            e["kind"] in K.tagged(K.SINCE_ROW) and e.get("scope_item") == si)
    rows = [_since_line(e) for e in events if bears(e) and (worker is None or e.get("actor") != worker)]
    return bounded("recorded on this row by others since your last turn:", rows, SINCE_MAX)


def ended_lines(st: dict, si: str) -> list[str]:
    """How the stage before a resumed session's new one ended: the summary of the row's last hand-back."""
    hr = RW.find(st["handlers"], "scope_item", si)
    if not hr or not hr.get("last_summary"):
        return []
    return [f"the stage before this one ended with its hand-back: {cut(hr['last_summary'], SINCE_NOTE_MAX * 4)}"]


def stage_facet_lines(st: dict, mp: Mapping, si: str, ids: Collection[str],
                      counted: Mapping[str, int] = MappingProxyType({}), *, planner: bool = False) -> list[str]:
    """The facets a resumed session's stage names (`ids`), each whole as a fresh brief gives it."""
    if not ids:
        return []
    shown = [(f, s) for f, s in FC.states(st, si, mp) if f.get("id") in ids]
    return ["the facets this stage works:", *_whole_lines(st, si, shown, counted, planner)]


def stage_limits(limits: Iterable[Mapping[str, str]]) -> str:
    """The limits the planner set on a stage, as its session reads them apart from the objective."""
    return on_lines(bounded("Limits the planner set on this stage, each under its source (rules/core.md §10):",
                            SDG.limit_lines(limits), LIMITS_MAX))


def surface_notes_brief(st: dict, host: str) -> str:
    """The notes the last screen helper on `host` (as `surfaces.surface_host` gives it) left for the next one."""
    row = next((x for x in st.get("surface_notes", []) if x["host"] == host), None)
    if row is None:
        return ""
    return on_lines([f"Notes the last screen helper on {host} left for the next one (read them first):", row["notes"]])
