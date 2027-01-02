"""The Intel tab: the attack chain, the credentials, the access of the accounts, the artifacts, the operations (cleanup,
listeners, guardrails), the notes and the components of the map.

Every sub-tab carries the counts of all, but the notes' count stands in their own alone: most writes of a run add a
note, and each would move the version of the others.

An artifact (ADR-0033) is bulk tool output the harness kept whole. It is read through the query of its kind that the
worker's `artifact_query` runs, and under the same scope: an entry on a host the engagement's scope does not hold is
dropped and counted. The query of a BloodHound collection refuses, as it does the worker's."""
from __future__ import annotations

import logging
from collections.abc import Callable, Mapping
from itertools import groupby
from math import ceil
from typing import Any

from magi.commands.core import offered_at
from magi.commands.paging import page_asked, page_window, paginate, whole_number
from magi.engagement import artifacts as AF
from magi.engagement.loader import EngagementError, engagement_in, load_work
from magi.exec.scope import ScopeCheck
from magi.ingest import artifacts as AK
from magi.state import access as AC
from magi.state import artifacts as SA
from magi.state import chain_links as CH
from magi.state import closures as CL
from magi.state import leases as LS
from magi.state import rows as RW
from magi.state.fold.gates import owed_cleanup
from magi.state.fold.leases import DERIVED
from magi.state.models import SEVERITIES
from magi.state.queries import NOTES
from magi.state.secret_gate import shown_cred
from magi.state.views import access as VA
from magi.state.views.planner import shown_hosts

from .. import chain_paths as CP
from .. import chain_scope as CS
from ..chain_graph import build as chain
from ..chain_graph import find as chain_find
from ..chain_graph import finding_hosts, shown_end
from . import Fragment, Reads, TabView, stamp
from .findings import grouped

log = logging.getLogger(__name__)

COMPONENTS_PAGE = 25       # the components of one page of the Components view
HOSTS_PAGE = 25            # the hosts of one page of the Chain view while no link is recorded
NOTES_PAGE = 25            # the note lines of one page of the Notes view (with the rest of its oldest event's)
RESULTS_PAGE = AK.PAGE_SIZE   # the entries of one page of an artifact query, as many as the worker tool returns at once
NO_SERVICE = "-"           # what `?service=` calls the pairs whose record names none
RIGHTS_SHOWN = 12          # the rights by one credential its line carries; the rest are counted
_TRUE = frozenset({"1", "true", "yes", "on"})


def build(v: TabView, out: dict[str, Any]) -> None:
    state, mp = v.state, v.st.map
    _hosts, components = RW.map_counts(mp)
    creds, cleanup = state.get("cred_approvals", []), state.get("cleanup", [])
    listeners, guardrails = state.get("listeners", []), state.get("guardrail_blocks", [])
    out["counts"] = {"components": components, "artifacts": len(SA.rows(state)),
                     "creds": len(creds), "access": VA.count(state, mp),
                     "ops": len(cleanup) + len(listeners) + len(guardrails)}
    if v.sub == "components":
        out["components"] = _components(v, components)
    elif v.sub == "artifacts":
        out["artifacts"] = _artifacts(v)
    elif v.sub == "chain":
        drawn = chain(state, mp)
        out.update(chain=drawn, version=FRAGMENTS["chain"].version(v), hops=len(CH.links(state)),
                   hosts=None if drawn["linked"] else paginate(finding_hosts(state, mp), page_asked(v.q.get("page")), HOSTS_PAGE))
    elif v.sub == "creds":
        out["creds"] = _creds(v)
    elif v.sub == "access":
        out["access"] = _access(v)
    elif v.sub == "ops":
        out.update(cleanup=cleanup, owed=[x["id"] for x in owed_cleanup(state)], listeners=listeners, guardrails=guardrails)
        out["a"], _pod = v.actions(slugs=offered_at("cleanup"), pod=False)
    elif v.sub == "notes":
        out["a"], _pod = v.actions(slugs=("note",), pod=False)
        out["counts"]["notes"] = v.st.projected(NOTES).count()
        out["notes"], out["version"] = _notes(v), FRAGMENTS["notes"].version(v)


def _chosen(v: TabView) -> dict[str, Any] | None:
    """The artifact `?artifact=` names, by its hash or the first digits of it."""
    ref = v.q.get("artifact", "").strip()
    return SA.find(v.state, ref) if ref else None


def _artifact_files(v: TabView) -> str:
    """The stamp of the artifacts directory, which a purge removes, and of the chosen artifact's file."""
    a = _chosen(v)
    return stamp(AF.directory(v.d), *([AF.path_of(v.d, a["hash"], a["kind"])] if a else []))


STANDING = frozenset({AC.ACCESS, "directory", "hosts", "host_addresses", "cred_approvals", "accounts", "findings", DERIVED})    # what a login's record is read with
# what every sub-tab counts, the notes apart
COUNTS = STANDING | {"components", "artifacts", "cleanup", "listeners", "guardrail_blocks"}
ACCESS = STANDING | {"coverage", "scope"}
CHAIN = STANDING | {"attack_chain", "coverage"}
_FILES = {"settings": lambda v: v.settings}
SUBS = {"notes": Reads(COUNTS, frozenset({NOTES}))} | {sub: Reads(COUNTS | parts, inputs=inputs) for sub, parts, inputs in (
    ("components", frozenset[str](), {}),
    ("artifacts", frozenset({"engagement", "scope_rules", *CL.KINDS}), {**_FILES, "artifacts": _artifact_files}),
    ("chain", CHAIN, {}), ("creds", frozenset({"gates"}), {}), ("access", ACCESS, {}),
    ("ops", frozenset({"handlers"}), {}))}


def reads(v: TabView) -> Reads:
    return SUBS[str(v.sub)]


def _creds(v: TabView) -> list[dict[str, Any]]:
    """Each recorded credential as `cred_names` names it. `status` is denied also by its `account` gate; `retired`: a
    session that went with its account's change of hands; `account`: a test account in use; `holds`: the rights that
    stand by it, RIGHTS_SHOWN of them, and how many there are."""
    st, ix, _at = v.st.leased()
    statuses, names, rights = LS.statuses(st), AC.cred_names(st), AC.by_cred(AC.tried(st, v.st.map))

    def account(c: Mapping[str, Any]) -> dict[str, Any] | None:
        if not LS.account(st, c):
            return None
        # `own`: the row that created it holds it; `draining`: the rows whose sessions it waits for, made exclusive
        return {"sharing": LS.state(st, c, ix=ix), "holder": LS.holder(st, c, ix=ix),
                "own": LS.owner(st, c, ix=ix) is not None, "draining": LS.draining(st, c, ix=ix)}

    def line(c: Mapping[str, Any]) -> dict[str, Any]:
        name, held = names[c["cred"]], rights.get(c["cred"], [])
        return {"id": name.id, "cred": name.ref, "username": name.user,
                **{k: c.get(k) for k in ("type", "found_on", "suspected_on", "used_by", "last_used")},
                "holds": {"total": len(held), "rights": [_right(r) for r in held[:RIGHTS_SHOWN]]},
                "status": "denied" if LS.account_denied(st, c) else statuses[c["cred"]],
                "retired": bool(c.get("session_of")) and bool(LS.acct(st, c).get("retired")), "account": account(c)}

    return [line(c) for c in st["cred_approvals"]]


# ---------------------------------------------------------------- the accounts and where they got in

def _right(r: AC.Right) -> dict[str, Any]:
    """Right `r` as a page words it. `service`: the one it stands on, "" for the host; `shown`: what a tool showed of it,
    where a session `claimed` more; `refused`: the login that put it in doubt."""
    return {"host": r.host, "service": AC.service_label(r.service) if r.place == AC.SERVICE else "", "right": AC.RIGHTS[r.strength],
            "claimed": r.claimed, "shown": AC.RIGHTS[r.shown],
            "refused": r.refusal and {"service": AC.service_label(r.refusal[0]), "last": r.refusal[1]}}


def _over(p: VA.Pair) -> str:
    return AC.service_label(p["service"]) if p["service"] else NO_SERVICE


def _account(a: VA.Account, pairs: list[VA.Pair], rows: Mapping[str, str], service: str) -> dict[str, Any]:
    """Account `a` as a line over `pairs` of it. `answers` and `was` count hosts: by newest answer, and by a right given
    before that no longer stands. `claimed` and `doubt` count the rights so marked. `last` is "" when only a tool's
    database shows a login."""
    answers, was, rights = dict[str, set[str]](), dict[str, set[str]](), AC.rights(pairs)
    for p in pairs:
        answers.setdefault(p["answer"], set()).add(p["host"])
        if right := VA.was(p):
            was.setdefault(right, set()).add(p["host"])
    return {"id": a.id, "name": a.label, "services": sorted({_over(p) for p in pairs} - {NO_SERVICE}),
            "answers": {k: len(answers[k]) for k in VA.ANSWERS if k in answers}, "was": {k: len(at) for k, at in was.items()},
            "claimed": sum(r.claimed for r in rights), "doubt": sum(r.doubt for r in rights),
            "untried": len(a.untried(rows, [p for p in a.pairs if service in ("", _over(p))])), "last": max((p["last_ts"] for p in pairs), default="")}


def _access(v: TabView) -> dict[str, Any]:
    """The accounts under the request's filters, and what each filter offers. `?answer=` finds the newest answer or the
    best right given before; `hosts` counts the hosts on which a login or another use of a credential is recorded."""
    every, rows = VA.accounts(v.state, v.st.map), VA.hosts(v.state)
    realm, service, answer = (v.q.get(k, "") for k in ("realm", "service", "answer"))
    find = v.q.get("q", "").strip().lower()
    on = {shown for name, shown in shown_hosts(v.state, v.st.map).items() if find in name} if find else set[str]()

    def kept(a: VA.Account) -> list[VA.Pair]:
        if realm not in ("", a.realm):
            return []
        named = find in a.label.lower()
        return [p for p in a.pairs if service in ("", _over(p)) and answer in ("", p["answer"], AC.RIGHTS[p["best"]])
                and (named or p["host"] in on or find in p["host"])]
    hits = {a: got for a in every if (got := kept(a))}
    groups: dict[str, list[VA.Account]] = {k: [] for k in VA.ANSWERS}
    realms: dict[str, dict[str, Any]] = {}
    for a in every:
        groups[a.standing].append(a)
        if a.label != AC.WITHHELD:
            r = realms.setdefault(a.realm, {"realm": a.realm, "accounts": 0, "opened": 0})
            r["accounts"] += 1
            r["opened"] += a.standing in AC.RIGHTS
    held = [p for a in every for p in a.pairs]
    answers = {p["answer"] for p in held} | {AC.RIGHTS[p["best"]] for p in held}
    return {**grouped(v.q, groups, hits.__contains__, lambda a: _account(a, hits[a], rows, service)),
            "hosts": sum(1 for h in {p["host"] for p in held} if h and RW.container(h) is None),
            "realms": sorted(realms.values(), key=lambda r: r["realm"]), "services": sorted({_over(p) for p in held}),
            "answers": [k for k in VA.ANSWERS if k in answers]}


def frag_account(v: TabView, out: dict[str, Any]) -> None:
    """The account `?id=`: what it holds, then host by host, by answer, the hosts it was not tried on last; None for one the
    ledger does not hold."""
    asked, service, rows, names = v.q.get("id", ""), v.q.get("service", ""), VA.hosts(v.state), RW.hostnames(v.st.map)
    a = next((a for a in VA.accounts(v.state, v.st.map) if a.id == asked), None)
    if a is None:
        out["account"] = None
        return
    pairs = [p for p in a.pairs if service in ("", _over(p))]
    groups = {"held": [{"id": f"held {(on := _right(r))['host']} {on['service']}", "row": rows.get(r.host), **on} for r in AC.rights(pairs)]}
    for k in VA.ANSWERS:
        groups[k] = [_try(p, rows) for p in pairs if p["answer"] == k]
    groups["untried"] = [{"id": h, "host": h, "row": si} for h, si in a.untried(rows, pairs).items()]
    out["account"] = {**_account(a, pairs, rows, service), "creds": list(dict.fromkeys(_cred(p) for p in a.pairs if p["cred"])),
                      **grouped(v.q, groups, lambda _p: True, lambda p: {**p, "names": names.get(p["host"], [])})}


def _cred(p: VA.Pair) -> str:
    return shown_cred({"cred": p["cred"]})[0]


def _try(p: VA.Pair, rows: Mapping[str, str]) -> dict[str, Any]:
    """Pair `p` as a line: `count` 0 and no `last` for one a tool's database alone shows."""
    cred, over = _cred(p) if p["cred"] else "", AC.service_label(p["service"]) if p["service"] else ""
    return {"id": f"{p['host']} {over} {p['place']} {cred}", "host": p["host"], "row": rows.get(p["host"]), "service": over, "cred": cred,
            "was": VA.was(p), "count": p["count"], "last": p["last_ts"]}


def fact_groups(facts: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """A host's (or component's) facts grouped by what they describe, groups in name order, facts in ledger order."""
    keyed = sorted(facts, key=lambda f: str(f.get("what") or ""))
    return [{"what": what, "facts": list(fs)} for what, fs in groupby(keyed, key=lambda f: str(f.get("what") or ""))]


def _components(v: TabView, total: int) -> dict[str, Any]:
    """One page of the map's `total` components as lines, in map order."""
    page, pages = page_window(total, page_asked(v.q.get("page")), COMPONENTS_PAGE)
    rows = RW.map_page(v.st.map, "components", offset=(page - 1) * COMPONENTS_PAGE, limit=COMPONENTS_PAGE)
    return {"page": page, "pages": pages, "size": COMPONENTS_PAGE, "total": total,
            "rows": [{"path": r["path"], "language": r.get("language"), "kind": r.get("kind"),
                      "entrypoints": len(r.get("entrypoints") or []), "facts": len(r.get("facts") or [])} for r in rows]}


def frag_component(v: TabView, out: dict[str, Any]) -> None:
    """The component whose path is `?id=`, None for a path the map does not hold."""
    r = next(iter(RW.components_keyed(v.st.map, [v.q.get("id", "")])), None)
    out["component"] = r and {**r, "fact_groups": fact_groups(r.get("facts") or [])}


# ---------------------------------------------------------------- the artifacts

def _page(kind: AK.Kind, held: AF.Artifact, allowed: Callable[[str], bool], q: Mapping[str, Any], page: int) -> AK.Page:
    return kind.query(held, AK.Query(allowed, q["host"] or None, q["text"] or None, q["regex"],
                                     (page - 1) * RESULTS_PAGE, RESULTS_PAGE))


def _artifact_row(a: Mapping[str, Any]) -> dict[str, Any]:
    """An artifact as the view lists it. `rules`: the version of the rules that selected its items; `latest`: the one in
    force, None for a kind this build does not know."""
    kind = AK.kinds().get(a["kind"])
    return {"hash": a["hash"], "kind": a["kind"], "name": a.get("name") or "", "covers": list(a.get("covers") or []),
            "size": a["size"], "count": a["count"], "rules": a["rules"], "latest": kind.rules if kind else None,
            "recorded": a.get("last_updated"), "source": a.get("source") or ""}


def _artifacts(v: TabView) -> dict[str, Any]:
    """The artifacts the ledger holds by kind, the newest first, those that cover the host or domain `?cover=`.
    `purged`: their files went with a purge of the evidence."""
    cover, chosen, kinds = v.q.get("cover", "").strip(), _chosen(v), dict[str, list[dict[str, Any]]]()
    for a in reversed(SA.rows(v.state)):
        kinds.setdefault(a["kind"], []).append(a)
    return {**grouped(v.q, dict(sorted(kinds.items())), lambda a: not cover or SA.covers(a, cover), _artifact_row), "purged": bool(kinds) and AF.purged(v.d),
            "selected": _selected(v, chosen) if chosen else None}


def _selected(v: TabView, a: Mapping[str, Any]) -> dict[str, Any]:
    """Artifact `a` read under the query of the request; `results` is None when its file was purged."""
    q = {"host": v.q.get("host", "").strip(), "text": v.q.get("text", ""), "regex": v.q.get("regex", "").lower() in _TRUE}
    return {"artifact": _artifact_row(a), "q": q, "results": None if AF.purged(v.d) else _results(v, a, q)}


def _scope(v: TabView) -> ScopeCheck:
    """The scope check the worker tool holds its reads to. QueryError when engagement.yaml does not load or the kind of
    work has no scope check: without one nothing is read."""
    try:
        eng = engagement_in(v.st)
        passive = load_work(eng.work).contact == "none"
    except EngagementError as e:
        raise AK.QueryError(f"engagement.yaml does not load: {str(e)[:200]}") from None
    if passive:
        raise AK.QueryError("this engagement's kind of work has no scope check: an artifact is read only for the hosts it holds in scope")
    return ScopeCheck.from_engagement(eng, rules=v.state)


def _results(v: TabView, a: Mapping[str, Any], q: Mapping[str, Any]) -> dict[str, Any]:
    """One page of artifact `a` under query `q`. `withheld`: the entries met on hosts outside the scope, dropped before
    the page is cut. `total` is None until the read reaches the end: counting would read the whole artifact."""
    out: dict[str, Any] = {"page": 1, "size": RESULTS_PAGE, "rows": [], "more": False, "withheld": 0, "total": None, "error": None}
    verdicts: dict[str, bool] = {}
    try:
        readable = _scope(v).reader(v.st).holds

        def allowed(host: str) -> bool:
            if host not in verdicts:
                verdicts[host] = readable(host)
            return verdicts[host]

        kind = AK.kinds().get(a["kind"])
        held = AF.open_artifact(v.d, a["hash"], a["kind"], a.get("name"))
        if kind is None or held is None:
            raise AK.QueryError(f"artifact {a['hash'][:12]} ({a['kind']}) cannot be read: its kind is unknown here or its "
                                "file is not in the engagement directory")
        page = page_asked(v.q.get("results_page"))
        got = _page(kind, held, allowed, q, page)
        if not got.entries and not got.more and page > 1:
            page = max(1, ceil(got.matched / RESULTS_PAGE))        # past the last page: the last
            got = _page(kind, held, allowed, q, page)
    except AK.QueryError as e:
        out["error"] = str(e)
        return out
    except (AF.CompressionError, OSError) as e:
        log.warning("artifact %s unreadable", a["hash"][:12], exc_info=True)
        out["error"] = f"the artifact cannot be read: {str(e)[:200]}"
        return out
    out.update(page=page, more=got.more, withheld=got.withheld, total=None if got.more else got.matched,
               rows=[{"host": e.host, "at": e.at, "text": e.text}
                     for e in (AK.shown(e, chars=kind.chars) for e in got.entries)])
    return out


def _before(v: TabView) -> int | None:
    """The ledger position `?before=` names."""
    return whole_number(v.q.get("before"))


def _notes(v: TabView) -> list[dict[str, Any]]:
    """One page of the note lines, newest first. The oldest event it reaches comes whole, so that a page's last `seq` is
    the `before` of the next."""
    return [{"seq": n.seq, "ts": n.ts, "text": n.text, "category": n.category}
            for n in v.st.projected(NOTES).page(NOTES_PAGE, _before(v))]


def frag_notes(v: TabView, out: dict[str, Any]) -> None:
    out["notes"] = _notes(v)


def _hop(n: int, h: Mapping[str, Any]) -> dict[str, Any]:
    """Link `h`, the `n`th the ledger recorded; a link keeps its place."""
    return {"id": str(n), **{k: (end := h.get(k)) and shown_end(end) for k in ("from", "to", "credential")},
            **{k: h.get(k) for k in ("via", "finding", "status")}}


def frag_hops(v: TabView, out: dict[str, Any]) -> None:
    """The links by status, those without one last; in each, by where they start and lead."""
    by: dict[str, list[dict[str, Any]]] = {k: [] for k in (*CH.SHOWN_STATUSES, "")}
    for n, h in CH.links(v.state, waiting=True):
        by[h.get("status") or ""].append(_hop(n, h))
    for rows in by.values():
        rows.sort(key=lambda h: (h["from"].casefold(), h["to"].casefold()))
    out.update(grouped(v.q, by, lambda _h: True, lambda h: h))


def frag_hop(v: TabView, out: dict[str, Any]) -> None:
    """The link `?id=` whole, by its place in the ledger; None for a place that holds none."""
    n = whole_number(v.q.get("id")) or 0
    out["hop"] = next((_hop(i, h) for i, h in CH.links(v.state, waiting=True) if i == n), None)


def _shown(v: TabView) -> list[str]:
    """The severities whose findings the chain draws as leaves: the `?findings=` names that are severities."""
    asked = set(v.q.get("findings", "").split(","))
    return [s for s in SEVERITIES if s in asked]


def _chain_args(v: TabView) -> dict[str, Any]:
    """What the request asks the chain fragment to draw, its numbers held to their bounds."""
    q = v.q
    return {"show": _shown(v), "focus": q.get("focus") or None,
            "min_severity": q.get("min_severity") if q.get("min_severity") in SEVERITIES else None,
            "hops": CS.clamp(q.get("hops"), CP.NEIGHBOURHOOD, 1, CS.HOPS_MAX),
            "limit": CS.clamp(q.get("limit"), CS.CAP, 1, CS.CAP_MAX)}


def frag_chain(v: TabView, out: dict[str, Any]) -> None:
    out["chain"] = chain(v.state, v.st.map, **_chain_args(v))


def frag_chain_nodes(v: TabView, out: dict[str, Any]) -> None:
    out["nodes"] = chain_find(v.state, v.st.map, v.q.get("find", ""))


def _asked(*keys: str) -> dict[str, Callable[[TabView], object]]:
    return {"query": lambda v: [v.q.get(k, "") for k in keys]}


FRAGMENTS: dict[str, Fragment] = {
    "hops": Fragment(frag_hops, Reads(frozenset({"attack_chain", "findings"}), asked=_asked("group", "page"))),
    "hop": Fragment(frag_hop, Reads(frozenset({"attack_chain", "findings"}), asked=_asked("id"))),
    "component": Fragment(frag_component, Reads(frozenset({"components"}), asked=_asked("id"))),
    "account": Fragment(frag_account, Reads(ACCESS, asked=_asked("id", "service", "group", "page"))),
    "notes": Fragment(frag_notes, Reads(frozenset(), frozenset({NOTES}), asked={"before": _before})),
    "chain": Fragment(frag_chain, Reads(CHAIN, asked={"query": lambda v: sorted(_chain_args(v).items(), key=str)})),
    "chain_nodes": Fragment(frag_chain_nodes, Reads(CHAIN, asked={"find": lambda v: v.q.get("find", "")}))}
