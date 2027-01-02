"""Scope folds: the entries of `engagement.yaml` as the ledger records them, the split of a range's or a
domain's row into its hosts, and the hosts a call reached that `ctf` counts (`scope.counted`), which the pass
then allows by a rule.

`st["scope"]` holds one row per entry, keyed `<kind>:<lower-case value>`. It equals the file's scope after
every locked write (`engagement/loader.py::edit_engagement`), so a replay of its events is the scope history.

`names_in_scope`, `domain_in_scope` and `names_row` read the entries alone and fail closed: no coverage row,
operator rule, auto-scope or name resolution counts, and a url, repo or local instance entry names only its
own value. Which destination a command may reach is the scope check's to say (`exec/scope.py`)."""
from __future__ import annotations

from magi.addresses import NAMES_UNDER, entry_covers, hostname

from .. import holds as HD
from .. import inventory as IV
from .. import lifecycle as LC
from .. import models as M
from ..refusal import Refused
from ..rows import container_kind, find, find_or_add
from ..tracks import host_of, hostkey
from .control import SETTINGS
from .registry import Projected, admit, admit_projected, fold, worker_kind
from .rows import _cov_create, _need


def scope_id(kind: str, value: str) -> str:
    return f"{kind}:{value.strip().lower()}"


def _canon(host: str) -> str:
    return hostname(host).strip("[]")


def _named(st: dict, section: str, name: str, kinds: frozenset[str] | None = None) -> bool:
    """Whether an entry of `section` (of `kinds`, None: any) covers `name`, which `_canon` normalised, as the
    scope check itself reads an entry."""
    return any(entry_covers(x["kind"], x["value"], name) for x in st.get("scope") or []
               if x["section"] == section and (kinds is None or x["kind"] in kinds))


def names_in_scope(st: dict, host: str) -> bool:
    """Whether a scope.in entry covers `host`, an address or a hostname, and no scope.out entry does."""
    name = _canon(host)
    return bool(name) and _named(st, "in", name) and not _named(st, "out", name)


def names_row(st: dict, label: str) -> bool:
    """Whether a goal or a standing order may name row `label`: it or its host row is a scope.in entry's
    value, its host is in scope, or it is the row of a list or a range. Coverage rows are not asked."""
    values = {x["value"] for x in st.get("scope") or () if x["section"] == "in"}
    return label in values or host_of(label) in values or names_in_scope(st, hostkey(label)) or container_kind(st, label) is not None


def domain_in_scope(st: dict, domain: str) -> bool:
    """A scope.in `ad_domain` or `domain` entry is `domain` or a parent of it, and no scope.out entry names it."""
    name = _canon(domain)
    return bool(name) and _named(st, "in", name, NAMES_UNDER) and not _named(st, "out", name)


@admit("scope.add")
def _scope_add_admit(st, mp, ev: M.ScopeAdd) -> None:
    r = find(st.get("scope") or [], "id", scope_id(ev.entry_kind, ev.value))
    if r is not None:
        raise Refused(f"{ev.entry_kind} {ev.value} is already in scope.{r['section']}")
    if ev.parent is not None:
        if ev.source != "asn" or ev.entry_kind != "cidr":
            raise Refused("parent: only a cidr entry recorded with source asn names the asn entry it came of")
        listed = find(st.get("scope") or [], "id", scope_id("asn", ev.parent))
        if listed is None or listed["section"] != ev.section:
            raise Refused(f"{ev.parent} is no asn entry of scope.{ev.section}: its prefix {ev.value} joins no other "
                          "section")


@fold("scope.add", scope=lambda st, mp, ev: (scope_id(ev.entry_kind, ev.value),))
def _scope_add(st, mp, ev: M.ScopeAdd, ts: str) -> str:
    row = {"id": scope_id(ev.entry_kind, ev.value), "section": ev.section, "kind": ev.entry_kind, "value": ev.value,
           "source": ev.source}
    row |= {k: getattr(ev, k) for k in ("name", "commit", "note", "vhost_of", "code", "parent", "first") if getattr(ev, k)}
    st.setdefault("scope", []).append(row)
    return (f"scope.{ev.section} + {ev.entry_kind} {ev.value}" + (f"@{ev.commit}" if ev.commit else "") + f" ({ev.source})"
            + (f", vhost of {ev.vhost_of}" if ev.vhost_of else "") + (f", source code in {ev.code}" if ev.code else "")
            + (f", a prefix of {ev.parent}" if ev.parent else "") + (", named first by the client" if ev.first else ""))


@admit("scope.remove")
def _scope_remove_admit(st, mp, ev: M.ScopeRemove) -> None:
    r = find(st.get("scope") or [], "id", scope_id(ev.entry_kind, ev.value))
    if r is None or r["section"] != ev.section:
        raise Refused(f"{ev.entry_kind} {ev.value} is not in scope.{ev.section}")


@fold("scope.remove", scope=lambda st, mp, ev: (scope_id(ev.entry_kind, ev.value),))
def _scope_remove(st, mp, ev: M.ScopeRemove, ts: str) -> str:
    sid = scope_id(ev.entry_kind, ev.value)
    st["scope"] = [r for r in st.get("scope", []) if r["id"] != sid]
    return f"scope.{ev.section} - {ev.entry_kind} {ev.value} ({ev.source})"


worker_kind("scope.counted", target=None, helpers=M.HELPER_ROLES)     # a call's session records what its call reached


@fold("scope.counted", scope_counted=lambda st, mp, ev: ev.hosts)
def _scope_counted(st, mp, ev: M.ScopeCounted, ts: str) -> str:
    """Each host a call counted joins the counted hosts under the first writer that recorded it."""
    rows = st.setdefault("scope_counted", [])
    for h in ev.hosts:
        find_or_add(rows, "host", h, {"by": ev.actor})
    return f"ctf auto-scope counted: {', '.join(ev.hosts)}"


worker_kind("rule.refused", target=None, helpers=M.HELPER_ROLES)


@fold("rule.refused")
def _rule_refused(st, mp, ev: M.RuleRefused, ts: str) -> str:
    return f"a call was refused under {ev.rule}{f' ({ev.step})' if ev.step else ''}"


@admit("coverage.decompose")
def _decompose_admit(st, mp, ev: M.CoverageDecompose) -> None:
    r = _need(st, "coverage", "scope_item", ev.scope_item)
    if not ev.standing and (why := LC.decompose_refusal(r)):
        raise Refused(f"{ev.scope_item} {why}")
    if ev.scope_item in ev.hosts:
        raise Refused(f"{ev.scope_item} cannot be one of its own hosts")
    for h in ev.hosts:
        if (why := HD.no_target(st, h)) is not None and find(st["coverage"], "scope_item", h) is None:
            raise Refused(why)


@admit_projected("coverage.decompose", SETTINGS)
def _decompose_by_map(st, mp, ev: M.CoverageDecompose, projected: Projected) -> None:
    """No row is split while the ledger records that targets are admitted from the inventory
    (`Settings.admission`), whoever records the split."""
    if projected(SETTINGS).admission() == IV.BY_INVENTORY:
        raise Refused(f"{ev.scope_item} is not split into the hosts mapped inside it: admission is inventory, and a "
                      "host becomes a target by a promotion (magi inventory promote)")


@fold("coverage.decompose", coverage=lambda st, mp, ev: (*([] if ev.standing else [ev.scope_item]), *ev.hosts))
def _decompose(st, mp, ev: M.CoverageDecompose, ts: str) -> str:
    parent = find(st["coverage"], "scope_item", ev.scope_item)
    if parent is None:
        return f"decompose {ev.scope_item}: no such target"
    new = 0
    for h in dict.fromkeys(ev.hosts):
        if find(st["coverage"], "scope_item", h) is not None:
            continue
        row = _cov_create() | {"scope_item": h, "parent": ev.scope_item}
        st["coverage"].append(row)
        new += 1
    children = sum(1 for r in st["coverage"] if r.get("parent") == ev.scope_item)
    if not ev.standing:
        parent["state"], parent[LC.DECOMPOSED] = LC.DEFERRED, True
        parent["note"] = ev.note or f"decomposed into {children} host row(s)"
        parent["note_ts"] = ts
    return f"decompose {ev.scope_item}: +{new} host row(s) ({children} in all)"
