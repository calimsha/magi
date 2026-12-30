"""The folds of one domain's directory objects (`directory.upsert`) and of one host's SMB shares
(`shares.upsert`). Both are observations: they make no finding, credential or gate and bring nothing into
scope. `docs/architecture/ledger.md` (Directory objects and shares) tells what is recorded.

An object is keyed by its SID when known, else by its lower-case name. A row recorded by name takes the SID a
later record gives it, and the memberships that named its old key follow. A membership end is the key of the
object it names, so one whose ends are unknown still records.

The newest record wins for each attribute it names; one it leaves out keeps its value."""
from __future__ import annotations

from collections.abc import Collection, Mapping
from typing import Any

from magi.addresses import hostname

from .. import directory as D
from .. import models as M
from .. import rows as RW
from ..refusal import Refused
from ..rows import find, find_or_add
from ..secret_gate import check_ref
from .artifacts import pointer_refusal
from .map import host_facts
from .registry import admit, fold, key, observes, worker_kind
from .scope import domain_in_scope, names_in_scope

_HOSTS_NAMED = 5          # the hosts a refusal names
# what a domain row and a share row hold of their own; a change of source, confidence or time alone is no news
_DOMAIN_OWN = ("netbios", "sid", "hosts", "counts")
_HOST_OWN = ("domain",)


def _domain_row(st: Mapping, domain: str) -> dict | None:
    return find(st.get("directory") or [], "domain", domain)


def domain_refusal(st: dict, mp: Mapping, domain: str, hosts: Collection[str], stamp: M.Stamp | None) -> str | None:
    """Why the ledger takes no record of `domain` served by `hosts`; None when it takes it. A record with no
    stamp is the coordinator's and is taken."""
    # a host in scope by an operator rule alone does not count: the hook is handed no rule
    if (stamp is None or _domain_row(st, domain) or domain_in_scope(st, domain)
            or any(names_in_scope(st, h) for h in hosts)
            or (hosts and stamp.row and not RW.row_names(mp, stamp.row).isdisjoint(map(hostname, hosts)))):
        return None
    given = ", ".join(list(hosts)[:_HOSTS_NAMED]) + (" …" if len(hosts) > _HOSTS_NAMED else "")
    return (f"no host of a scope entry served it: ingest_file host=<its controller>, or the operator's "
            f"`magi scope add in {domain} --kind ad_domain`" + (f"; hosts given: {given}" if given else ""))


worker_kind("directory.upsert", target=None, helpers=("scout",))
observes("directory.upsert", hosts=lambda st, mp, ev: map(hostname, RW.names_of(ev.stamp.row))
         if ev.stamp is not None and ev.stamp.row else ())


@admit("directory.upsert")
def _directory_admit(st, mp, ev: M.DirectoryUpsert) -> M.DirectoryUpsert:
    if (why := domain_refusal(st, mp, ev.domain, ev.hosts, ev.stamp)) is not None:
        raise Refused(f"{ev.domain}: {why}")
    for obj in (*ev.users, *ev.groups, *ev.computers, *ev.memberships, *ev.cas, *ev.templates):
        if (why := pointer_refusal(st, obj.pointer)) is not None:
            raise Refused(why)
    # a missing `privileged` flag is stamped from the table of known groups
    groups = [g.model_copy(update={"privileged": True}) if g.privileged is None and D.privileged_group(g.sid, g.name)
              else g for g in ev.groups]
    return ev.model_copy(update={"groups": groups})


def _rename(d: dict, renamed: dict[str, str]) -> None:
    """Give the memberships that name an old key of `renamed` the new one. They move to the end of the list,
    where the db reads a row whose key changed back."""
    if not renamed:
        return
    kept: list[dict] = []
    moved: list[dict] = []
    for m in d["memberships"]:
        (moved if m["member"] in renamed or m["group"] in renamed else kept).append(m)
    have = {(m["member"], m["group"]) for m in kept}
    for m in moved:
        pair = (renamed.get(m["member"], m["member"]), renamed.get(m["group"], m["group"]))
        if pair not in have:
            have.add(pair)
            kept.append({"member": pair[0], "group": pair[1]})
    d["memberships"] = kept


class _Objects:
    """One object list of domain row `d` while an event folds into it. Rows that take a SID or are absorbed
    leave their place only in `settle`."""

    def __init__(self, d: dict, kind: str) -> None:
        self.d, self.kind, self.rows = d, kind, d[kind]
        self.by_sid: dict[str, dict] = {}
        self.by_name: dict[str, dict] = {}
        self.renamed: dict[str, str] = {}                    # old key -> the SID that replaced it
        self._moved: list[dict] = []                         # re-keyed rows, in the order they took their SID
        self._gone: set[int] = set()                         # the rows (by id) leaving their place
        for r in self.rows:
            self._index(r)

    def _index(self, r: dict) -> None:
        # a row recorded by name holds its name against a row recorded by SID
        if "sid" in r:
            self.by_sid.setdefault(r["sid"], r)
        if "sid" not in r or r["name"].lower() not in self.by_name:
            self.by_name[r["name"].lower()] = r

    def fold(self, obj: dict) -> tuple[bool, bool]:
        """Fold one object, its model's dump, into the list: (whether it is new, whether it changed the
        list)."""
        sid, name = obj["sid"], obj["name"]
        renamed = len(self.renamed)
        row = self._match(sid, name.lower())
        before = None if row is None else dict(row)
        if row is None:
            row = {"key": D.object_key(sid, name), "name": name}
            self.rows.append(row)
        elif self.by_name.get(row["name"].lower()) is row:
            del self.by_name[row["name"].lower()]           # its name may change: indexed again below
        row.update({k: v for k, v in obj.items() if v is not None})
        self._index(row)
        return before is None, before != row or len(self.renamed) != renamed

    def _match(self, sid: str | None, low: str) -> dict | None:
        """The row of an incoming object, None for a new one: the row of its SID, else the row recorded by its
        name. An object that has a SID never matches by name a row that has another."""
        named = self.by_name.get(low)
        if sid is None:
            return named
        if named is not None and "sid" in named:
            named = None
        row = self.by_sid.get(sid)
        if row is None:
            if named is not None:
                self._rekey(named, sid)
            return named
        if named is not None:
            self._absorb(named, row)
        return row

    def _rekey(self, row: dict, sid: str) -> None:
        self.renamed[row["key"]] = sid
        row["key"] = row["sid"] = sid
        self.by_sid[sid] = row
        self._gone.add(id(row))
        self._moved.append(row)

    def _absorb(self, dup: dict, row: dict) -> None:
        """Merge `dup`, recorded by name, into `row`, the same object recorded by SID: `row` takes only what
        it lacks."""
        for k, v in dup.items():
            row.setdefault(k, v)
        if self.by_name.get(dup["name"].lower()) is dup:
            del self.by_name[dup["name"].lower()]
        self.renamed[dup["key"]] = row["key"]
        self._gone.add(id(dup))

    def settle(self) -> None:
        """Move the re-keyed rows to the end of the list, where the db reads a row whose key changed back, and
        drop the absorbed ones."""
        if self._gone:
            self.d[self.kind] = [r for r in self.rows if id(r) not in self._gone] + self._moved


def _domain(st: dict, ev: M.DirectoryUpsert, ts: str) -> dict:
    """The row of `ev`'s domain, created on first sight, with what the record says of the domain itself."""
    d = _domain_row(st, ev.domain)
    if d is None:
        d = {"domain": ev.domain, "hosts": [], "users": [], "groups": [], "computers": [], "memberships": []}
        st.setdefault("directory", []).append(d)
    for k in ("netbios", "sid", "source"):
        if v := getattr(ev, k):
            d[k] = v
    if ev.counts:
        d["counts"] = dict(ev.counts)
    d["hosts"] = sorted(set(d["hosts"]) | set(ev.hosts))
    d["confidence"], d["last_updated"] = ev.confidence, ts
    return d


def _memberships(d: dict, memberships: list[M.DirectoryMembership]) -> list[M.DirectoryMembership]:
    """Add the memberships the row does not hold yet, their ends the keys of the objects they name. Returns
    those."""
    names: dict[str, str] = {}
    for kind in D.OBJECT_KINDS:
        for r in d[kind]:
            names.setdefault(r["name"].lower(), r["key"])
    have = {(m["member"], m["group"]) for m in d["memberships"]}
    added = []
    for m in memberships:
        member, group = (names.get(k, k) for k in (D.ref_key(m.member), D.ref_key(m.group)))
        if (member, group) not in have:
            have.add((member, group))
            row: dict[str, Any] = {"member": member, "group": group}
            if m.pointer is not None:
                row["pointer"] = m.pointer.model_dump()
            d["memberships"].append(row)
            added.append(m)
    return added


def _pki(d: dict, kind: str, objs: list[M.DirectoryCA] | list[M.DirectoryTemplate]) -> tuple[int, list]:
    """Fold AD CS objects, matched by lower-case name, into the list `kind`, which a row has only once one is
    recorded. Returns (how many are new, those that changed the list)."""
    if not objs:
        return 0, []
    rows = d.setdefault(kind, [])
    by = {r["key"]: r for r in rows}
    added, kept = 0, []
    for o in objs:
        row = by.get(key := o.name.lower())
        before = None if row is None else dict(row)
        if row is None:
            row = by[key] = {"key": key, "name": o.name}
            rows.append(row)
            added += 1
        row.update({k: v for k, v in o.model_dump().items() if v is not None})
        if row != before:
            kept.append(o)
    return added, kept



def _own(row: dict | None, attrs: tuple[str, ...]) -> dict | None:
    return None if row is None else {k: row.get(k) for k in attrs}


def _fold_directory(st: dict, ev: M.DirectoryUpsert, ts: str) -> tuple[dict, int, M.DirectoryUpsert | None]:
    """Fold `ev` into `st`: (its domain row, how many objects are new, what `directory_news` returns)."""
    own = _own(_domain_row(st, ev.domain), _DOMAIN_OWN)
    d = _domain(st, ev, ts)
    new, renamed = 0, {}
    kept: dict[str, list] = {}
    for kind in D.OBJECT_KINDS:
        objects = _Objects(d, kind)
        kept[kind] = []
        for o in getattr(ev, kind):
            added, changed = objects.fold(o.model_dump())
            new += added
            kept[kind] += [o] if changed else []
        objects.settle()
        renamed |= objects.renamed
    _rename(d, renamed)
    kept["memberships"] = _memberships(d, ev.memberships)
    for kind in D.PKI_KINDS:
        added, kept[kind] = _pki(d, kind, getattr(ev, kind))
        new += added
    if own == _own(d, _DOMAIN_OWN) and not any(kept.values()):
        return d, new, None
    return d, new, ev.model_copy(update=kept)


def directory_news(st: dict, ev: M.DirectoryUpsert, ts: str) -> M.DirectoryUpsert | None:
    """What of admitted `ev` changes its domain row, None when nothing does; who recorded it last and when
    does not count. It folds `ev` into `st`, so the caller gives a copy."""
    return _fold_directory(st, ev, ts)[2]


@fold("directory.upsert", directory=key("domain"))
def _directory(st, mp, ev: M.DirectoryUpsert, ts: str) -> str:
    d, new, _news = _fold_directory(st, ev, ts)
    pki = "".join(f" {kind}={len(d[kind])}" for kind in D.PKI_KINDS if kind in d)
    return (f"directory {ev.domain}: +{new} object(s); users={len(d['users'])} groups={len(d['groups'])} "
            f"computers={len(d['computers'])} memberships={len(d['memberships'])}{pki}")


host_facts("shares.upsert", target="host")


@admit("shares.upsert")
def _shares_admit(st, mp, ev: M.SharesUpsert) -> None:
    for share in ev.shares:
        for a in share.access:
            if a.identity not in D.PLAIN_IDENTITIES:
                check_ref("shares.upsert identity", a.identity)


def _share_host(st: dict, ev: M.SharesUpsert, ts: str) -> dict:
    """The share row of `ev`'s host, created on first sight, with what the record says of the host itself."""
    r = find_or_add(st.setdefault("shares", []), "host", ev.host, {"shares": []})
    for k in ("domain", "source"):
        if v := getattr(ev, k):
            r[k] = v
    r["confidence"], r["last_updated"] = ev.confidence, ts
    return r


def _share(r: dict, name: str) -> dict:
    """Share `name` of share row `r`, matched whatever its case; its first spelling stays."""
    return find_or_add(r["shares"], "name", name, {"access": []}, casefold=True)


def _access(s: dict, a: M.ShareAccess) -> bool:
    """Fold access `a` into share `s`. Returns whether that changed the share."""
    n = len(s["access"])
    row = find_or_add(s["access"], "identity", a.identity, {})
    before = dict(row)
    row.update({k: v for k, v in (("read", a.read), ("write", a.write)) if v is not None})
    return len(s["access"]) > n or row != before


def _fold_shares(st: dict, ev: M.SharesUpsert, ts: str) -> tuple[dict, M.SharesUpsert | None]:
    """Fold `ev` into `st`: (its host's share row, what `shares_news` returns)."""
    own = _own(find(st.get("shares") or [], "host", ev.host), _HOST_OWN)
    r = _share_host(st, ev, ts)
    kept = []
    for share in ev.shares:
        n = len(r["shares"])
        s = _share(r, share.name)
        access = [a for a in share.access if _access(s, a)]
        if access or len(r["shares"]) > n:
            kept.append(share.model_copy(update={"access": access}))
    if own == _own(r, _HOST_OWN) and not kept:
        return r, None
    return r, ev.model_copy(update={"shares": kept})


def shares_news(st: dict, ev: M.SharesUpsert, ts: str) -> M.SharesUpsert | None:
    """What of admitted `ev` changes its host's share row, None when nothing does; who recorded it last and
    when does not count. It folds `ev` into `st`, so the caller gives a copy."""
    return _fold_shares(st, ev, ts)[1]


@fold("shares.upsert", shares=key("host"))
def _shares(st, mp, ev: M.SharesUpsert, ts: str) -> str:
    r, _news = _fold_shares(st, ev, ts)
    return f"shares {ev.host}: {len(r['shares'])} share(s) (hosts with shares={len(st['shares'])})"
