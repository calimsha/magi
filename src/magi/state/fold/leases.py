"""The folds of test accounts and of credential use: how rows share an account (`account.set`), who holds it
(`account.lease`, `account.release`), and who used a credential. `docs/architecture/tracks.md` (Test accounts)
tells the rules; `state/leases.py` holds them.

A lease is the `lease` field of an account row: the scope item that uses an exclusive account, or holds the
login turn of a single-session one. Admission alone decides it, so of two claims on one account the second is
refused. A credential's use is no lease and holds nothing: any number of rows may use one credential.

Three projections derive from the credentials: the lease index (`leases.INDEX`), the credential each one was
derived from (`DERIVED`), and what came of each login and use of one (`access.ACCESS`). The last holds the tries
reserved before they were sent (`login.try`) as well."""
from __future__ import annotations

import json
import sqlite3
from collections.abc import Collection
from typing import TYPE_CHECKING, Any

from pydantic import ValidationError

from magi.addresses import host_matches
from magi.clock import parse_stamp

from .. import access as AC
from .. import db
from .. import footholds as FH
from .. import leases as LS
from .. import models as M
from .. import tracks as TR
from ..findings import LEAD
from ..refusal import AccountLeased, Refused
from ..rows import container_kind, find, find_or_add, names_of
from ..secret_gate import shown_cred
from . import projection as PR
from .map import HOST_NAMES, HostNames
from .registry import FOLD, Projected, Worker, admit, admit_projected, fold, key, observes, worker_kind
from .scope import names_in_scope

if TYPE_CHECKING:
    from ..store import EventStore

DERIVED = "cred_derived"

PR.memory(LS.INDEX, reads=("cred_approvals", "accounts"), before=("cred_approvals", "accounts"),
          build=lambda st, mp: LS.index(st), update=LS.advanced)


class Derivations:
    """The view of `DERIVED`: what each credential was derived from."""

    def __init__(self, ask: PR.Ask) -> None:
        self.ask = ask

    def parent(self, cred: str) -> str | None:
        """The credential `cred` was last recorded as derived from, None when none is recorded."""
        return self.ask(lambda conn: _parent(conn, cred))

    def links(self, *creds: str) -> dict[str, str]:
        """Credential -> its parent, for every credential up the chains of `creds`, read in one question
        however deep. A walk up one of those chains needs nothing else."""
        if not creds:
            return {}
        return self.ask(lambda conn: {cred: parent for cred, parent in conn.execute(_LINKS, (json.dumps(creds),))})

    def chain(self, cred: str) -> list[str]:
        """The credentials up `cred`'s derivation chain, nearest first; a cycle ends the walk."""
        links, seen, out, at = self.links(cred), {cred}, [], cred
        while (parent := links.get(at)) is not None and parent not in seen:
            seen.add(parent)
            out.append(parent)
            at = parent
        return out


# `UNION` reaches each credential once, so a cycle ends the recursion
_LINKS = ("WITH RECURSIVE up(cred) AS (SELECT value FROM json_each(?) "
          "UNION SELECT d.parent FROM up JOIN p_cred_derived AS d ON d.cred = up.cred) "
          "SELECT d.cred, d.parent FROM up JOIN p_cred_derived AS d ON d.cred = up.cred")


def _parent(conn: sqlite3.Connection, cred: str) -> str | None:
    row = conn.execute("SELECT parent FROM p_cred_derived WHERE cred = ?", (cred,)).fetchone()
    return None if row is None else row[0]


def unusable(store: EventStore, cred: str) -> str | None:
    """Why no row may use recorded credential `cred`, which then meets no dead end's condition: it or one it derives from
    is denied, or the login check did not log it in. None for one that may be, and for one the ledger does not hold."""
    with store.pinned():
        st, derived = store.state, store.projected(DERIVED).links(cred)
    if (c := find(st["cred_approvals"], "cred", cred)) is None:
        return None
    shown = shown_cred(c)[0]
    if LS.denied(st, c) or LS.revoked_source(st, derived, cred) is not None:
        return f"{shown} is denied, or derives from a credential that is: no row may use it, so it meets no condition"
    if LS.suspected(st, c):
        return (f"{shown} is a provided account the login check did not log in: it meets no condition until a later check "
                "logs it in")
    return None


def _derived_rows(conn: sqlite3.Connection) -> PR.Rows:
    return {"p_cred_derived": sorted(LS.derivations(db.events(conn, kinds=("cred.set",))).items())}


def _derived_update(conn: sqlite3.Connection, d: PR.Delta) -> None:
    if d.ev.derived_from:
        conn.execute("INSERT INTO p_cred_derived(cred, parent) VALUES (?, ?) "
                     "ON CONFLICT(cred) DO UPDATE SET parent = excluded.parent", (d.ev.cred, d.ev.derived_from))


PR.table(DERIVED, reads=(), kinds=("cred.set",), version=1,
         ddl=("CREATE TABLE IF NOT EXISTS p_cred_derived(cred TEXT PRIMARY KEY, parent TEXT NOT NULL) WITHOUT ROWID",),
         tables=(("p_cred_derived", "cred"),), rows=_derived_rows, update=_derived_update, view=Derivations)


class Access:
    """The view of `access.ACCESS`: the ways an account was tried on a host, and the uses of a credential."""

    def __init__(self, ask: PR.Ask) -> None:
        self.ask = ask

    def seen(self, job: str, part: int) -> bool:
        """Whether batch `part` of the output of `job` was recorded already."""
        return self.ask(lambda conn: conn.execute(
            "SELECT 1 FROM p_access_jobs WHERE job = ? AND part = ?", (job, part)).fetchone() is not None)

    def knows(self, host: str) -> bool:
        """Whether an answer or a use is recorded of `host`, by this name: its record passed the scope check."""
        return self.ask(lambda conn: conn.execute(
            "SELECT 1 FROM p_access WHERE host = ? UNION ALL SELECT 1 FROM p_access_uses WHERE host = ?", (host, host)
        ).fetchone() is not None)

    def new_relations(self, ev: M.LoginSeen) -> dict[M.LoginAnswer, dict[str, list[str]]]:
        """The answers of `ev` that show a greater right than the table holds for their way."""
        entries = [(p[0], p[2], AC.right(answer)) for p, answer in AC.observed(ev)]
        wanted = self.ask(lambda conn: {(row[0], row[1]) for row in conn.execute(
            "SELECT json_extract(e.value, '$[0]'), json_extract(e.value, '$[1]') FROM json_each(?) e "
            "LEFT JOIN p_access p ON p.account = json_extract(e.value, '$[0]') "
            "AND p.host = json_extract(e.value, '$[1]') AND p.realm = ? AND p.service = ? AND p.cred = ? AND p.place = ? "
            "WHERE COALESCE(p.best, 0) < json_extract(e.value, '$[2]')",
            (json.dumps(entries), ev.realm, ev.service, ev.cred, ev.place))})
        return {answer: kept for answer, hosts in ev.answers.items()
                if (kept := {host: names for host, accounts in hosts.items()
                             if (names := [a for a in accounts if (a, host) in wanted])})}

    def refusals(self, realm: str, since: str = "") -> list[dict[str, Any]]:
        columns = ("seq", "realm", "account", "host", "service", "cred", "ts", "n")
        return self.ask(lambda conn: [dict(zip(columns, row, strict=True)) for row in conn.execute(
            f"SELECT {', '.join(columns)} FROM p_access_failures WHERE realm = ? AND ts >= ? ORDER BY seq, host, account",
            (realm, since))])

    def tries(self, accounts: Collection[str], since: str) -> list[tuple[int, str, str, str, int]]:
        """(position, account, realm, when, how many) of each record of tries of `accounts`, by their keys, and of those whose
        account nothing tells, and (…, 0) of each refused login of theirs that was read: those since `since`, oldest first. With
        `access.ANY`, of every account."""
        of, who = ("TRUE", ()) if AC.ANY in accounts else (
            "who IN (SELECT value FROM json_each(?))", (json.dumps([*accounts, AC.ANY]),))
        return self.ask(lambda conn: [tuple(r) for r in conn.execute(
            f"SELECT seq, who, realm, ts, n FROM p_access_tries WHERE {of} AND ts >= ? "
            f"UNION ALL SELECT seq, who, realm, ts, 0 FROM p_access_failures WHERE {of} AND ts >= ? ORDER BY 1",
            (*who, since, *who, since))])

    def newest(self, creds: Collection[str], names: Collection[str]) -> list[dict[str, Any]]:
        """By credential of `creds`, account and realm, on a host or in a realm that `names` name: the positions of the newest
        record that it logged in and of the newest that it was turned away, and the (finding, link) its words rest on."""
        columns = ("cred", "account", "realm", "opened", "refused", "rests")
        among = json.dumps(sorted(names))
        return self.ask(lambda conn: [dict(zip(columns, row, strict=True)) for row in conn.execute(
            f"SELECT cred, account, realm, MAX(MAX({', '.join(AC.SHOWN)}, said_at)), MAX(MAX(doubted_at, ended_at, "
            f"CASE WHEN answer IN ('{AC.REFUSED}', 'locked', 'restricted') THEN last_seq ELSE {AC.NEVER} END)), "
            "json_group_array(json_array(finding, link)) FROM p_access WHERE cred IN (SELECT value FROM json_each(?)) "
            "AND (realm IN (SELECT value FROM json_each(?)) OR host IN (SELECT value FROM json_each(?))) "
            "GROUP BY cred, account, realm", (json.dumps(sorted(creds)), among, among))])

    def refused_realms(self) -> set[str]:
        """The realms a refused login is recorded of."""
        return self.ask(lambda conn: {realm for realm, in conn.execute("SELECT DISTINCT realm FROM p_access_failures")})

    def _rows(self, table: str, columns: Collection[str], order: str, **asked: Collection[str] | str | None) -> list[dict[str, Any]]:
        given = {f"{k} IN (SELECT value FROM json_each(?))": json.dumps([v] if isinstance(v, str) else sorted(v))
                 for k, v in asked.items() if v is not None}
        return self.ask(lambda conn: [dict(zip(columns, r, strict=True)) for r in conn.execute(
            f"SELECT {', '.join(columns)} FROM {table} WHERE {' AND '.join(given) or 'TRUE'} ORDER BY {order}", [*given.values()])])

    def rows(self, hosts: Collection[str] | None = None, cred: Collection[str] | str | None = None,
             realms: Collection[str] | None = None) -> list[dict[str, Any]]:
        """The rows of `access.COLUMNS`, newest answer first, only those of `hosts`, of `cred` (one credential or several) and
        of `realms` when given. Each is asked by an index, `realms` on `hosts` by the hosts' (`+`)."""
        return self._rows("p_access", AC.COLUMNS, "last_seq DESC, host, service, account, realm, cred, place",
                          host=hosts, cred=cred, **{"realm" if hosts is None else "+realm": realms})

    def places(self, creds: Collection[str], findings: Collection[str], links: Collection[str]) -> set[tuple[str, str]]:
        """The (host, realm) of each way of one of `creds`, or that a word gave on one of `findings` or of `links`."""
        return self.ask(lambda conn: {(host, realm) for sql, names in (
            ("cred IN (SELECT value FROM json_each(?))", creds),
            ("finding != '' AND finding IN (SELECT value FROM json_each(?))", findings),
            ("link != '' AND link IN (SELECT value FROM json_each(?))", links)) if names
            for host, realm in conn.execute(f"SELECT DISTINCT host, realm FROM p_access WHERE {sql}", (json.dumps(sorted(names)),))})

    def uses(self, hosts: Collection[str] | None = None, cred: Collection[str] | str | None = None, worker: str | None = None) -> list[dict[str, Any]]:
        """The uses (`access.USE`), oldest first, only those of `hosts`, `cred` and session `worker` when given."""
        return self._rows("p_access_uses", AC.USE, "seq, host, account", host=hosts, cred=cred, worker=worker)


def _refused(ev: M.LoginSeen, pairs: list[tuple[tuple[str, ...], str]], seq: int, ts: str) -> list[tuple]:
    """The refused logins of record `ev` as the lockout count keeps them. A session's word tells again of one a tool saw."""
    return [] if ev.basis == AC.WORD else [
        (seq, realm, account, host, service, cred, ts, 1, AC.subject_key(account))
        for (account, realm, host, service, cred, _place), answer in pairs if answer == AC.REFUSED and account]


def _tried(ev: M.LoginTry, seq: int, ts: str) -> list[tuple]:
    return [(seq, ev.realm, account, ts, n) for account, n in sorted(ev.accounts.items())]


def _access_rows(conn: sqlite3.Connection) -> PR.Rows:
    held: dict[str, dict] = {}                  # credential -> the snapshot of it alone, as its records so far leave it
    rows: dict[tuple, AC.Row] = {}
    uses: list[dict[str, Any]] = []
    spans: dict[tuple[str, str], list[dict[str, Any]]] = {}         # (session, credential) -> its uses on a range
    failures, jobs, tries = [], set(), []
    for e in db.events(conn, kinds=AC.KINDS):
        ev, seq, ts = M.parse_recorded(e), e["seq"], e["ts"]
        if isinstance(ev, M.LoginTry):
            tries += _tried(ev, seq, ts)
            continue
        st = held.setdefault(ev.cred, {"cred_approvals": [], "last_seq": 0})
        if not isinstance(ev, M.LoginSeen):
            FOLD[ev.kind](st, {}, ev, ts)
        if isinstance(ev, M.CredSet):
            continue
        for use in AC.uses_of(ev, next(iter(st["cred_approvals"]), {})):
            u: dict[str, Any] = dict(zip(AC.USE, (seq, *use, ts, 0), strict=True))
            uses.append(u)
            if "/" in u["host"]:
                spans.setdefault((u["worker"], u["cred"]), []).append(u)
        if isinstance(ev, M.CredUse):
            continue
        pairs = AC.observed(ev)
        failures += _refused(ev, pairs, seq, ts)
        for pair, answer in pairs:
            row = AC.answer_row(pair, answer, ev, seq, ts)
            rows[pair] = row if (was := rows.get(pair)) is None else AC.joined(was, row)
        if ev.job:
            jobs.add((ev.job, ev.part))
            for u in spans.get((AC.reader(ev), ev.cred), ()):
                if AC.settles(ev, u["host"]):
                    u["settled"] = 1
    return {"p_access": [tuple(r.values()) for r in rows.values()], "p_access_uses": [tuple(u.values()) for u in uses],
            "p_access_failures": failures, "p_access_jobs": sorted(jobs), "p_access_tries": tries}


# a newer row joined to the one the table holds, as `access.joined` does it
_NEWER = "excluded.count OR count = 0 AND excluded.best > best"
_JOIN = (f"INSERT INTO p_access VALUES ({', '.join('?' * len(AC.COLUMNS))}) "
         "ON CONFLICT(cred, host, service, account, realm, place) DO UPDATE SET "
         + ", ".join((*(f"{k} = CASE WHEN {_NEWER} THEN excluded.{k} ELSE {k} END" for k in ("answer", "basis", "last_seq", "last_ts")),
                      *(f"{k} = CASE WHEN excluded.count AND count = 0 THEN excluded.{k} ELSE {k} END" for k in ("first_seq", "first_ts")),
                      *(f"{k} = CASE WHEN excluded.said THEN excluded.{k} ELSE {k} END" for k in ("said", "said_at", "finding", "link")),
                      *(f"{k} = MAX({k}, excluded.{k})" for k in ("best", *AC.SHOWN, "doubted_at", "ended_at", "word_at")),
                      "count = count + excluded.count")))


def _access_update(conn: sqlite3.Connection, d: PR.Delta) -> None:
    ev = d.ev
    if isinstance(ev, M.LoginTry):
        conn.executemany("INSERT INTO p_access_tries VALUES (?, ?, ?, ?, ?)", _tried(ev, d.seq, d.ts))
    if isinstance(ev, M.CredSet | M.LoginTry):
        return
    conn.executemany("INSERT INTO p_access_uses VALUES (?, ?, ?, ?, ?, ?, ?, 0)",
                     [(d.seq, *use, d.ts) for use in AC.uses_of(ev, d.after.get("cred_approvals", {}).get(ev.cred, {}))])
    if isinstance(ev, M.CredUse):
        return
    pairs = AC.observed(ev)
    conn.executemany("INSERT INTO p_access_failures VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)", _refused(ev, pairs, d.seq, d.ts))
    conn.executemany(_JOIN, [[*AC.answer_row(pair, answer, ev, d.seq, d.ts).values()] for pair, answer in pairs])
    if ev.job:
        conn.execute("INSERT INTO p_access_jobs VALUES (?, ?)", (ev.job, ev.part))
        used = (AC.reader(ev), ev.cred)
        spans = [s for s, in conn.execute("SELECT DISTINCT host FROM p_access_uses WHERE worker = ? AND cred = ? "
                                          "AND settled = 0 AND host LIKE '%/%'", used)]
        conn.executemany("UPDATE p_access_uses SET settled = 1 WHERE worker = ? AND cred = ? AND host = ?",
                         [(*used, s) for s in spans if AC.settles(ev, s)])


# a change to `access.observed`, `answer_row`, `joined`, `uses_of` or `subject_key` changes the rows a ledger's events give, and
# bumps `version`
PR.table(AC.ACCESS, reads=("cred_approvals",), kinds=AC.KINDS, version=11,
         ddl=(("CREATE TABLE IF NOT EXISTS p_access(account TEXT NOT NULL, realm TEXT NOT NULL, host TEXT NOT NULL, "
               "service TEXT NOT NULL, cred TEXT NOT NULL, place TEXT NOT NULL, answer TEXT NOT NULL, basis TEXT NOT NULL, "
               "count INTEGER NOT NULL, first_seq INTEGER NOT NULL, first_ts TEXT NOT NULL, last_seq INTEGER NOT NULL, "
               "last_ts TEXT NOT NULL, best INTEGER NOT NULL, opened_at INTEGER NOT NULL, runs_at INTEGER NOT NULL, "
               "admin_at INTEGER NOT NULL, said INTEGER NOT NULL, said_at INTEGER NOT NULL, finding TEXT NOT NULL, link TEXT NOT NULL, "
               "doubted_at INTEGER NOT NULL, ended_at INTEGER NOT NULL, word_at INTEGER NOT NULL, "
               "PRIMARY KEY(cred, host, service, account, realm, place)) WITHOUT ROWID"),
              "CREATE INDEX IF NOT EXISTS p_access_host ON p_access(host)",
              "CREATE INDEX IF NOT EXISTS p_access_realm ON p_access(realm)",
              "CREATE INDEX IF NOT EXISTS p_access_finding ON p_access(finding) WHERE finding != ''",
              "CREATE INDEX IF NOT EXISTS p_access_link ON p_access(link) WHERE link != ''",
              ("CREATE TABLE IF NOT EXISTS p_access_uses(seq INTEGER NOT NULL, worker TEXT NOT NULL, cred TEXT NOT NULL, "
               "account TEXT NOT NULL, realm TEXT NOT NULL, host TEXT NOT NULL, ts TEXT NOT NULL, settled INTEGER NOT NULL, "
               "PRIMARY KEY(seq, host, account)) WITHOUT ROWID"),
              "CREATE INDEX IF NOT EXISTS p_access_uses_worker ON p_access_uses(worker, cred)",
              "CREATE INDEX IF NOT EXISTS p_access_uses_host ON p_access_uses(host)",
              "CREATE INDEX IF NOT EXISTS p_access_uses_cred ON p_access_uses(cred)",
              ("CREATE TABLE IF NOT EXISTS p_access_failures(seq INTEGER NOT NULL, realm TEXT NOT NULL, "
               "account TEXT NOT NULL, host TEXT NOT NULL, service TEXT NOT NULL, cred TEXT NOT NULL, "
               "ts TEXT NOT NULL, n INTEGER NOT NULL, who TEXT NOT NULL, "
               "PRIMARY KEY(seq, realm, account, host, service, cred)) WITHOUT ROWID"),
              "CREATE INDEX IF NOT EXISTS p_access_failures_time ON p_access_failures(realm, ts)",
              "CREATE INDEX IF NOT EXISTS p_access_failures_who ON p_access_failures(who, ts)",
              "CREATE TABLE IF NOT EXISTS p_access_jobs(job TEXT NOT NULL, part INTEGER NOT NULL, PRIMARY KEY(job, part)) WITHOUT ROWID",
              ("CREATE TABLE IF NOT EXISTS p_access_tries(seq INTEGER NOT NULL, realm TEXT NOT NULL, who TEXT NOT NULL, "
               "ts TEXT NOT NULL, n INTEGER NOT NULL, PRIMARY KEY(seq, realm, who)) WITHOUT ROWID"),
              "CREATE INDEX IF NOT EXISTS p_access_tries_who ON p_access_tries(who, ts)"),
         tables=(("p_access", "cred, host, service, account, realm, place"), ("p_access_uses", "seq, host, account"),
                 ("p_access_failures", "seq, realm, account, host, service, cred"), ("p_access_jobs", "job, part"),
                 ("p_access_tries", "seq, realm, who")),
         rows=_access_rows, update=_access_update, view=Access)


worker_kind("login.seen", target=None, helpers=M.HELPER_ROLES)


observes("login.seen", hosts=lambda st, mp, ev: {host for hosts in ev.answers.values() for host in hosts})


@admit_projected("login.seen", AC.ACCESS, DERIVED, HOST_NAMES, FH.FOOTHOLDS)
def _login_admit(st, mp, ev: M.LoginSeen, projected: Projected) -> M.LoginSeen:
    """A login as `_login_read` takes it, stamped with the footholds it gives that no record before did."""
    ev = _login_read(st, ev, projected) or ev
    return ev.model_copy(update={"gained": FH.news(st, mp, projected(FH.FOOTHOLDS), FH.given(ev))})


def _login_read(st, ev: M.LoginSeen, projected: Projected) -> M.LoginSeen | None:
    """A session's word and the harness's check are held to the ledger and stamped with the account their credential is a
    way to; what a tool showed is taken as read."""
    access = projected(AC.ACCESS)
    if ev.job and access.seen(ev.job, ev.part):
        raise Refused("this job's login observation was recorded already")
    if ev.basis == "database":
        if not (answers := access.new_relations(ev)):
            raise Refused("these database relations are recorded already")
        return ev.model_copy(update={"answers": answers})
    if ev.basis == "stdout":
        return None
    if (ev.basis == "word") != (ev.stamp is not None):
        raise Refused(f"basis {ev.basis} is not {ev.actor}'s to record: a session records its word, the harness its login check")
    if ev.cred and find(st["cred_approvals"], "cred", ev.cred) is None:
        raise Refused(f"no credential {shown_cred({'cred': ev.cred})[0]}: record it first")
    if ev.stamp is not None:
        _word_refusal(st, ev, ev.stamp, access, projected(HOST_NAMES))
    return _account_stamped(st, ev, projected(DERIVED))


def _word_refusal(st: dict, ev: M.LoginSeen, by: M.Stamp, access: Access, names: HostNames) -> None:
    """Refuse a session's word on a host out of scope, a helper's on another target than its own, and one that names no
    finding of the ledger. A host with a recorded answer or use passed the scope check, by an operator's rule too, and any
    session answers `unseen` where it used the credential, so that it can answer for each of its uses."""
    if ev.finding is not None and ((f := find(st["findings"], "id", ev.finding)) is None or f.get("review") in (LEAD, "reject")):
        raise Refused(f"{ev.finding} is no finding that can document a right: name the id (F-n) a finding's record reply gave")
    row = by.row or ""
    own = names_of(row) - {""}
    mine, span = {*own, *names.keys(own)}, row.removeprefix("*.") if row and container_kind(st, row) is not None else ""
    for answer, host in ((answer, host) for answer, hosts in ev.answers.items() for host in hosts):
        if AC.host_key(host) != host:
            raise Refused(f"{host} is no host alone: name the host, and the service in `service`")
        if not access.knows(host) and not names_in_scope(st, host):
            raise Refused(f"{host} is not in scope")
        if by.role != "handler" and not (
                host in mine or not mine.isdisjoint(names.keys((host,))) or span and host_matches(host, span)
                or answer == AC.UNSEEN and access.uses((host,), ev.cred or None, by.session.removeprefix("worker:"))):
            raise Refused(f"{ev.actor} is a helper on {by.row!r}: it says what came of a login on that target alone, not on "
                          f"{host} — hand the other targets back to the handler")


def _account_stamped(st: dict, ev: M.LoginSeen, derived: Derivations) -> M.LoginSeen | None:
    """`ev` with the account its credential is a way to where it names none: the credential's own, else that of the nearest
    one up its derivation. One that no record can hold is left out, and the credential then stands for itself."""
    if all(names for hosts in ev.answers.values() for names in hosts.values()):
        return None
    account, realm = AC.way_to(find(st["cred_approvals"], "cred", ref) for ref in (ev.cred, *derived.chain(ev.cred)))
    if not account:
        return None
    try:
        return M.LoginSeen.model_validate({**ev.model_dump(), "realm": ev.realm or realm, "answers": {
            answer: {host: names or [account] for host, names in hosts.items()} for answer, hosts in ev.answers.items()}})
    except ValidationError:
        return None


@fold("login.seen")
def _login_seen(st, mp, ev: M.LoginSeen, ts: str) -> str:
    return (f"{ev.service or 'a login'}{f' in {ev.realm}' if ev.realm else ''}: "
            + ", ".join(f"{n} {answer}" for answer, n in ev.counts.items()))


worker_kind("login.try", target=None, helpers=M.HELPER_ROLES)

observes("login.try", hosts=key("realm"))


@admit_projected("login.try", AC.ACCESS)
def _try_admit(st, mp, ev: M.LoginTry, projected: Projected) -> None:
    """Refuse what would take an account past the limit at the head of the write: of two that reserve its last try at once, one
    is recorded."""
    if (limit := ev.limit) is None:
        return
    names, now = AC.called(st, mp, ev.realm), parse_stamp(ev.at)
    if now is None:
        raise Refused(f"{ev.at!r} is no time")
    had = AC.counted(projected(AC.ACCESS), names, ev.accounts, limit, now)
    for account, n in ev.accounts.items():
        if had[account][0] + n > limit.tries:
            raise Refused(f"{account} of {ev.realm} has had {had[account][0]} of the {limit.tries} logins allowed in any {limit.minutes} "
                          f"minutes, and this sends {n} more")


@fold("login.try")
def _login_try(st, mp, ev: M.LoginTry, ts: str) -> str:
    return (f"{sum(ev.accounts.values())} login(s) in {ev.realm} counted for {len(ev.accounts)} account(s)"
            + ("" if ev.limit is None else f", at most {ev.limit.tries} each in {ev.limit.minutes} minutes"))


def _account_set_worker(st, mp, ev: M.AccountSet, w: Worker) -> None:
    """A handler may do two things: give a test account its row created and still owns to the common accounts
    (`common`), and make a retired session of an account it may use a session again (`renewed`)."""
    if any(v is not None for v in (ev.status, ev.account, ev.sharing, ev.drained)) or bool(ev.common) == bool(ev.renewed):
        raise Refused(f"{ev.actor} records only common=true on a test account its row created, or renewed=true on a "
                      "retired session of an account it may use, one at a time: a credential's approval, "
                      "its account decision and how rows share it are the operator's (an exclusive account is asked "
                      "with gate_request(kind=\"account-exclusive\", cred=…))")
    if ev.renewed:
        if w.role != "handler" or not LS.renews(st, w.target, ev.cred):
            raise Refused(f"{shown_cred({'cred': ev.cred})[0]} is no retired session of an account {w.target or ev.actor} "
                          "may use: only the account's holder makes it a session again")
        return
    c = find(st["cred_approvals"], "cred", ev.cred)
    if w.role != "handler" or c is None or LS.owner(st, c) != w.target:
        raise Refused(f"{shown_cred({'cred': ev.cred})[0]} is not a test account {w.target or ev.actor} created and still "
                      "owns: only its creating row gives it to the common accounts")


worker_kind("account.set", target=None, helpers=("screen",), check=_account_set_worker)    # record_cred's, as cred.set


@admit_projected("account.set", LS.INDEX, DERIVED)
def _account_set_admit(st, mp, ev: M.AccountSet, projected: Projected) -> M.AccountSet:
    """Decide the record again in the write's own state, and stamp what the rules derive, whatever the
    recorder gave."""
    c = find(st["cred_approvals"], "cred", ev.cred)
    if c is None:
        raise Refused(f"no credential {shown_cred({'cred': ev.cred})[0]}: record it first")
    if ev.account and not c.get("test_account"):
        raise Refused(f"{ev.cred} is not a test account: only an account recorded with test_account takes an "
                      "account decision")
    ix = projected(LS.INDEX)
    _approval_refusal(st, ev, c, projected(DERIVED), ix)
    _account_refusal(st, ev, c, ix)
    return ev.model_copy(update=_account_stamps(st, ev, c, ix))


def _approval_refusal(st: dict, ev: M.AccountSet, c: dict, derived: Derivations, ix: LS.Index | None) -> None:
    """Refuse the coordinator's approval of a credential that is denied, or that derives from a denied one. A
    denial recorded after the head the coordinator read still wins."""
    if ev.actor != "coordinator" or ev.status != "approved":
        return
    shown = shown_cred(c)[0]
    if LS.status(st, c) == "denied":
        raise Refused(f"{shown} is denied: the denial stands over the approval")
    if LS.account_denied(st, c):
        raise Refused(f"the test account {shown} was denied on its account gate: the denial stands over the approval")
    if (revoked := LS.revoked_source(st, derived.links(ev.cred), ev.cred, ix=ix)) is not None:
        raise Refused(f"{shown} derives from {shown_cred(revoked)[0]}, which is denied: the denial stands over the "
                      "approval")


def _account_refusal(st: dict, ev: M.AccountSet, c: dict, ix: LS.Index | None) -> None:
    """Refuse what the sharing rules do not take. On a leased account the coordinator, and no other writer, is
    refused any change but to exclusive: the lease may be newer than what it read."""
    own = LS.owner(st, c, ix=ix)
    if ev.sharing is not None:
        if c.get("type") not in LS.ACCOUNT_TYPES:
            raise Refused(f"sharing is how rows share an account: {ev.cred} is a {c.get('type') or 'credential of no type'}")
        if own and not ev.common:
            raise Refused(f"{ev.cred} is {own}'s own test account until that row releases it")
        if (ev.actor == "coordinator" and ev.sharing not in (LS.EXCLUSIVE, LS.sharing(st, c))
                and (held := LS.lease_row(st, c, ix=ix)) is not None):
            raise AccountLeased(f"{ev.cred} is leased to {LS.acct(st, held)['lease']}: how rows share it stays as it is "
                                "until that row gives it back")
    if ev.common and not own:
        raise Refused(f"{ev.cred} has no creating row: it is a common account already")
    if running := [si for si in ev.drained or () if TR.session_runs(st, si)]:
        raise Refused(f"the handler session of {', '.join(running)} still runs: a row leaves the drain of {ev.cred} "
                      "once its session has ended and no job of it runs")


def _account_stamps(st: dict, ev: M.AccountSet, c: dict, ix: LS.Index | None) -> dict[str, Any]:
    """The fields the store derives. Making an account exclusive ends its login turn, retires its sessions and
    lists as `drain` the rows whose sessions its first lease waits for; `common` makes it single-session."""
    marks = ev.sharing == LS.EXCLUSIVE and LS.sharing(st, c) != LS.EXCLUSIVE
    turn = LS.lease_row(st, c, ix=ix) if marks else None
    return {"ends_turn": turn["cred"] if turn is not None else None,
            "drain": LS.live_on(st, c, ix=ix) if marks else None,
            "retires": [x["cred"] for x in LS.sessions(st, c, ix=ix)] if marks else None,
            **({"sharing": LS.SINGLE} if ev.common else {})}


def _account_rows(st, mp, ev: M.AccountSet) -> set[str]:
    """The account rows an `account.set` changes: its own, those it retires and the one whose login turn it
    ends."""
    return {ev.cred, *(ev.retires or ()), *((ev.ends_turn,) if ev.ends_turn else ())}


def _account(st: dict, ref: str) -> dict:
    return find_or_add(st["accounts"], "cred", ref, {})


@fold("account.set", accounts=_account_rows)
def _account_set(st, mp, ev: M.AccountSet, ts: str) -> str:
    """Fold the rules into the credential's account row and the rows the stamps name. An account no longer
    exclusive carries no drain."""
    a = _account(st, ev.cred)
    said = []
    for k in ("status", "account"):
        if (v := getattr(ev, k)) is not None:
            a[k] = v
            said.append(f"{k}={v}")
    if ev.sharing is not None:
        a["sharing"] = ev.sharing
        if ev.sharing != LS.EXCLUSIVE:
            a.pop("drain", None)
        said.append(f"sharing={ev.sharing}")
    if ev.common:
        said.append("given to the common accounts")
    if ev.renewed:
        a.pop("retired", None)
        said.append("a session again")
    if ev.ends_turn and (t := find(st["accounts"], "cred", ev.ends_turn)) is not None:
        t.pop("lease", None)
        t.pop("leased_after", None)
        said.append(f"the login turn of {ev.ends_turn} given back")
    if ev.drain is not None:
        if ev.drain:
            a["drain"] = list(ev.drain)
            said.append(f"leased once {', '.join(ev.drain)} have ended their sessions and jobs")
        else:
            a.pop("drain", None)
    for ref in ev.retires or ():
        _account(st, ref)["retired"] = True
    if ev.retires:
        said.append(f"retired: {', '.join(ev.retires)}")
    if ev.drained and a.get("drain"):
        if left := [si for si in a["drain"] if si not in ev.drained]:
            a["drain"] = left
        else:
            a.pop("drain")
        said.append(f"off its drain: {', '.join(ev.drained)}")
    return f"account {ev.cred}: " + ("; ".join(said) or "as it was")


worker_kind("account.lease", target="scope_item")


@admit_projected("account.lease", LS.INDEX)
def _lease_admit(st, mp, ev: M.AccountLease, projected: Projected) -> None:
    """`leases.lease_refusal` is the whole rule, read in the write's own state."""
    if TR.coverage_row(st, ev.scope_item) is None:
        raise Refused(f"no coverage row {ev.scope_item}: a test account is leased by a row")
    if (why := LS.lease_refusal(st, ev.scope_item, ev.cred, ix=projected(LS.INDEX))) is not None:
        raise Refused(why)


@fold("account.lease", accounts=key("cred"))
def _lease(st, mp, ev: M.AccountLease, ts: str) -> str:
    a = _account(st, ev.cred)
    a["lease"], a["leased_after"] = ev.scope_item, st["last_seq"]
    return f"account {ev.cred} leased to {ev.scope_item}"


@admit("account.release")
def _release_admit(st, mp, ev: M.AccountRelease) -> None:
    a = find(st["accounts"], "cred", ev.cred)
    if a is None or a.get("lease") != ev.scope_item:
        raise Refused(f"{ev.scope_item} holds no lease on {ev.cred}")


@fold("account.release", accounts=key("cred"))
def _release(st, mp, ev: M.AccountRelease, ts: str) -> str:
    a = find(st["accounts"], "cred", ev.cred)
    if a is not None and a.get("lease") == ev.scope_item:
        a.pop("lease")
        a.pop("leased_after", None)
    return f"account {ev.cred} released by {ev.scope_item}"


worker_kind("cred.use", target="scope_item", helpers=M.HELPER_ROLES)


@admit("cred.use")
def _use_admit(st, mp, ev: M.CredUse) -> None:
    if find(st["cred_approvals"], "cred", ev.cred) is None:
        raise Refused(f"no credential {ev.cred}")


@fold("cred.use", cred_approvals=key("cred"))
def _use(st, mp, ev: M.CredUse, ts: str) -> str:
    c = find(st["cred_approvals"], "cred", ev.cred)
    if c is not None:
        if ev.scope_item not in (used := c.setdefault("used_by", [])):
            used.append(ev.scope_item)
        c["last_used"] = ts
    return f"cred {ev.cred} used by {ev.scope_item} ({ev.worker})" + (f" on {ev.target}" if ev.target else "")
