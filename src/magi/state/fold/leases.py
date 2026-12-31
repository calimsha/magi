"""The folds of test accounts and of credential use: how rows share an account (`account.set`), who holds it
(`account.lease`, `account.release`), and who used a credential. `docs/architecture/tracks.md` (Test accounts)
tells the rules; `state/leases.py` holds them.

A lease is the `lease` field of an account row: the scope item that uses an exclusive account, or holds the
login turn of a single-session one. Admission alone decides it, so of two claims on one account the second is
refused. A credential's use is no lease and holds nothing: any number of rows may use one credential.

Three projections derive from the credentials: the lease index (`leases.INDEX`), the credential each one was
derived from (`DERIVED`), and the account and host pairs that were tried (`access.ACCESS`)."""
from __future__ import annotations

import json
import sqlite3
from collections import Counter
from collections.abc import Collection
from typing import TYPE_CHECKING, Any

from .. import access as AC
from .. import db
from .. import leases as LS
from .. import models as M
from .. import tracks as TR
from ..refusal import AccountLeased, Refused
from ..rows import find, find_or_add
from ..secret_gate import shown_cred
from . import projection as PR
from .registry import FOLD, Projected, Worker, admit, admit_projected, fold, key, worker_kind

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
    """The view of `access.ACCESS`: the pairs of an account and a host that were tried."""

    def __init__(self, ask: PR.Ask) -> None:
        self.ask = ask

    def seen(self, job: str, part: int) -> bool:
        """Whether batch `part` of the output of `job` was recorded already."""
        return self.ask(lambda conn: conn.execute(
            "SELECT 1 FROM p_access_jobs WHERE job = ? AND part = ?", (job, part)).fetchone() is not None)

    def new_relations(self, ev: M.LoginSeen) -> dict[M.LoginAnswer, dict[str, list[str]]]:
        """The answers of `ev` that show a greater right than the table holds for their pair."""
        entries = [(p[0], p[2], AC.right(answer)) for p, answer in AC.observed(ev, {})]
        wanted = self.ask(lambda conn: {(row[0], row[1]) for row in conn.execute(
            "SELECT json_extract(e.value, '$[0]'), json_extract(e.value, '$[1]') FROM json_each(?) e "
            "LEFT JOIN p_access p ON p.account = json_extract(e.value, '$[0]') "
            "AND p.host = json_extract(e.value, '$[1]') AND p.realm = ? AND p.service = ? AND p.cred = ? "
            "WHERE COALESCE(p.confirmed, 0) < json_extract(e.value, '$[2]')",
            (json.dumps(entries), ev.realm, ev.service, ev.cred))})
        return {answer: kept for answer, hosts in ev.answers.items()
                if (kept := {host: names for host, accounts in hosts.items()
                             if (names := [a for a in accounts if (a, host) in wanted])})}

    def refusals(self, realm: str, since: str = "") -> list[dict[str, Any]]:
        columns = ("seq", "realm", "account", "host", "service", "cred", "ts", "n")
        return self.ask(lambda conn: [dict(zip(columns, row, strict=True)) for row in conn.execute(
            "SELECT * FROM p_access_failures WHERE realm = ? AND ts >= ? ORDER BY seq, host, account",
            (realm, since))])

    def refused_realms(self) -> set[str]:
        """The realms a refused login is recorded of."""
        return self.ask(lambda conn: {realm for realm, in conn.execute("SELECT DISTINCT realm FROM p_access_failures")})

    def rows(self, hosts: Collection[str] | None = None, cred: str | None = None) -> list[dict[str, Any]]:
        """The pairs, newest answer first, only those of `hosts` and of `cred` when given."""
        asked = {"host IN (SELECT value FROM json_each(?))": None if hosts is None else json.dumps(sorted(hosts)),
                 "cred = ?": cred}
        given = {clause: value for clause, value in asked.items() if value is not None}
        return self.ask(lambda conn: [dict(zip(AC.COLUMNS, r, strict=True)) for r in conn.execute(
            f"SELECT {', '.join(AC.COLUMNS)} FROM p_access WHERE {' AND '.join(given) or 'TRUE'} "
            "ORDER BY last_seq DESC, host, service, account, realm, cred", list(given.values()))])

    def held(self, realms: Collection[str]) -> list[dict[str, Any]]:
        """The pairs of `realms` that ever gave a right, the first recorded first."""
        return self.ask(lambda conn: [dict(zip(AC.COLUMNS, r, strict=True)) for r in conn.execute(
            f"SELECT {', '.join(AC.COLUMNS)} FROM p_access WHERE confirmed > 0 "
            "AND realm IN (SELECT value FROM json_each(?)) ORDER BY first_seq, account, host, service, cred",
            (json.dumps(sorted(realms)),))])


def _access_rows(conn: sqlite3.Connection) -> PR.Rows:
    held: dict[str, dict] = {}                  # credential -> the snapshot of it alone, as its records so far leave it
    first: dict[tuple, tuple] = {}
    newest: dict[tuple, tuple] = {}
    counts: Counter[tuple] = Counter()
    confirmed: dict[tuple, int] = {}
    failures, jobs = [], set()
    for e in db.events(conn, kinds=AC.KINDS):
        ev = M.parse_recorded(e)
        st = held.setdefault(ev.cred, {"cred_approvals": [], "last_seq": 0})
        if isinstance(ev, M.LoginSeen):
            if ev.job:
                jobs.add((ev.job, ev.part))
        else:
            FOLD[ev.kind](st, {}, ev, e["ts"])
        historical = isinstance(ev, M.LoginSeen) and ev.basis == "database"
        for pair, answer in AC.observed(ev, next(iter(st["cred_approvals"]), {})):
            if historical:
                first.setdefault(pair, (e["seq"], ""))
                if pair not in newest or not counts[pair] and AC.right(answer) > confirmed[pair]:
                    newest[pair] = (answer, e["seq"], "")
            else:
                if answer == "refused":
                    account, realm, host, service, cred = pair
                    failures.append((e["seq"], realm, account, host, service, cred, e["ts"], 1))
                if not counts[pair]:
                    first[pair] = (e["seq"], e["ts"])
                newest[pair] = (answer, e["seq"], e["ts"])
                counts[pair] += 1
            confirmed[pair] = max(confirmed.get(pair, 0), AC.right(answer))
    return {"p_access": [(*pair, answer, counts[pair], *first[pair], seq, ts, confirmed[pair])
                         for pair, (answer, seq, ts) in newest.items()],
            "p_access_failures": failures, "p_access_jobs": sorted(jobs)}


def _access_update(conn: sqlite3.Connection, d: PR.Delta) -> None:
    pairs = AC.observed(d.ev, d.after.get("cred_approvals", {}).get(d.ev.cred, {}))
    if isinstance(d.ev, M.LoginSeen) and d.ev.basis == "database":
        conn.executemany("INSERT INTO p_access VALUES (?, ?, ?, ?, ?, ?, 0, ?, '', ?, '', ?) "
                         "ON CONFLICT(cred, host, service, account, realm) DO UPDATE SET "
                         "answer = CASE WHEN count = 0 AND confirmed < excluded.confirmed THEN excluded.answer ELSE answer END, "
                         "last_seq = CASE WHEN count = 0 AND confirmed < excluded.confirmed THEN excluded.last_seq ELSE last_seq END, "
                         "confirmed = MAX(confirmed, excluded.confirmed)",
                         [(*pair, answer, d.seq, d.seq, AC.right(answer)) for pair, answer in pairs])
        return
    if isinstance(d.ev, M.LoginSeen) and d.ev.job:
        conn.execute("INSERT INTO p_access_jobs VALUES (?, ?)", (d.ev.job, d.ev.part))
    conn.executemany("INSERT INTO p_access_failures VALUES (?, ?, ?, ?, ?, ?, ?, 1)",
                     [(d.seq, pair[1], pair[0], *pair[2:], d.ts) for pair, answer in pairs if answer == "refused"])
    conn.executemany("INSERT INTO p_access VALUES (?, ?, ?, ?, ?, ?, 1, ?, ?, ?, ?, ?) "
                     "ON CONFLICT(cred, host, service, account, realm) DO UPDATE SET answer = excluded.answer, "
                     "first_seq = CASE WHEN count = 0 THEN excluded.first_seq ELSE first_seq END, "
                     "first_ts = CASE WHEN count = 0 THEN excluded.first_ts ELSE first_ts END, "
                     "count = count + 1, last_seq = excluded.last_seq, last_ts = excluded.last_ts, "
                     "confirmed = MAX(confirmed, excluded.confirmed)",
                     [(*pair, answer, d.seq, d.ts, d.seq, d.ts, AC.right(answer))
                      for pair, answer in pairs])


# a change to `access.observed` changes the rows a ledger's events give, and bumps `version`
PR.table(AC.ACCESS, reads=("cred_approvals",), kinds=AC.KINDS, version=6,
         ddl=(("CREATE TABLE IF NOT EXISTS p_access(account TEXT NOT NULL, realm TEXT NOT NULL, host TEXT NOT NULL, "
              "service TEXT NOT NULL, cred TEXT NOT NULL, answer TEXT NOT NULL, count INTEGER NOT NULL, "
              "first_seq INTEGER NOT NULL, first_ts TEXT NOT NULL, last_seq INTEGER NOT NULL, last_ts TEXT NOT NULL, "
              "confirmed INTEGER NOT NULL, "
              "PRIMARY KEY(cred, host, service, account, realm)) WITHOUT ROWID"),
              "CREATE INDEX IF NOT EXISTS p_access_host ON p_access(host)",
              ("CREATE TABLE IF NOT EXISTS p_access_failures(seq INTEGER NOT NULL, realm TEXT NOT NULL, "
               "account TEXT NOT NULL, host TEXT NOT NULL, service TEXT NOT NULL, cred TEXT NOT NULL, "
               "ts TEXT NOT NULL, n INTEGER NOT NULL, PRIMARY KEY(seq, realm, account, host, service, cred)) WITHOUT ROWID"),
              "CREATE INDEX IF NOT EXISTS p_access_failures_time ON p_access_failures(realm, ts)",
              "CREATE TABLE IF NOT EXISTS p_access_jobs(job TEXT NOT NULL, part INTEGER NOT NULL, PRIMARY KEY(job, part)) WITHOUT ROWID"),
         tables=(("p_access", "cred, host, service, account, realm"),
                 ("p_access_failures", "seq, realm, account, host, service, cred"), ("p_access_jobs", "job, part")),
         rows=_access_rows, update=_access_update, view=Access)


worker_kind("login.seen", target=None, helpers=("scout", "screen"))


@admit_projected("login.seen", AC.ACCESS)
def _login_admit(st, mp, ev: M.LoginSeen, projected: Projected) -> M.LoginSeen | None:
    access = projected(AC.ACCESS)
    if ev.job and access.seen(ev.job, ev.part):
        raise Refused("this job's login observation was recorded already")
    if ev.basis == "database":
        if not (answers := access.new_relations(ev)):
            raise Refused("these database relations are recorded already")
        return ev.model_copy(update={"answers": answers})
    return None


@fold("login.seen")
def _login_seen(st, mp, ev: M.LoginSeen, ts: str) -> str:
    counts = {answer: sum(map(len, hosts.values())) for answer, hosts in ev.answers.items()}
    return f"{ev.service} in {ev.realm}: " + ", ".join(f"{n} {answer}" for answer, n in counts.items())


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
