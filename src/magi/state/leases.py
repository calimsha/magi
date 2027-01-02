"""Which credentials name a row, which test accounts are in use, how rows share each one and who holds it.
docs/architecture/tracks.md (Test accounts) tells the rules.

A credential's row of `cred_approvals` holds what is known of it, its row of `accounts` (`acct`) what is allowed.
References with one username are one account, and its state and holder are read alike from each of them. The lease of an
exclusive account is its use; that of a single-session account is only the login turn, and every row uses the sessions
recorded from it.

A reader that takes `ix` finds its candidates through the lease index and decides over them as it does without it. The
index holds references and positions, so it answers only for the snapshot of its own head."""
from __future__ import annotations

from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from types import MappingProxyType
from typing import TYPE_CHECKING, Literal, NamedTuple, get_args

from . import gates as GT
from . import lifecycle as LC
from . import listeners as L
from . import models as M
from . import supports as SU
from . import tracks as TR
from .frozen import freeze
from .rows import find, names_of
from .secret_gate import shown_cred
from .tracks import host_of, hostkey

if TYPE_CHECKING:
    from .fold.projection import Delta

PROVIDED_FOUND_ON = "provided"     # the `found_on` of a credential the client supplied
PER_ROW = 2      # the exclusive accounts one row may lease at once: an access-control test needs a second identity
# the credential types that can be a test account; every row may use one of another type once its use is approved
ACCOUNT_TYPES = frozenset({"password", "hash"})
SHARED, SINGLE, EXCLUSIVE = get_args(M.Sharing)        # least restrictive first
_RANK = {s: i for i, s in enumerate(get_args(M.Sharing))}
INDEX = "lease_index"                  # the projection of the lease index
_RELATIONS = ("suspected_on", "on_host", "identity", "leased", "sessions")

Creds = Mapping[str, None]             # credential references, as keys


@dataclass(frozen=True)
class Index:
    """The lease index of one head, frozen: its relations hold credentials by a key."""
    order: Mapping[str, int]                        # credential -> its position in `cred_approvals`
    suspected_on: Mapping[str, Creds]               # by each target it is suspected on
    on_host: Mapping[str, Creds]                    # by each own name of a target the credential names
    identity: Mapping[str, Creds]                   # by `_identity`
    leased: Mapping[str, Creds]                     # by the row that leases it
    sessions: Mapping[str, Creds]                   # by the credential its `session_of` names


def _named(c: Mapping) -> list[str]:
    return [t for t in (*(c.get("valid_on") or ()), *(c.get("suspected_on") or ()), c.get("found_on")) if t]


def _keys(c: Mapping) -> dict[str, set[str]]:
    """Relation -> the keys that hold credential row `c`, but for `leased`."""
    return {"suspected_on": set(c.get("suspected_on") or ()),
            "on_host": {n for t in _named(c) for n in names_of(t)},
            "identity": {_identity(c)},
            "sessions": {c["session_of"]} if c.get("session_of") else set()}


def _leased_keys(a: Mapping) -> dict[str, set[str]]:
    return {"leased": {a["lease"]} if a.get("lease") else set()}


def _relations(ix: Index) -> dict[str, Mapping[str, Creds]]:
    return {"suspected_on": ix.suspected_on, "on_host": ix.on_host, "identity": ix.identity, "leased": ix.leased,
            "sessions": ix.sessions}


def _made(order: Mapping[str, int], rel: Mapping[str, Mapping[str, Creds]]) -> Index:
    return Index(freeze(order), freeze(rel["suspected_on"]), freeze(rel["on_host"]),
                 freeze(rel["identity"]), freeze(rel["leased"]), freeze(rel["sessions"]))


def index(st: Mapping) -> Index:
    """The lease index of snapshot `st`, built anew: what `advanced` must equal."""
    order: dict[str, int] = {}
    rel: dict[str, dict[str, dict[str, None]]] = {r: {} for r in _RELATIONS}
    for i, c in enumerate(st["cred_approvals"]):
        order[c["cred"]] = i
        for r, keys in _keys(c).items():
            for k in keys:
                rel[r].setdefault(k, {})[c["cred"]] = None
    for a in st["accounts"]:
        for k in _leased_keys(a)["leased"]:
            rel["leased"].setdefault(k, {})[a["cred"]] = None
    return _made(order, rel)


def advanced(ix: Index, delta: Delta) -> Index:
    """`ix` advanced over one event, sharing every dict the event does not change. A new credential goes last, since a
    fold only adds credentials and removes none."""
    after = delta.after.get("cred_approvals", {})
    rel = _relations(ix)
    changed: dict[str, dict[str, Creds]] = {}
    for section, keys_of in (("cred_approvals", _keys), ("accounts", _leased_keys)):
        was_rows, now_rows = delta.before.get(section, {}), delta.after.get(section, {})
        for cred in dict.fromkeys([*was_rows, *now_rows]):
            was = keys_of(was_rows[cred]) if cred in was_rows else {}
            now = keys_of(now_rows[cred]) if cred in now_rows else {}
            for r in dict.fromkeys([*was, *now]):
                old, new = was.get(r, set()), now.get(r, set())
                for k in old - new:
                    _moved(rel, changed, r, k, cred, held=False)
                for k in new - old:
                    _moved(rel, changed, r, k, cred, held=True)
    added = [cred for cred in after if cred not in ix.order]
    if not added and not changed:
        return ix
    order = {**ix.order, **{cred: len(ix.order) + i for i, cred in enumerate(added)}} if added else ix.order
    return _made(order, {**rel, **changed})


def _moved(rel: Mapping[str, Mapping[str, Creds]], changed: dict[str, dict[str, Creds]], r: str, k: str, cred: str, *,
           held: bool) -> None:
    """Puts `cred` into key `k` of relation `r`, or takes it out, in the copy of `r` that `changed` holds."""
    m = changed.get(r)
    if m is None:
        m = changed[r] = dict(rel[r])
    creds = dict(m.get(k, {}))
    if held:
        creds[cred] = None
    else:
        creds.pop(cred, None)
    if creds:
        m[k] = creds
    else:
        m.pop(k, None)


def _of(st: Mapping, ix: Index, refs: Iterable[str]) -> list[dict]:
    """The rows of the credentials `refs`, each once, in ledger order."""
    rows, at = st["cred_approvals"], ix.order
    return [rows[i] for i in sorted({at[r] for r in refs})]


def _find(st: Mapping, ref: str, ix: Index | None) -> dict | None:
    if ix is None:
        return find(st["cred_approvals"], "cred", ref)
    i = ix.order.get(ref)
    return None if i is None else st["cred_approvals"][i]


def creds_on(st: Mapping, si: str, *, ix: Index | None = None) -> list[dict]:
    """The credentials suspected to work on row `si`, in ledger order."""
    keys = names_of(si)
    every = st["cred_approvals"] if ix is None else _of(st, ix, (c for n in keys for c in ix.suspected_on.get(n, ())))
    return [c for c in every if keys.intersection(c.get("suspected_on") or ())]


_NONE: Mapping = freeze({})


def acct(st: Mapping, cred: Mapping) -> Mapping:
    """The row of `accounts` for credential row `cred`, empty while it has none."""
    return find(st["accounts"], "cred", cred["cred"]) or _NONE


def status(st: Mapping, cred: Mapping) -> str:
    """The use approval of `cred`: approved, denied, or pending while none is recorded."""
    return acct(st, cred).get("status") or "pending"


class _Statuses(dict[str, str]):
    """Use approvals by reference. One with none reads pending and is not stored."""

    def __missing__(self, ref: str) -> str:
        return "pending"


def statuses(st: Mapping) -> Mapping[str, str]:
    """`status` by reference for a reader of every credential, in one pass."""
    return _Statuses((a["cred"], a["status"]) for a in st["accounts"] if a.get("status"))


def suspected(st: Mapping, cred: Mapping) -> bool:
    """Whether `cred` is a provided credential that the login check has not logged in, or not yet. No gate decides it: a
    later check does, and its use is refused until then."""
    return cred.get("found_on") == PROVIDED_FOUND_ON and status(st, cred) == "pending"


def account_row(cred: Mapping) -> bool:
    """Whether `cred` is a password or hash that the operator provided or a worker recorded as a test account, approved
    or not."""
    return cred.get("type") in ACCOUNT_TYPES and (cred.get("found_on") == PROVIDED_FOUND_ON
                                                  or bool(cred.get("test_account")))


def account(st: Mapping, cred: Mapping) -> bool:
    """Whether `cred` is a test account in use: an `account_row` whose use is approved and, if a worker created it,
    whose `account` gate is too. A captured credential never is one."""
    if not account_row(cred) or (a := acct(st, cred)).get("status") != "approved":
        return False
    return cred.get("found_on") == PROVIDED_FOUND_ON or a.get("account") == "approved"


def account_denied(st: Mapping, cred: Mapping) -> bool:
    """Whether `cred` is a worker's test account whose `account` gate was denied, by the operator or by the policy."""
    return bool(cred.get("test_account")) and acct(st, cred).get("account") == "denied"


def denied(st: Mapping, cred: Mapping) -> bool:
    """Whether `cred` itself is denied, by the operator or as an account: no row uses it, and no gate opens for its use,
    until the operator allows it again. `revoked_source` reads a denial of what it derives from."""
    return status(st, cred) == "denied" or account_denied(st, cred)


def sharing(st: Mapping, cred: Mapping) -> str:
    """How rows share `cred` by its own row alone: exclusive when nothing was recorded."""
    return acct(st, cred).get("sharing") or EXCLUSIVE


def _identity(cred: Mapping) -> str:
    """The account a credential names: its username in one case, else its own reference."""
    return (cred.get("username") or "").strip().casefold() or cred["cred"]


def _same_identity(st: Mapping, cred: Mapping, ix: Index | None) -> list[dict]:
    """The candidates for `cred`'s identity: every credential, or those the index holds under it."""
    return st["cred_approvals"] if ix is None else _of(st, ix, ix.identity.get(_identity(cred), ()))


def _rows(st: Mapping, cred: Mapping, ix: Index | None = None) -> list[Mapping]:
    """`cred`, then the accounts in use of its identity under another reference, on any host."""
    who = _identity(cred)
    return [cred, *(c for c in _same_identity(st, cred, ix)
                    if c["cred"] != cred["cred"] and account(st, c) and _identity(c) == who)]


def _identity_rows(st: Mapping, cred: Mapping, ix: Index | None = None) -> list[Mapping]:
    """The account rows of `cred`'s identity, approved or not, `cred` first when it is one."""
    who = _identity(cred)
    return [c for c in [cred, *(x for x in _same_identity(st, cred, ix) if x["cred"] != cred["cred"]
                                and _identity(x) == who)]
            if account_row(c)]


def recorded_as(st: Mapping, row: Mapping, *, ix: Index | None = None) -> Mapping | None:
    """Another account row, approved or not, of the identity of account row `row`, which may still be unrecorded."""
    return next(iter(_identity_rows(st, row, ix)[1:]), None) if account_row(row) else None


def same_account(st: Mapping, ref: str, other: str, *, ix: Index | None = None) -> bool:
    """Whether `ref` and `other` are one account: the same reference, or two account rows of one identity."""
    if ref == other:
        return True
    a = _find(st, ref, ix)
    return a is not None and other in {c["cred"] for c in _identity_rows(st, a, ix)}


def owner(st: Mapping, cred: Mapping, *, ix: Index | None = None) -> str | None:
    """The row that created `cred`'s account, while the account is that row's own: it created every reference of it and
    gave none to the other rows."""
    # an account row records no `sharing` while it is its creating row's own
    owners = {None if acct(st, c).get("sharing") else c.get("owner") for c in _identity_rows(st, cred, ix)}
    return next(iter(owners)) if len(owners) == 1 and None not in owners else None


def state(st: Mapping, cred: Mapping, *, ix: Index | None = None) -> str:
    """How rows share `cred`'s account: exclusive while it is a row's own, else by the most restrictive `sharing` of its
    references."""
    if owner(st, cred, ix=ix):
        return EXCLUSIVE
    return max((sharing(st, c) for c in _rows(st, cred, ix)), key=_RANK.__getitem__)


def _on_host(cred: Mapping, host: str) -> bool:
    return any(host in names_of(t) for t in _named(cred))


def accounts(st: Mapping, si: str, *, ix: Index | None = None) -> list[dict]:
    """The test accounts in use on the host of `si`, which may have no row yet, in ledger order."""
    host = hostkey(si)
    every = st["cred_approvals"] if ix is None else _of(st, ix, ix.on_host.get(host, ()))
    return [c for c in every if account(st, c) and _on_host(c, host)]


def pool(st: Mapping, si: str, *, ix: Index | None = None) -> list[dict]:
    """The accounts on the host of `si` that a row leases for its use: exclusive, and no row's own."""
    return [c for c in accounts(st, si, ix=ix) if owner(st, c, ix=ix) is None and state(st, c, ix=ix) == EXCLUSIVE]


def holder(st: Mapping, cred: Mapping, *, ix: Index | None = None) -> str | None:
    """The row that holds `cred`'s account: its `owner`, else the one that leases it, on a single-session account for
    the login turn."""
    return owner(st, cred, ix=ix) or next((h for c in _rows(st, cred, ix) if (h := acct(st, c).get("lease"))), None)


def lease_row(st: Mapping, cred: Mapping, *, ix: Index | None = None) -> Mapping | None:
    """The reference of `cred`'s account whose row carries the lease."""
    return next((c for c in _rows(st, cred, ix) if acct(st, c).get("lease")), None)


def draining(st: Mapping, cred: Mapping, *, ix: Index | None = None) -> list[str]:
    """The rows that `cred`'s account, made exclusive, still waits for before anyone may lease it."""
    return list(dict.fromkeys(si for c in _rows(st, cred, ix) for si in acct(st, c).get("drain") or ()))


def drained_by(st: Mapping, si: str) -> list[dict]:
    return [a for a in st["accounts"] if si in (a.get("drain") or ())]


def drain_ended(st: Mapping) -> list[str]:
    """The rows on a drain whose handler session has ended. A job of theirs may still run, which only the coordinator
    can tell and which keeps them on it."""
    listed = dict.fromkeys(si for a in st["accounts"] for si in a.get("drain") or ())
    return [si for si in listed if not TR.session_runs(st, si)]


def live_on(st: Mapping, cred: Mapping, *, ix: Index | None = None) -> list[str]:
    """The rows that `cred`'s account has to wait for when it is made exclusive: the live rows on its hosts that had a
    session, ended ones too, since a job of theirs may still run."""
    rows = _rows(st, cred, ix)
    return [h["scope_item"] for h in st["handlers"] if TR.row_kind(st, h["scope_item"]) == TR.LIVE
            and any(_on_host(c, TR.handler_host(st, h["scope_item"])) for c in rows)]


def free(st: Mapping, si: str, *, ix: Index | None = None) -> list[dict]:
    """The accounts of `pool` that no row holds and no drain keeps back."""
    return [c for c in pool(st, si, ix=ix) if holder(st, c, ix=ix) is None and not draining(st, c, ix=ix)]


def free_each(st: Mapping, si: str, *, ix: Index | None = None) -> list[dict]:
    """`free`, with an account recorded under two references once."""
    return list({_identity(c): c for c in free(st, si, ix=ix)}.values())


def _leasing(st: Mapping, si: str, shared: M.Sharing, ix: Index | None) -> list[dict]:
    """The accounts in use of state `shared` that `si` leases. One denied since is left out, though its lease stays
    until the session ends."""
    every = st["cred_approvals"] if ix is None else _of(st, ix, ix.leased.get(si, ()))
    return [c for c in every if acct(st, c).get("lease") == si and account(st, c) and state(st, c, ix=ix) == shared]


def held(st: Mapping, si: str, *, ix: Index | None = None) -> list[dict]:
    """The exclusive accounts that `si` leases, in ledger order."""
    return _leasing(st, si, EXCLUSIVE, ix)


def owned(st: Mapping, si: str, *, ix: Index | None = None) -> list[dict]:
    """The test accounts in use that are `si`'s own, in ledger order."""
    return [c for c in st["cred_approvals"] if account(st, c) and owner(st, c, ix=ix) == si]


def holders(st: Mapping, *, ix: Index | None = None) -> dict[str, list[str]]:
    """Row -> the credentials it leases, login turns too: what the end of its session gives back."""
    out: dict[str, list[str]] = {}
    every = st["cred_approvals"] if ix is None else _of(st, ix, (c for creds in ix.leased.values() for c in creds))
    for c in every:
        if lease := acct(st, c).get("lease"):
            out.setdefault(lease, []).append(c["cred"])
    return out


def others(st: Mapping, si: str, *, ix: Index | None = None) -> list[dict]:
    """The accounts of `pool` that `si` may wait for: another row's, or kept back by a drain."""
    return [c for c in pool(st, si, ix=ix)
            if (who := holder(st, c, ix=ix)) not in (None, si) or (who is None and draining(st, c, ix=ix))]


def account_of(st: Mapping, ref: str, *, ix: Index | None = None) -> dict | None:
    """The account that credential `ref` is, or that it is a session of; None for any other credential."""
    c = _find(st, ref, ix)
    if c is None:
        return None
    if account_row(c):
        return c
    return _find(st, c["session_of"], ix) if c.get("session_of") else None


def sessions(st: Mapping, cred: Mapping, *, ix: Index | None = None) -> list[dict]:
    """The recorded sessions of `cred`'s account that are not retired, in ledger order."""
    refs = {c["cred"] for c in _rows(st, cred, ix)}
    every = st["cred_approvals"] if ix is None else _of(st, ix, (s for r in refs for s in ix.sessions.get(r, ())))
    return [c for c in every if c.get("session_of") in refs and not acct(st, c).get("retired")]


class Closed(NamedTuple):
    """Why a row may not use a credential, with the account it belongs to and that account's holder."""
    why: Literal["retired", "turn", "held", "unheld", "drain", "owned"]
    account: dict
    holder: str | None


def closed(st: Mapping, si: str | None, cred: Mapping, *, ix: Index | None = None) -> Closed | None:
    """Why row `si` (None: a session with no row) may not use `cred`. None when it may, or when `cred` belongs to no
    account in use: the credential guard alone then decides."""
    a = account_of(st, cred["cred"], ix=ix)
    # a reference that is not in use stands for the one of its identity that is
    if a is not None and not account(st, a):
        a = _find(st, used[1]["cred"], ix) if len(used := _rows(st, a, ix)) > 1 else None
    if a is None:
        return None
    who = holder(st, a, ix=ix)
    if acct(st, cred).get("retired"):
        return Closed("retired", a, who)
    s = state(st, a, ix=ix)
    if s == SHARED or (s == SINGLE and cred["cred"] != a["cred"]):
        return None
    if si is not None and who == si:
        return None
    if s == SINGLE:
        return Closed("turn", a, who)
    if owner(st, a, ix=ix):
        return Closed("owned", a, who)
    if draining(st, a, ix=ix):
        return Closed("drain", a, who)
    return Closed("held" if who is not None else "unheld", a, who)


def renews(st: Mapping, si: str | None, ref: str) -> bool:
    """Whether a new record of the retired session `ref` by row `si` revives it: only if `si` may use its account."""
    c, a = _find(st, ref, None), account_of(st, ref)
    return c is not None and a is not None and bool(acct(st, c).get("retired")) and closed(st, si, a) is None


def exclusive_refusal(st: Mapping, si: str, ref: object, *, ix: Index | None = None) -> str | None:
    """Why row `si` may not ask that account `ref` be made exclusive (an `account-exclusive` gate)."""
    c = _find(st, ref, ix) if isinstance(ref, str) and ref else None
    if c is None:
        return "an account-exclusive gate names the account it marks by its reference (cred): it names no recorded one"
    shown = shown_cred(c)[0]
    if not any(x["cred"] == c["cred"] for x in accounts(st, si, ix=ix)):
        return f"{shown} is no test account in use on {host_of(si)}: a row marks an account of its own host only"
    if (who := owner(st, c, ix=ix)) not in (None, si):
        return f"{shown} is {who}'s own test account: it is that row's alone already"
    if state(st, c, ix=ix) == EXCLUSIVE:
        return f"{shown} is an exclusive account already: one row uses it at a time"
    return None


class Wait(NamedTuple):
    """What a row waits for: exclusive accounts or a recorded session of a single-session account of its host, the
    decision of another row's gate, ports of the pod that another row holds, or the support it is worked through."""
    kind: M.WaitFor
    accounts: int = 0                                       # how many it needs at once: those it held and one more
    # what that gate asks about (`gate_ask.shared`), or under `port` the ports and under `support` the support
    on: Mapping[str, list[str]] = MappingProxyType({})

    @property
    def ports(self) -> list[int]:
        return [int(p) for p in self.on.get("port", ())]


def waiting(h: Mapping) -> Wait | None:
    """What the last hand-back of handler row `h` waits for."""
    if n := h.get("waiting_accounts"):
        return Wait("account", int(n))
    if on := h.get("waiting_on"):
        return Wait("port" if "port" in on else "support" if "support" in on else "decision", on=on)
    return Wait("session") if h.get("waiting_session") else None


def waits(st: Mapping) -> dict[str, Wait]:
    """Row -> what its last hand-back waits for, met or not. A held or a finished row waits for nothing."""
    open_rows = {r["scope_item"] for r in st["coverage"] if LC.takes_work(st, r)}
    return {h["scope_item"]: w for h in st["handlers"]
            if h["scope_item"] in open_rows and (w := waiting(h)) is not None}


def single(st: Mapping, si: str | None, *, ix: Index | None = None) -> list[dict]:
    """The single-session accounts in use on the host of row `si`, in ledger order."""
    return [c for c in accounts(st, si, ix=ix) if state(st, c, ix=ix) == SINGLE] if si else []


def turn_open(st: Mapping, si: str | None, *, ix: Index | None = None) -> dict | None:
    """The first single-session account of row `si`'s host whose login turn is free or `si`'s own. While there is one,
    the row has no session to wait for: it can log in."""
    return next((c for c in single(st, si, ix=ix) if holder(st, c, ix=ix) in (None, si)), None)


def open_turn(st: Mapping, si: str | None, *, ix: Index | None = None) -> str | None:
    """What row `si` is told to do instead of waiting for a session, None when it has to wait (`turn_open`)."""
    if (c := turn_open(st, si, ix=ix)) is None:
        return None
    ref = shown_cred(c)[0]
    return (f"the login turn of {ref} is free: take it with lease_account(cred={ref!r}) and log in"
            if holder(st, c, ix=ix) is None else f"you hold the login turn of {ref}: log in and record the session")


def _refs(creds: Iterable[Mapping]) -> str:
    return ", ".join(shown_cred(c)[0] for c in creds)


def lease_refusal(st: Mapping, si: str, ref: str, *, ix: Index | None = None) -> str | None:
    """Why row `si` may not lease `ref`, in words that tell its handler what to do instead; None when it may."""
    a = next((c for c in accounts(st, si, ix=ix) if c["cred"] == ref), None)
    if a is None:
        return ("cred names no test account of your host that you can lease (your brief names them) — hand back "
                "`blocked_on` the account")
    shown, own, kind, who = shown_cred(a)[0], owner(st, a, ix=ix), state(st, a, ix=ix), holder(st, a, ix=ix)
    if own == si:
        return f"{shown} is your own test account: use it, no lease"
    if own is not None:
        return f"{shown} is {own}'s own test account until that row releases it — hand back `blocked_on` an account"
    if kind == SHARED:
        return f"{shown} is a shared account: log in with it yourself, once, and keep your session; nothing is leased"
    if kind == SINGLE:
        if who is None:
            return None
        if who == si:
            return f"you hold the login turn of {shown}: log in and record the session"
        return (f"{who} holds the login turn of {shown} and is logging in: use the recorded session; if it is dead, "
                + (open_turn(st, si, ix=ix) or "hand back with waiting_for=\"session\" and neither `blocked_on` nor a "
                   "coverage verdict"))
    if len(mine := held(st, si, ix=ix)) >= PER_ROW:
        return (f"you hold {len(mine)} test account(s) ({_refs(mine)}), the limit for a row: "
                "work with those, or hand back `blocked_on` another account")
    if who == si:
        return f"you hold {shown} already: use it"
    rows = draining(st, a, ix=ix)
    if who is None and not rows:
        return None
    spare = free(st, si, ix=ix)
    if rows:
        said = (f"{shown} was marked exclusive and is leased once the sessions that ran on its host then have ended "
                f"({', '.join(rows)})")
        return (f"{said}: lease a free one instead ({_refs(spare)})" if spare else
                f"{said} — hand back with waiting_for=\"account\" and neither `blocked_on` nor a coverage verdict: your "
                "stage starts with it leased once they have")
    if spare:
        return f"{shown} is leased to {who}: lease a free one instead ({_refs(spare)})"
    taken = "; ".join(f"{shown_cred(c)[0]} marked exclusive, free once {', '.join(d)} have ended"
                      if (d := draining(st, c, ix=ix)) else f"{shown_cred(c)[0]} to {holder(st, c, ix=ix)}"
                      for c in others(st, si, ix=ix))
    return (f"no free test account of this host: every one is another row's ({taken}) — hand back with "
            "`waiting_for=\"account\"` and neither `blocked_on` nor a coverage verdict: your row waits without the "
            "operator and its stage (`next_objective`, omitted: this one again) starts with an account leased to you "
            "once one is free")


def needed(st: Mapping, si: str, wait: Wait, *, ix: Index | None = None) -> int:
    """How many exclusive accounts end row `si`'s wait: those it asked for, but no more than its host has in use, so
    that no row waits for an account denied since."""
    return min(wait.accounts, len({_identity(c) for c in pool(st, si, ix=ix)}))


def unmet(st: Mapping, si: str, wait: Wait, *, ix: Index | None = None) -> bool:
    """Whether what row `si` waits for (`wait`) is still missing. Of a path that is down `supports` tells (`_kept_by`)."""
    if wait.kind == "decision":
        from . import gate_ask as GA  # gate_ask imports this module
        return bool(GA.others(st, si, wait.on))
    if wait.kind == "port":
        return bool(L.taken(st, si, wait.ports))
    if wait.kind == "session":
        return bool(single(st, si, ix=ix)) and turn_open(st, si, ix=ix) is None
    return len(free_each(st, si, ix=ix)) + len(held(st, si, ix=ix)) < needed(st, si, wait, ix=ix)


def _kept_by(st: Mapping, si: str, wait: Wait | None, kept_back: Mapping[str, str], *, ix: Index | None = None) -> Wait | None:
    """What keeps row `si` from starting: `wait`, its last hand-back's, while it is unmet, else the support that is down
    under it, or whose repair it owes, whatever the row handed back."""
    if wait is not None and wait.kind != "support" and unmet(st, si, wait, ix=ix):
        return wait
    return None if (su := kept_back.get(si)) is None else Wait("support", on={"support": [su]})


def start_wait(st: Mapping, si: str, kept_back: Mapping[str, str], waiting: Mapping[str, Wait] | None = None, *,
               ix: Index | None = None) -> str | None:
    """What keeps row `si` from starting, None when it waits for nothing. `kept_back` is `supports.kept_back`, `waiting`
    `waits(st)`, for a caller that asks of many rows."""
    w = _kept_by(st, si, (waits(st) if waiting is None else waiting).get(si), kept_back, ix=ix)
    return None if w is None else waiting_text(w)


def _standing(st: Mapping, si: str, waiting: Mapping[str, Wait]) -> str:
    """What row `si`, the holder of an account or a port another row waits for, is doing."""
    row = find(st["coverage"], "scope_item", si) or {}
    if TR.session_runs(st, si):
        return "its session runs"
    if LC.row_held(st, row):
        return "held for the operator"
    if si in waiting:
        return "waits itself"
    if GT.holding(st, si):
        return "parked on a gate"
    return "no session"


def waiting_text(wait: Wait) -> str:
    if wait.kind == "decision":
        return "waits for a decision another row asked for"
    if wait.kind == "port":
        return f"waits for port {', '.join(map(str, wait.ports))} of the pod"
    if wait.kind == "support":
        return f"waits for {', '.join(wait.on['support'])}"
    if wait.kind == "session":
        return "waits for the recorded session of a single-session account of its host"
    return f"waits for {wait.accounts} test account{'' if wait.accounts == 1 else 's'} of its host"


def standing_waits(st: Mapping, kept_back: Mapping[str, str], *, ix: Index | None = None) -> dict[str, Wait]:
    """Row -> what it waits for, of the rows with no session at work that a wait keeps from starting."""
    of, active = waits(st), set(TR.active(st))
    return {si: w for r in st["coverage"] if (si := r["scope_item"]) not in active and LC.takes_work(st, r)
            and (w := _kept_by(st, si, of.get(si), kept_back, ix=ix)) is not None}


def wait_line(st: Mapping, si: str, wait: Wait, *, ix: Index | None = None) -> str:
    """One line for the operator on row `si`, which waits: since when, and for which gates, or who holds the accounts or
    the ports and what those rows are doing, or which support is down and who answers for it."""
    h = find(st["handlers"], "scope_item", si) or {}
    waiting = waits(st)
    if wait.kind == "support":
        return f"{si} {waiting_text(wait)}: " + "; ".join(
            SU.lost_words(s) + (f" ({_standing(st, by, waiting)})" if (by := s.get("by")) else "")
            for s in SU.standing(st) if s["id"] in wait.on["support"])
    since = f" since {h.get('last_handback_ts') or '?'}"
    if wait.kind == "decision":
        from . import gate_ask as GA  # gate_ask imports this module
        return (f"{si} {waiting_text(wait)}{since}: "
                + "; ".join(f"the {g['kind']} gate on {g['handler']}" for g, _ in GA.others(st, si, wait.on)))
    if wait.kind == "port":
        return (f"{si} {waiting_text(wait)}{since}: "
                + "; ".join(f"{who} holds {p} ({_standing(st, who, waiting)})"
                            for p, who in L.taken(st, si, wait.ports).items()))
    session = wait.kind == "session"
    mine = [c for c in accounts(st, si, ix=ix) if state(st, c, ix=ix) == SINGLE] if session else pool(st, si, ix=ix)
    taken = []
    for c in mine:
        ref = shown_cred(c)[0]
        if rows := draining(st, c, ix=ix):
            taken.append(f"{ref} marked exclusive, waits for the sessions and jobs of {', '.join(rows)} to end")
        elif (who := holder(st, c, ix=ix)) not in (None, si):
            taken.append(f"{ref} {'login turn held by' if session else 'leased to'} {who} "
                         f"({_standing(st, who, waiting)})")
    return (f"{si} {waiting_text(wait)}{since}; {host_of(si)} has {len(mine)} "
            f"{'single-session' if session else 'exclusive'}" + (": " + "; ".join(taken) if taken else ""))


def width_line(st: Mapping, host: str, *, ix: Index | None = None) -> str:
    """The test accounts of `host`, which may have no row yet, in one line: how many are shared in which way."""
    have = accounts(st, host, ix=ix)
    by = {s: len({_identity(c) for c in have if state(st, c, ix=ix) == s}) for s in (SHARED, SINGLE, EXCLUSIVE)}
    if not (n := sum(by.values())):
        return f"{host}: no test account"
    return (f"{host}: {n} test account{'' if n == 1 else 's'} ({by[SHARED]} shared, {by[SINGLE]} single-session, "
            f"{by[EXCLUSIVE]} exclusive)"
            + (f"; an exclusive account is one row's at a time, up to {min(PER_ROW, by[EXCLUSIVE])} to a row"
               if by[EXCLUSIVE] else ""))


def derivations(events: Iterable[Mapping]) -> dict[str, str]:
    """Credential -> the one it was derived from, such as the password a token was got with. The latest record that
    names one counts."""
    return {e["cred"]: e["derived_from"] for e in events if e.get("derived_from")}


def recovered(st: Mapping, derived: Mapping[str, str], cred: Mapping) -> bool:
    """Whether `cred` was found during the engagement: neither it nor what it derives from (`derived`) is an account the
    client provided or a worker created."""
    at, seen = cred, set[str]()
    while at is not None and at["cred"] not in seen:
        if at.get("found_on") == PROVIDED_FOUND_ON or at.get("test_account"):
            return False
        seen.add(at["cred"])
        at = _find(st, derived.get(at["cred"], ""), None)
    return True


def revoked_source(st: Mapping, derived: Mapping[str, str], cred: str, *, ix: Index | None = None) -> dict | None:
    """The nearest denied credential that `cred` derives from, however many logins up: a denial covers all that was
    derived from it."""
    seen = {cred}
    while (parent := derived.get(cred)) is not None and parent not in seen:
        seen.add(parent)
        row = _find(st, parent, ix)
        if row is None:
            return None
        if denied(st, row):
            return row
        cred = parent
    return None


def session_in_use(st: Mapping, derived: Mapping[str, str], ref: str) -> bool:
    """Whether some row may use recorded session `ref`, whoever holds its account. `derived` is `derivations`."""
    c, a = _find(st, ref, None), account_of(st, ref)
    return (c is not None and a is not None and account(st, a) and not acct(st, c).get("retired") and not denied(st, c)
            and revoked_source(st, derived, ref) is None)
