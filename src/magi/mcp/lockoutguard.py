"""The lockout guard: on a target whose owner's profile says so (`OwnerProfile.lockout_stop`), a command whose tries could
take an account to its realm's recorded lockout threshold is refused before it reaches the pod. It asks for one `noise` gate
that names those accounts, their realm and an end time. What the count (`access.lockouts`) sees and misses is told beside C7
in docs/security.md."""
from __future__ import annotations

import contextlib
import re
import shlex
from collections.abc import Collection, Iterable, Mapping, Sequence
from dataclasses import dataclass, replace
from datetime import UTC, datetime, timedelta
from typing import TYPE_CHECKING, NamedTuple

from magi.clock import parse_stamp, utc_stamp
from magi.exec.extract.resolve import slots
from magi.exec.extract.trace import word_values
from magi.exec.service import POD_FAILURES
from magi.redaction import looks_like_secret
from magi.state import access as AC
from magi.state import gate_ask as GA
from magi.state import gates as GT
from magi.state import refusal as RF
from magi.state.fold.gates import opens
from magi.state.models import GateFact

from .credguard import NOT_READ, destinations
from .guard import Ask

if TYPE_CHECKING:
    from magi.exec.extract.assembly import Found
    from magi.exec.extract.walk import Line
    from magi.state import EventStore

    from .calltext import CallText, Login

SHOWN = 5                    # the lines of refused logins that `seen` gives; the rest is counted
LIST_MAX = 262_144           # the bytes read of one list file


class Logins(NamedTuple):
    """What a command logs in as, and where."""
    accounts: Collection[str]               # the words that name an account
    to: Collection[str]
    secrets: Collection[str] = ()           # the passwords and hashes it is given, where `lists`
    lists: bool = False                     # its tool's login options take lists


@dataclass(frozen=True)
class Risk:
    """An account that the tries of a command could take to its realm's lockout threshold."""
    realm: str
    account: str
    shown_realm: str
    shown: str
    count: int
    threshold: int
    window: int
    until: str
    word: GA.Word | None = None


@dataclass(frozen=True)
class Reading:
    """What the guard decides by, read at one head: the accounts near a threshold, each with the decision in force for it,
    and the gate that asks about those without one, None where there is none or the role may open no gate."""
    risks: tuple[Risk, ...]
    ask: Ask | None


@dataclass(frozen=True)
class Ruling:
    refusal: str = ""
    ask: Ask | None = None

    @property
    def refused(self) -> bool:
        return bool(self.refusal)

    @property
    def asks(self) -> tuple[Ask, ...]:
        return () if self.ask is None else (self.ask,)


def _given(i, user: bool) -> list[str]:
    """The accounts that `i` is given by its options or, with `user` False, the passwords and hashes."""
    return [word for arg in slots(i.invocation.name, i.args) if arg.value and arg.slot is not None
            and arg.slot.kind == "credential" and (arg.slot.part == "user") is user
            for word in ([w for v in word_values(arg.value, i.env()) or () for w in v.split()] if "$" in arg.value
                         else [arg.value])]


def logins(line: Line, found: Found) -> list[Logins]:
    """The logins of each command of `line` on the destinations it reaches (`found`)."""
    out = []
    for i in line.invocations():
        own = line.own(i.text, i.command.index)
        to = dict.fromkeys(d for c in found.contacts if (c.text == i.text and c.command == i.command.index)
                           or (c.own is not None and c.own == own) for d in destinations(c))
        secrets = _given(i, user=False)
        targets = [w for w in i.words[i.invocation.word + 1:i.invocation.end] if "@" in w and w not in secrets]
        if to and (accounts := [*_given(i, user=True), *targets]):
            lists = any(a.slot is not None and a.slot.kind == "credential" and a.slot.repeat
                        for a in slots(i.invocation.name, i.args))
            out.append(Logins(tuple(accounts), tuple(to), tuple(secrets) if lists else (), lists))
    return out


def _lines(ctx, name: str, at: str) -> list[str]:
    """The lines of the pod's file `name`, from directory `at`, of its first `LIST_MAX` bytes; none when it is no regular
    file. A pipe is not read: that would hold the call for good."""
    target = f'"$HOME"/{shlex.quote(name[2:])}' if name.startswith("~/") else shlex.quote(name)
    lead = f"cd -- {shlex.quote(at)} && " if at and not at.startswith("$") else ""
    try:
        code, text, _ = ctx.exec.sh(f"{lead}[ -f {target} ] && head -c {LIST_MAX} -- {target}")
    except POD_FAILURES:
        return []
    return [x.strip() for x in text.splitlines() if x.strip()] if code == 0 else []


def _expanded(ctx, made: Iterable[Logins], at: str) -> list[Logins]:
    """`made` with the lines of each file in the file's place, for a tool that takes lists."""
    def each(words: Collection[str]) -> tuple[str, ...]:
        return tuple(dict.fromkeys(x for w in words for x in (_lines(ctx, w, at) or [w])))
    return [x._replace(accounts=each(x.accounts), secrets=each(x.secrets)) if x.lists else x for x in made]


def _account_parts(raw: str) -> tuple[str, str] | None:
    """The realm ("" where it names none) and the account of a login word: `user`, `REALM\\user`,
    `REALM/user:password@host`, `user%password`, `scheme://user:password@host/`."""
    login = re.split("[:%]", raw.split("://", 1)[-1].rsplit("@", 1)[0], maxsplit=1)[0]
    realm, _, user = login.replace("\\", "/").rpartition("/")
    return (realm.rsplit("/", 1)[-1], user) if user and not raw.startswith("-") else None


def _keys(text: str) -> tuple[str, str]:
    """The key of an account or a realm in a gate fact, and its shown text, withheld where it looks like a secret."""
    return AC.subject_key(text), (text if looks_like_secret(text) is None else "account withheld")


def _risk_until(lock: AC.Lockout, seen: AC.Refused | None, now: datetime) -> str:
    """When an account's lockout window ends, or a second after `now` where it has ended already."""
    at = now if seen is None or not seen.last else parse_stamp(seen.last)
    until = (at or now) + timedelta(minutes=lock.window)
    if until <= now:
        until = now + timedelta(seconds=1)
    return utc_stamp(until)


def _risks(ctx, st: Mapping, mp: Mapping, made: Sequence[Logins], now: datetime
           ) -> tuple[tuple[Risk, ...], dict[str, AC.Lockout]]:
    """The accounts that the tries of `made` could take to their realm's threshold, and the lockouts read, by realm. For a
    destination with no policy on record, those of the session's row stand in."""
    found: dict[tuple[str, str], Risk] = {}
    locks_seen: dict[str, AC.Lockout] = {}
    for names, dests, secrets, _ in made:
        for dest in dests:
            si = ctx.scope_item if dest == NOT_READ else dest
            locks = AC.lockouts(st, mp, si, now)
            if locks and si != ctx.scope_item and ctx.scope_item is not None and all(
                    lock.threshold is None for lock in locks):
                fallback = AC.lockouts(st, mp, ctx.scope_item, now)
                if any(lock.threshold for lock in fallback):
                    locks = fallback
            elif not locks and si != ctx.scope_item and ctx.scope_item is not None:
                locks = AC.lockouts(st, mp, ctx.scope_item, now)
            for lock in locks:
                locks_seen[lock.realm] = lock
                if not lock.threshold or not lock.window:
                    continue
                seen_by = {r.account.casefold(): r for r in lock.refused}
                for raw in names:
                    parsed = _account_parts(raw)
                    if parsed is None:
                        continue
                    hint, account = parsed
                    if hint and hint.casefold() not in lock.names:
                        continue
                    seen = seen_by.get(account.casefold())
                    # each password the command is given is a try
                    if (seen.n if seen is not None else 0) + max(1, len(secrets)) < lock.threshold:
                        continue
                    realm_key, realm_shown = _keys(lock.realm)
                    acct_text = seen.account if seen is not None else account
                    acct_key, acct_shown = _keys(acct_text)
                    key = (realm_key, acct_key)
                    prior = found.get(key)
                    count = seen.n if seen is not None else 0
                    if prior is None or count > prior.count:
                        found[key] = Risk(realm_key, acct_key, realm_shown, acct_shown, count, lock.threshold,
                                          lock.window, _risk_until(lock, seen, now))
    return tuple(found.values()), locks_seen


def _stop_refusal(risks: Iterable[Risk], *, can_ask: bool = True, role: str = "") -> str:
    """The refusal that names the accounts near a lockout, what an approval would cover and how a spray goes on without
    them."""
    rows = list(risks)
    items = ", ".join(f"{r.shown} in {r.shown_realm} ({r.count} refused logins seen, each within {r.window} minutes of the one before; "
                      f"threshold {r.threshold})" for r in rows)
    ends = ", ".join(f"{r.shown} in {r.shown_realm} until {r.until}" for r in rows)
    names = "|".join(re.escape(x) for x in dict.fromkeys(r.shown for r in rows))
    if not can_ask:
        tail = (f"A {role} session holds no noise gate: hand back this exact next step and why; "
                "do not run it or reshape it.")
    else:
        tail = ("A noise gate asks once for this command; its approval covers only logins as "
                f"{ends}, and nothing else. A spray over many accounts is asked once for those near the threshold; "
                "leave them out to go on with the others (omit them from -u, or filter them from the list: "
                f"grep -vixE {shlex.quote(names)} users.txt > rest.txt).")
    return (f"refused: this command is near the recorded lockout threshold for {items}: each password it is given is a try. "
            f"{AC.SEEN_NOTE}. {tail}")


def _stop_event(ctx, risks: tuple[Risk, ...], locks: Mapping[str, AC.Lockout]) -> dict:
    """The `noise` gate that asks about `risks`. Where a name is withheld, its step gives the keys."""
    pairs = [(r.realm, r.account, r.until) for r in risks]
    counts = "; ".join(f"{r.shown} of {r.shown_realm} at {r.count}/{r.threshold} refused, each within {r.window} min of the one before"
                       for r in risks)
    ends = ", ".join(f"{r.shown} of {r.shown_realm} until {r.until}" for r in risks)
    hidden = any(r.shown == "account withheld" for r in risks)
    keys = (" Keys: " + ", ".join(f"{r.realm}/{r.account}" for r in risks) + ".") if hidden else ""
    step = (f"account lockout near: {counts}. Approve logins only as {ends}; deny bars those accounts while near in "
            f"that window. The count is when MAGI read the answers, not when logins were sent, and MAGI does not see "
            f"every login. To continue a spray without them, leave them out of its user list.{keys}")
    lines = [x if looks_like_secret(x) is None else "a line withheld: it reads as a secret"
             for x in AC.lockout_lines(locks.values(), 8)]
    return GA.gate("noise", ctx.scope_item or ctx.worker_id, step,
                   lockout=GA.lockout_values(pairs), lockout_seen=[*lines, AC.SEEN_NOTE])


def seen(store: EventStore, target: str) -> dict[str, GateFact]:
    """The fact of a `noise` gate that lists the refused logins seen in the realms of `target`, a row or a destination;
    nothing where no policy is known. A line that reads as a secret is withheld: the store would refuse the whole gate."""
    with store.pinned():
        lines = AC.lockout_lines(AC.lockouts(store.state, store.map, target, datetime.now(UTC)), SHOWN)
    shown = [x if looks_like_secret(x) is None else "a line withheld: it reads as a secret" for x in lines]
    return {GA.LOCKOUT_SEEN: [*shown, AC.SEEN_NOTE]} if shown else {}


def _now() -> datetime:
    """The guard's clock, separate for tests."""
    return datetime.now(UTC)


def read(ctx, text: CallText | Login) -> Reading | None:
    """What the guard decides the logins of `text` by, the list files read before the pin; None where the target's owner
    stops none or no account is near its threshold."""
    if not ctx.lockout_stops or not text.logins:
        return None
    made, now = _expanded(ctx, text.logins, text.ends), _now()
    with ctx.store.pinned():
        st, stamp = ctx.store.state, utc_stamp(now)
        risks, locks = _risks(ctx, st, ctx.store.map, made, now)
        if not risks:
            return None
        history = ctx.store.projected(GT.HISTORY)
        risks = tuple(replace(r, word=GA.stands(history, GA.LOCKOUT, GA.lockout_key(r.realm, r.account), ctx.scope_item or "", stamp))
                      for r in risks)
        open_ = tuple(r for r in risks if r.word is None)
        ask = Ask(_stop_event(ctx, open_, locks), GA.lockout_pending(
            st, [(r.realm, r.account, r.until) for r in open_], stamp)) if open_ and opens(ctx.role, "noise") else None
    return Reading(risks, ask)


def decided(ctx, got: Reading | None) -> Ruling:
    """Refuse a login that a denial bars in its window, and one near a threshold that no decision covers, which asks."""
    if got is None:
        return Ruling()
    if no := ctx.refused({"kind": "noise"}):
        return Ruling(no)
    why = [f"refused: {r.word.by} denied logins as {r.shown} of {r.shown_realm} until {r.until}; those logins stay barred in "
           "that window. Do not reshape the command to get past this."
           for r in got.risks if r.word is not None and r.word.status == "denied"]
    if open_ := [r for r in got.risks if r.word is None]:
        why.append(_stop_refusal(open_, can_ask=got.ask is not None, role=ctx.role))
    return Ruling("; ".join(why), got.ask)


def record(ctx, ruling: Ruling) -> str:
    """Open the gate a refusal asks for, unless one asks already; the refusal."""
    if ruling.ask is not None and not ruling.ask.asked:
        ctx.live()
        with contextlib.suppress(RF.GateDecided, RF.UseAsked):
            ctx.store.apply(ruling.ask.event, actor=ctx.actor, stamp=ctx.stamp)
    return ruling.refusal
