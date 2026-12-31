"""The login guard. Where a limit on logins holds (`access.realms`: `roe.logins`, or the realm's recorded lockout policy on a target
whose owner's profile stops at one), every login of a call is counted in the ledger before the call runs (`login.try`), and one that
would take its account past the limit, or that cannot be counted, waits for a bounded `noise` gate. An account the client reserves
(`roe.reserved_accounts`) is logged in to by no call, in every mode and whatever was approved.

The write that counts a login decides, since its own admission counts again at the head it is written on: of two calls that take an
account's last login at once, one is recorded and the other is refused. What is read as a login is `logins`' to say, what the logins
of an account come to is the ledger's (`access.counted`), and what neither sees is told beside C7 in docs/security.md."""
from __future__ import annotations

import contextlib
import functools
import math
import posixpath
import re
import shlex
from collections import Counter
from collections.abc import Callable, Collection, Iterable, Mapping, Sequence
from dataclasses import dataclass, replace
from datetime import UTC, datetime, timedelta
from itertools import batched
from secrets import token_hex
from typing import TYPE_CHECKING, Any, NamedTuple

from magi.addresses import host_of, hostname, network
from magi.clock import parse_stamp, utc_stamp
from magi.exec.service import POD_FAILURES
from magi.redaction import looks_like_secret
from magi.state import access as AC
from magi.state import gate_ask as GA
from magi.state import gates as GT
from magi.state import models as M
from magi.state import refusal as RF
from magi.state.accounts import named
from magi.state.fold.gates import opens
from magi.state.fold.registry import records
from magi.state.rows import hosts_naming, pod_path
from magi.state.secret_gate import is_pod_ref

from . import accountguard
from .credguard import NOT_READ
from .guard import Ask
from .logins import Login, Word, bare, form, spelled, who
from .rounds import combined

if TYPE_CHECKING:
    from magi.engagement.models import Roe
    from magi.state import EventStore

    from .calltext import CallText
    from .calltext import Login as ToolLogin

LIST_MAX = 262_144           # the bytes read of one list file; a longer one is not counted
BATCH = 2_000                # the accounts of one `login.try`
SHOWN = 20                   # the names that a refusal gives
FINAL = "in every mode and whatever was approved: no gate opens for it"


class Terms(NamedTuple):
    """What binds the logins of a session, or of the harness's own check."""
    said: M.TryLimit | None               # `roe.logins`
    reserved: Sequence[str]               # `roe.reserved_accounts`
    policy: bool                          # whether a recorded lockout policy limits them (`OwnerProfile.lockout_stop`)
    row: str = ""                         # the session's row, "" for none

    @classmethod
    def of(cls, roe: Roe | None, policy: bool, row: str = "") -> Terms:
        said = None if roe is None or roe.logins is None else M.TryLimit(tries=roe.logins.tries, minutes=roe.logins.minutes)
        return cls(said, () if roe is None else roe.reserved_accounts, policy, row)

    @property
    def bind(self) -> bool:
        return self.said is not None or bool(self.reserved) or self.policy


# --- what a call sends ---------------------------------------------------------------------------------------------
class Sent(NamedTuple):
    """Logins as they are sent: how many of each account, as typed, goes to each destination."""
    login: Login
    to: tuple[str, ...]                   # each as `credguard.destinations` names it
    names: Mapping[str, int | None]       # `access.ANY` where nothing tells the account; None: nothing tells how many
    lists: tuple[str, ...] = ()           # the lists of accounts among the pod's files
    unread: str = ""                      # the first of them that could not be read whole
    secret: str | None = None             # the password it is given where the text spells the one it is given
    single: bool = False                  # whether it is given one password at most
    creds: frozenset[str] = frozenset()   # the recorded credentials that password may be


class _Lists:
    """The files of the pod that the logins `found` in `text` name, read in one exec. What one holds is not told (None) where the
    text writes it, but for a form that it sends, which is read off the text itself."""

    def __init__(self, ctx, found: Iterable[Login], text: CallText | ToolLogin) -> None:
        words = [w for x in found for w in (*x.names, *x.secrets, *x.through, *x.hosts) if w.listed]
        lists, bodies = {v for w in words for v in w.values or ()}, {p for x in found for p in x.bodies}
        self.held = _read(ctx, sorted(lists | bodies), text.ends)
        self.held.update({p: None if p in lists else text.wrote[name] for p in lists | bodies if (name := posixpath.basename(p)) in text.wrote})

    def named(self, w: Word) -> list[str]:
        """The files that `w` names."""
        return [v for v in w.values or () if w.listed == "file" or w.listed and v in self.held]

    def lines(self, w: Word) -> list[str] | None:
        """What `w` comes to, one for each line of a list, its repeats too; None where that is not told."""
        if w.values is None:
            return None
        if not (files := self.named(w)):
            return [x.strip() for v in w.values for x in v.split(",") if x.strip()] if w.listed == "commas" else [*w.values]
        texts = [self.held.get(f) for f in files]
        return None if None in texts else [w.fills[0].replace(w.fills[1], x) if w.fills[1] else x
                                           for text in texts for x in map(str.strip, (text or "").splitlines()) if x]

    def count(self, w: Word) -> int | None:
        """How many passwords, or words of a word list, `w` comes to."""
        return 1 if not w.listed else None if (lines := self.lines(w)) is None else len(lines)


def _read(ctx, paths: Sequence[str], at: str) -> dict[str, str | None]:
    """The text of each of `paths` that the pod holds from directory `at`, None for one longer than `LIST_MAX` and for what is no regular
    file that can be read: to read a pipe would hold the call for good."""
    if not paths:
        return {}
    mark, lead = f"__MAGI_LIST_{token_hex(8)}__", f"cd -- {shlex.quote(at)} 2>/dev/null; " if at and not at.startswith("$") else ""
    script = (f'{lead}for f in "$@"; do case $f in "~/"*) f="$HOME/${{f#"~/"}}";; esac; printf %s {mark}; '
              f'if [ -f "$f" ] && [ -r "$f" ]; then printf +; head -c {LIST_MAX + 1} -- "$f"; elif [ -e "$f" ]; then printf /; fi; done')
    try:
        _, out, _ = ctx.exec.sh(script, args=paths)
    except POD_FAILURES:
        return {}
    return {p: part[1:] if part[0] == "+" and len(part) <= LIST_MAX + 1 else None for p, part in zip(paths, out.split(mark)[1:], strict=False) if part}


def _product(*counts: int | None) -> int | None:
    return combined(math.prod, counts)


def _sent(login: Login, lists: _Lists) -> Sent:
    """`login` with the lists it names read."""
    names, secrets, out = list(login.names), list(login.secrets), dict[str, int | None]()
    for path in login.bodies:
        if (fields := form([lists.held.get(path) or ""])) is not None:
            names += spelled(fields[0], login.often)
            secrets.append(Word(None))
    passwords = combined(sum, [*map(lists.count, secrets)]) if secrets else 1
    tries = _product(passwords, *map(lists.count, login.through))
    for w in names:
        given = {AC.ANY: None} if (lines := lists.lines(w)) is None else Counter(map(bare, lines)) if w.listed else dict.fromkeys(map(bare, lines), 1)
        for name, n in given.items():
            if who(name)[1]:
                out[name] = combined(sum, (out.get(name, 0), _product(n, tries, w.often)))
    host = lambda x: str(net) if (net := network(x)) is not None and net.num_addresses > 1 else host_of(x)
    hosts = [lists.lines(w) for w in login.hosts if lists.named(w)]
    listed = [x for lines in hosts for x in ([NOT_READ] if lines is None else map(host, lines))]
    files = tuple(f for w in names for f in lists.named(w))
    one = secrets[0].values if len(secrets) == 1 and not lists.named(secrets[0]) else None
    return Sent(login, tuple(dict.fromkeys((*login.to, *filter(None, listed)))) or (NOT_READ,), out, files,
                next((f for f in files if lists.held.get(f) is None), ""), one[0] if one is not None and len(one) == 1 else None, passwords == 1)


def _holds(ctx, secret: str, files: Sequence[str]) -> list[str]:
    """Those of the pod's `files` a line of which is `secret`, alone or behind an account. The pod compares: no secret leaves it."""
    script = ('s=$1; n=0; shift; for f in "$@"; do n=$((n+1)); while IFS= read -r l || [ -n "$l" ]; do '
              'case $l in "$s"|*:"$s") echo $n; break;; esac; done < "$f"; done 2>/dev/null')
    try:
        return [files[int(n) - 1] for n in ctx.exec.sh(script, args=[secret, *files])[1].split()] if files else []
    except POD_FAILURES:
        return []


def _given(ctx, text: CallText | ToolLogin, sent: Sequence[Sent]) -> list[Sent]:
    """`sent`, each that is given one password at most with the recorded credentials which that may be: the ones its command names by
    reference or file, but for a password that the text spells the ones whose file holds it."""
    st, reach, out = ctx.store.state, text.reach, list[Sent]()
    told = accountguard.told(st, reach._replace(to=[(x.login.given if x.login.given >= 0 else len(reach.given) - 1, ()) for x in sent])) \
        if reach.given else ()
    for n, x in enumerate(sent):
        refs = frozenset(told[n].refs) if told and x.single else frozenset()
        if x.single and x.secret is not None:
            accounts = {who(name)[1].casefold() for name in x.names}
            files = {pod_path(c["cred"]): c["cred"] for c in st["cred_approvals"]
                     if is_pod_ref(c["cred"]) and (c["cred"] in refs or AC.account_of(c)[0].casefold() in accounts)}
            refs = frozenset(files[f] for f in _holds(ctx, x.secret, [*files]))
        out.append(x._replace(creds=refs))
    return out


# --- what the logins come to ---------------------------------------------------------------------------------------
class Try(NamedTuple):
    """The logins sent as one account of a realm; None: nothing tells how many."""
    realm: AC.Realm
    account: str                          # its key, `access.ANY` for one that nothing tells
    shown: str
    n: int | None
    names: tuple[str, ...]                # as the text or its lists give it


def _shown(name: str) -> str:
    return name if looks_like_secret(name) is None else AC.WITHHELD


def _some(texts: Iterable[str], between: str = ", ") -> str:
    """`texts` as a refusal gives them, each once: `SHOWN` of them and how many more there are."""
    each = [*dict.fromkeys(texts)]
    return between.join(each[:SHOWN]) + (f" and {len(each) - SHOWN} more" if len(each) > SHOWN else "")


class _Where:
    """The realms that logins may be of under `terms`, by the ledger at one head."""

    def __init__(self, terms: Terms, st: Mapping, mp: Mapping) -> None:
        self.terms, self.st, self.mp = terms, st, mp
        self.at = functools.cache(lambda si: AC.realms(st, mp, si, terms.said, policy=terms.policy))
        self.called = functools.cache(lambda name: AC.realm_named(st, mp, name, terms.said, policy=terms.policy))
        self.domains = {n for d in st.get("directory") or () for n in AC.domain_names(st, d["domain"])}
        # whether a realm names a domain or a host of the ledger; an entry of none holds by its name alone
        self.known = functools.cache(lambda realm: realm in self.domains or bool(hosts_naming(mp, (realm,), lists=False)))
        self.entries = {e if not x.realm or self.known(hostname(x.realm)) else x.name: e for e in terms.reserved if (x := named(e)) is not None}
        self.kept = {x.name.casefold() for e in self.entries if (x := named(e)) is not None}

    def of(self, to: str, name: str, login: Login) -> list[tuple[AC.Realm, str]]:
        """The realms that a login at `to` as `name` may be of, each with the account's name there. Where neither the name nor its line
        gives one that the ledger knows, it may be of the host's own, of each domain the host is in or, for a host in none, of those of
        the session's row."""
        if not (at := self.terms.row if to == NOT_READ else to):
            return []
        realm, account = ("", name) if name in (AC.ANY, AC.UNNAMED) else who(name, plain=login.local)
        hint, found = AC.host_key(realm or login.realm), self.at(at)
        own, domains = [r for r in found if r.own], [r for r in found if not r.own]
        if hint == "." or hint and self.known(hint):
            domains = []
        elif not domains and not login.local and self.terms.row:
            domains = [r for r in self.at(self.terms.row) if not r.own]
        if login.local:                   # an application's own account; its name may be a mail address, or one of a domain
            return [(self.called(hint), account)] if hint in self.domains else [(r, name) for r in own] + [(r, account) for r in domains if hint]
        if hint and hint != ".":
            by = [r for r in found if hint in r.names or r.own and any(n.partition(".")[0] == hint for n in r.names)]
            return [(r, account) for r in by or (self.called(hint), *own, *domains)]
        return [(r, account) for r in domains + own]

    def tries(self, sent: Iterable[Sent]) -> list[Try]:
        """What `sent` comes to by realm and account where a limit holds, but for the logins with a credential that the record shows
        opened there."""
        out: dict[tuple[str, str], Try] = {}
        for x, to, name in ((s, at, n) for s in sent for at in s.to for n in s.names):
            hosts = net.num_addresses if (net := network(to)) is not None else 1
            for realm, account in self.of(to, name, x.login):
                key = account if account in (AC.ANY, AC.UNNAMED) else AC.subject_key(account)
                if realm.limit is None or x.creds and key != AC.ANY and AC.proven(self.st, self.mp, realm, key, x.creds):
                    continue
                was = out.get((realm.name, key), Try(realm, key, _shown(account), 0, ()))
                out[realm.name, key] = was._replace(n=combined(sum, (was.n, _product(x.names[name], 1 if realm.own else hosts))),
                                                    names=was.names if name in was.names else (*was.names, name))
        return [*out.values()]

    def reserved(self, x: Sent) -> dict[str, str]:
        """The accounts of `x` that the client reserves, each with the entry that says so."""
        out: dict[str, str] = {}
        for name in x.names if self.entries else ():
            realm, account = who(name, plain=x.login.local)
            if account.casefold() not in self.kept or name in (AC.ANY, AC.UNNAMED):
                continue
            typed = f"{realm or x.login.realm}\\{account}" if (realm or x.login.realm) not in ("", ".") else account
            for names in [r.names for to in x.to for r, _ in self.of(to, name, x.login)] or [frozenset[str]()]:
                if (entry := AC.reserved(self.st, self.mp, self.entries, typed, names)) is not None:
                    out[name] = self.entries[entry]
        return out


def _without(names: Iterable[str], lists: Sequence[str]) -> str:
    """How a list, or a list of pairs, goes on without the lines of the accounts `names`, "" where the login names no list."""
    held = [re.sub(r"[][\\.^$*+?(){}|]", r"\\\g<0>", n) for n in dict.fromkeys(names) if _shown(n) == n and n not in (AC.ANY, AC.UNNAMED)][:SHOWN]
    if not held or not lists:
        return ""
    lines, rest = shlex.quote(rf"^\s*({'|'.join(held)})\s*([:%]|$)"), shlex.quote(posixpath.basename(lists[0]) + ".rest")
    return f" Leave it out of the list first, in an exec of its own: `grep -viE {lines} {shlex.quote(lists[0])} > {rest}`."


def _barred(where: _Where, sent: Iterable[Sent]) -> list[str]:
    """Why each login of `sent` as a reserved account, or as one that nothing tells while any is reserved, is refused."""
    out: list[str] = []
    for x in sent if where.terms.reserved else ():
        if held := where.reserved(x):
            out.append(f"{_some(map(_shown, held))}: the client reserves it (roe.reserved_accounts: {_some(held.values())}), so nobody "
                       f"logs in to it, {FINAL}.{_without(held, x.lists) or ' Go on without it and say in your hand-back what that leaves untested.'}")
        elif AC.ANY in x.names:
            out.append(f"the client reserves accounts ({_some(where.terms.reserved)}), and "
                       + (f"{x.unread} cannot be read whole before the command runs" if x.unread else "nothing tells the accounts this logs in as")
                       + f": name them on the command line, or in a list of at most {LIST_MAX >> 10} KiB that the pod already holds, written in an "
                         "exec of its own.")
    return [*dict.fromkeys(out)]


# --- the guard -----------------------------------------------------------------------------------------------------
@dataclass(frozen=True)
class Risk:
    """Logins that would take an account past its limit, or that nothing counts."""
    asked: Try
    limit: M.TryLimit
    had: int
    until: str                            # when the window ends that a decision on it covers
    word: GA.Word | None = None

    @property
    def key(self) -> tuple[str, str, str]:
        """The realm, the account and the end as the gate names them."""
        return AC.subject_key(self.asked.realm.name), self.asked.account, self.until

    @property
    def text(self) -> str:
        return f"{self.asked.shown} of {_shown(self.asked.realm.name)}"

    @property
    def count(self) -> str:
        asks = "logins that nothing counts" if self.asked.n is None else f"{self.asked.n} more"
        return f"{self.had} of the {self.limit.tries} logins allowed in any {self.limit.minutes} minutes, and this sends {asks}"


@dataclass(frozen=True)
class Reading:
    """What the guard decides by, read at one head: why a login is refused for good; those past a limit, each with the decision in
    force for it; the gate that asks about those without one, None where the role opens none; how to go on without them; and the
    count of every login, which the call leaves once it passes."""
    barred: tuple[str, ...] = ()
    risks: tuple[Risk, ...] = ()
    ask: Ask | None = None
    without: str = ""
    counted: tuple[dict[str, Any], ...] = ()


@dataclass(frozen=True)
class Ruling:
    refusal: str = ""
    ask: Ask | None = None
    counted: tuple[dict[str, Any], ...] = ()

    @property
    def refused(self) -> bool:
        return bool(self.refusal)

    @property
    def asks(self) -> tuple[Ask, ...]:
        return () if self.ask is None else (self.ask,)


def clock() -> datetime:
    """The guard's clock, apart for tests."""
    return datetime.now(UTC)


def _risks(access: Any, tries: Iterable[Try], now: datetime) -> list[Risk]:
    """Those of `tries` that take their account past the limit, or that nothing counts. The window of one ends once the account's last
    login has left it, or a whole one from now where even that leaves no room."""
    of, out = dict[str, list[Try]](), list[Risk]()
    for t in tries:
        of.setdefault(t.realm.name, []).append(t)
    for same in of.values():
        realm, limit = same[0].realm, same[0].realm.limit
        assert limit is not None
        had = AC.counted(access, realm.names, [t.account for t in same], limit, now)
        for t, (n, last) in ((t, had[t.account]) for t in same):
            if t.n is None or n + t.n > limit.tries:
                start = parse_stamp(last) if last and t.n is not None and t.n <= limit.tries else None
                until = max((start or now) + timedelta(minutes=limit.minutes), now + timedelta(seconds=1))
                out.append(Risk(t, limit, n, utc_stamp(until)))
    return out


def _events(tries: Iterable[Try], over: Collection[tuple[str, str]], at: str) -> tuple[dict[str, Any], ...]:
    """The `login.try` of `tries` by realm; apart, those `over` their limit, which an approval lets pass it, one that nothing counts
    as a whole window's."""
    of: dict[tuple[str, bool], tuple[M.TryLimit, dict[str, int]]] = {}
    for t in tries:
        assert t.realm.limit is not None
        past = (t.realm.name, t.account) in over
        of.setdefault((t.realm.name, past), (t.realm.limit, {}))[1][t.account] = max(1, t.realm.limit.tries) if t.n is None else t.n
    return tuple({"kind": "login.try", "realm": realm, "accounts": dict(some), "at": at, "limit": None if past else limit.model_dump()}
                 for (realm, past), (limit, accounts) in of.items() for some in batched(((a, n) for a, n in accounts.items() if n), BATCH))


def _gate(ctx, risks: Sequence[Risk], locks: Iterable[AC.Lockout]) -> dict:
    """The `noise` gate that asks about `risks`. Where a name is withheld, its step gives the keys."""
    ends = ", ".join(f"{r.text} until {r.until}" for r in risks)
    keys = f" Keys: {', '.join('/'.join(r.key[:2]) for r in risks)}." if any(AC.WITHHELD in r.text for r in risks) else ""
    lines = [x if looks_like_secret(x) is None else "a line withheld: it reads as a secret" for x in AC.lockout_lines(locks, 8)]
    return GA.gate("noise", ctx.scope_item or ctx.worker_id,
                   f"logins past the limit: {'; '.join(f'{r.text}: {r.count}' for r in risks)}. Approve them only as {ends}; deny bars them "
                   f"until then. MAGI counts the logins it reads before they are sent, not every one.{keys}",
                   lockout=GA.lockout_values(r.key for r in risks), lockout_seen=[*lines, AC.SEEN_NOTE])


def read(ctx, text: CallText | ToolLogin) -> Reading | None:
    """What the guard decides the logins of `text` by, the pod's lists read before the pin; None where nothing binds a login, or the
    text sends none that a limit holds for."""
    terms = Terms.of(ctx.roe, ctx.lockout_stops, ctx.scope_item or "")
    if not terms.bind or not (found := text.logins):
        return None
    lists, now = _Lists(ctx, found, text), clock()
    sent = _given(ctx, text, [_sent(x, lists) for x in found])
    with ctx.store.pinned():
        st, mp, stamp = ctx.store.state, ctx.store.map, utc_stamp(now)
        where = _Where(terms, st, mp)
        if barred := _barred(where, sent):
            return Reading(tuple(barred))
        if not (tries := where.tries(sent)):
            return None
        access, history = ctx.store.projected(AC.ACCESS), ctx.store.projected(GT.HISTORY)
        word = lambda r, account: GA.stands(history, GA.LOCKOUT, GA.lockout_key(r.key[0], account), terms.row, stamp)
        risks = tuple(replace(r, word=word(r, r.asked.account) or word(r, AC.ANY)) for r in _risks(access, tries, now))
        open_, ask = [r for r in risks if r.word is None], None
        if open_ and opens(ctx.role, "noise"):
            locks = {x.realm: x for si in dict.fromkeys((terms.row, *(t for x in sent for t in x.to))) if si not in ("", NOT_READ)
                     for x in AC.lockouts(st, mp, si, now)}
            ask = Ask(_gate(ctx, open_, locks.values()), GA.lockout_pending(st, [r.key[:2] for r in open_], stamp))
        return Reading((), risks, ask, _without((n for r in open_ for n in r.asked.names), [f for x in sent for f in x.lists]),
                       _events(tries, {(r.asked.realm.name, r.asked.account) for r in risks}, stamp))


def decided(ctx, got: Reading | None) -> Ruling:
    """Refuse a reserved account's login for good, one past the limit that no decision covers, which asks, and one that a denial bars."""
    if got is None:
        return Ruling()
    if got.barred:
        return Ruling(ctx.by_rule("roe.reserved_accounts", f"refused: {' '.join(got.barred)}"))
    if got.risks and (no := ctx.refused({"kind": "noise"})):
        return Ruling(no)
    why = [f"refused: {r.word.by} denied logins as {r.text} until {r.until}. Do not reshape the command to get past this."
           for r in got.risks if r.word is not None and r.word.status == "denied"][:SHOWN]
    if open_ := [r for r in got.risks if r.word is None]:
        why.append(_refusal(ctx, open_, got))
    return Ruling(" ".join(why), got.ask, () if why else got.counted)


def _refusal(ctx, risks: Sequence[Risk], got: Reading) -> str:
    """The refusal that names the accounts, what an approval would cover and how the work goes on without one."""
    covers = _some(f"{r.text} until {r.until}" for r in risks)
    ask = (f"A noise gate asks for this command; its approval covers {covers}, and nothing else." if got.ask is not None else
           f"A {ctx.role} session holds no noise gate: hand back this exact step and why.")
    counts = " A command is counted when it spells its accounts and passwords, or names lists of them that the pod already holds, written in " \
             "an exec of their own, and its loop states its rounds." if any(r.asked.n is None for r in risks) else ""
    return (f"refused: {_some((f'{r.text} has had {r.count}' for r in risks), '; ')}. {ask}{got.without}{counts} A login with a credential that the "
            "record shows opened there is not counted: name its file (record_outcome says what a login showed).")


def record(ctx, ruling: Ruling) -> str:
    """Open the gate a refusal asks for, unless one asks already, and return the refusal; else count the logins of a call whose checks
    have passed, which one that another call counted since takes past the limit refuses."""
    if ruling.refused:
        if ruling.ask is not None and not ruling.ask.asked:
            ctx.live()
            with contextlib.suppress(RF.GateDecided, RF.UseAsked):
                ctx.store.apply(ruling.ask.event, actor=ctx.actor, stamp=ctx.stamp)
        return ruling.refusal
    if ruling.counted:
        ctx.live()
        try:
            count(ctx, ruling.counted)
        except RF.Refused as e:
            return f"refused: {e}. Nothing was sent; send it again, it is decided as the ledger now stands"
    return ""


def count(ctx, events: Sequence[dict[str, Any]]) -> None:
    """Write the `login.try` `events` of a session; the harness counts those of a role that records nothing."""
    mine = records(ctx.role, "login.try")
    ctx.store.apply_many(events, actor=ctx.actor if mine else "coordinator", stamp=ctx.stamp if mine else None)


# --- the harness's own logins --------------------------------------------------------------------------------------
class Place(NamedTuple):
    """What a host leaves a check of the harness whose accounts the pod alone tells."""
    nobody: tuple[str, ...]               # the names, in lower case, that a login there shows of the accounts the client reserves
    room: int | None                      # the logins that a limit leaves any one account name; None: none holds
    until: datetime | None                # when it leaves more; None: never


def own(to: Sequence[str], names: Mapping[str, int], cred: str = "") -> Sent:
    """As many logins as `names` says, of each account that the hosts `to`, or an application of theirs, hold themselves."""
    return Sent(Login(tuple(to), (), (), local=True), tuple(to), names, creds=frozenset(filter(None, (cred,))))


def places(store: EventStore, terms: Terms, hosts: Iterable[str]) -> dict[str, Place]:
    out, now = dict[str, Place](), clock()
    names = {n for e in terms.reserved if (w := named(e)) is not None
             for n in (w.name, *((f"{w.name}@{w.realm}", f"{w.realm}\\{w.name}") if w.realm else ()))}
    with store.pinned():
        where, access = _Where(terms, store.state, store.map), store.projected(AC.ACCESS)
        for host in hosts:
            left = list[tuple[int, datetime | None]]()
            for r in where.at(host):
                if r.own and r.limit is not None:
                    had, last = AC.counted(access, r.names, (AC.ANY,), r.limit, now)[AC.ANY]
                    left.append((max(0, r.limit.tries - had),
                                 (parse_stamp(last) or now) + timedelta(minutes=r.limit.minutes) if r.limit.tries else None))
            out[host] = Place(tuple(sorted({n.lower() for n in where.reserved(own((host,), dict.fromkeys(names, 1)))})),
                              *min(left, key=lambda x: x[0], default=(None, None)))
    return out


def reserve(store: EventStore, terms: Terms, sent: Sequence[Sent],
            write: Callable[[Sequence[dict[str, Any]]], Any]) -> tuple[M.SilentCause, str] | None:
    """Count logins that the harness sends itself, before it does, by `write`. Else why none of them goes: one is of a reserved account,
    or past the limit."""
    if not terms.bind:
        return None
    now = clock()
    with store.pinned():
        where = _Where(terms, store.state, store.map)
        if held := {name: entry for x in sent for name, entry in where.reserved(x).items()}:
            return "reserved", f"the client reserves {_some(map(_shown, held))} (roe.reserved_accounts)"
        tries = where.tries(sent)
        past = _risks(store.projected(AC.ACCESS), tries, now)
    if past:
        return "limit", _some((f"{r.text} has had {r.count}, until {r.until}" for r in past), "; ")
    if events := _events(tries, (), utc_stamp(now)):
        try:
            write(events)
        except RF.Refused as e:
            return "limit", str(e)
    return None
