"""The account guard: which row may use a test account, and the sessions recorded as derived from it. `leases.closed` alone
decides it, by the ways of sharing that docs/architecture/tracks.md (Test accounts) tells.

A command uses a credential when it is given its reference, its file or its username and reaches a destination (`used`).
Reading the file, or writing a script that names it, uses nothing.

The credential guard's read runs this guard in its own pin, so both decide at one head. This one refuses, or hands on the
accounts the row may use to be recorded; it asks no gate and writes nothing. Any other credential, and a session the row may
use, is the credential guard's to decide. An exclusive account that nobody holds is refused too: a lease taken later could
not know of its use. The guard stops a model that uses an account by its name or file, not one that builds the name from
pieces or reads it from another file."""
from __future__ import annotations

import posixpath
import re
from collections.abc import Collection, Mapping, Sequence
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any, NamedTuple

from magi.state import leases as LS
from magi.state.secret_gate import shown_cred

if TYPE_CHECKING:
    from magi.state.store import Leased


class Reading(NamedTuple):
    """What the guard decides a text by: the state and its lease index, the credentials the text uses but for a shared
    account, and whether the session is served `lease_account`."""
    lease: Leased
    named: list[dict]
    leasing: bool


@dataclass(frozen=True)
class Ruling:
    """The accounts in use that a passing text uses, which the credential guard records, or the refusal of the first
    credential closed to the row."""
    held: list[dict] = field(default_factory=list)
    refusal: str = ""

    @property
    def refused(self) -> bool:
        return bool(self.refusal)


# Where a name may start in a text: a reference also behind a directory; a file name only where no path leads to it
# (`cd loot/h && ssh -i id_rsa`); a username not in a path, a longer name or a mailbox's domain.
_STARTS = {"ref": re.compile(r"(?<![\w.-])"), "file": re.compile(r"(?<![\w./-])"), "user": re.compile(r"(?<![\w.@/-])")}
_ENDS = re.compile(r"(?![\w-]|\.\w)")  # …and where any may end: not in a longer name or a host (`admin.example.com`)
_WORD = re.compile(r"\w+")


class _Names:
    """The names of the recorded credentials `rows`, letter case aside, each looked for by its first word. A name that
    holds no word names nothing."""

    def __init__(self, rows: Sequence[Mapping]) -> None:
        self.of: dict[tuple[str, str], list[int]] = {}       # (kind of `_STARTS`, name) -> the rows it names
        self.users = [(c.get("username") or "").strip().casefold() for c in rows]
        for k, (ref, user) in enumerate(zip((c["cred"].casefold() for c in rows), self.users, strict=True)):
            for name in (("ref", ref), ("file", posixpath.basename(ref) if "/" in ref else ""), ("user", user)):
                self.of.setdefault(name, []).append(k)
        # a name's first word -> (the name's kind, where the word stands in it, the name's length)
        self.sizes: dict[str, set[tuple[str, int, int]]] = {}
        for kind, name in self.of:
            if (m := _WORD.search(name)) is not None:
                self.sizes.setdefault(m.group(), set()).add((kind, m.start(), len(name)))

    def said(self, text: str) -> set[tuple[bool, int]]:
        """The rows `text` names, each with whether by its username. A bare file name that two references share (`id_rsa`
        of `loot/h1/id_rsa` and `loot/h2/id_rsa`) names neither."""
        text, out = text.casefold(), set[tuple[bool, int]]()
        for m in _WORD.finditer(text):
            for kind, off, size in self.sizes.get(m.group(), ()):
                at = m.start() - off
                if at >= 0 and (rows := self.of.get((kind, text[at:at + size]))) is not None \
                        and _STARTS[kind].match(text, at) and _ENDS.match(text, at + size):
                    out.update((kind == "user", k) for k in (rows if kind != "file" or len(rows) == 1 else ()))
        return out

    def meant(self, said: Collection[tuple[bool, int]]) -> set[int]:
        """The rows a command given what `said` names is given. A reference identifies its credential, so beside it the
        username it has names no other: a captured `admin` given by its file is not the provided `admin` account."""
        refd = {self.users[k] for user, k in said if not user}
        return {k for user, k in said if not user or self.users[k] not in refd}


_kept: tuple[Any, _Names] | None = None          # the last credential section read, compared by identity, and its names


class Reach(NamedTuple):
    """What the commands of a text that reach a destination are given, and where they reach."""
    given: Sequence[tuple[str, Sequence[int]]] = ()          # texts, each with the earlier ones that stand in it too
    to: Sequence[tuple[int, Collection[str]]] = ()           # by command: which text holds all it is given, its destinations

    def text(self, at: int) -> str:
        """Text `at` with every earlier one that stands in it."""
        todo, seen = [at], set[int]()
        while todo:
            if (k := todo.pop()) not in seen:
                seen.add(k)
                todo += self.given[k][1]
        return "\n".join(self.given[k][0] for k in sorted(seen))


class Pinned(NamedTuple):
    """The reach of a text, and the state with its lease index that the credential guard read."""
    reach: Reach
    lease: Leased


class Told(NamedTuple):
    """The recorded credentials one command names, by reference or file and by username, and where in its `Reach` it stands."""
    refs: Collection[str]
    users: Collection[str]
    at: int
    to: Collection[str]


def _said(st: Mapping, reach: Reach) -> tuple[_Names, list[set[tuple[bool, int]]]]:
    """The names of the recorded credentials, and those each text of `reach` holds."""
    global _kept
    rows = st["cred_approvals"]
    if (kept := _kept) is None or kept[0] is not rows:
        _kept = kept = (rows, _Names(rows))
    said: list[set[tuple[bool, int]]] = []
    for text, brought in reach.given:
        said.append(kept[1].said(text).union(*(said[k] for k in brought)))
    return kept[1], said


def told(st: Mapping, reach: Reach) -> list[Told]:
    """What each command of `reach` names."""
    said, rows = _said(st, reach)[1], st["cred_approvals"]
    refs, users = ([{rows[k]["cred"] for by_user, k in x if by_user is user} for x in said] for user in (False, True))
    return [Told(refs[at], users[at], at, to) for at, to in reach.to]


def used(st: Mapping, reach: Reach) -> list[tuple[dict, list[str]]]:
    """The recorded credentials the commands of `reach` use, in ledger order, each with the destinations it is used on.
    What a username stands for is decided for each command by what that command is given (`_Names.meant`)."""
    (names, said), rows = _said(st, reach), st["cred_approvals"]
    out: dict[int, dict[str, None]] = {}
    for at, to in reach.to:
        for k in names.meant(said[at]):
            out.setdefault(k, {}).update(dict.fromkeys(to))
    return [(rows[k], list(out[k])) for k in sorted(out)]


def _named(cred: Mapping, default: str) -> str:
    """Credential row `cred` as a refusal names it: its reference, then its username, else `default`."""
    ref, user = shown_cred(cred)
    name = user.removeprefix(", user ") or default
    return f"{ref} ({name})" if name else ref


def _ask(ctx, need: str) -> str:
    """How the calling session asks for `need`. A scout says it in its summary like any helper: its `blocked_on` names
    its target's block alone."""
    if ctx.role == "handler":
        return f"hand back `blocked_on` {need}"
    return f"say in your hand-back's summary that you need {need}"


def _turn(ctx, got: Reading, a: Mapping, who: str | None, leases: bool) -> str:
    """What a row without the login turn of single-session account `a` is told; `who` holds the turn, None for nobody.
    While another row does, the way out is worded as the hand-back words it (`leases.open_turn`)."""
    st, ix, _ = got.lease
    ref = shown_cred(a)[0]
    recorded = ", ".join(shown_cred(s)[0] for s in LS.sessions(st, a, ix=ix)) or "none recorded yet"
    first = ("is a single-session account: a second login breaks the first, so one row at a time logs in and every "
             f"row uses the recorded session ({recorded}). ")
    if not leases:
        return first + "Use it; if it is dead, " + _ask(ctx, "a live session of it")
    if who is not None:
        instead = (LS.open_turn(st, ctx.scope_item, ix=ix)
                   or "hand back with waiting_for=\"session\": your stage starts again once the turn is free")
        return first + (f"{who} holds the login turn and is logging in. Use the recorded session; if it is dead, "
                        + instead)
    return first + (f"Use it. If it is dead, take the login turn with lease_account(cred={ref!r}), check the "
                    "session once more, then log in and record it with record_cred(cred=<its reference>, "
                    f"derived_from={ref!r})")


def _says(ctx, got: Reading, shut: LS.Closed) -> str:
    """Why `shut` closes its account to the calling row and what the row does instead, in words that follow the
    account's name."""
    st, ix, _ = got.lease
    me, a, who = ctx.scope_item, shut.account, shut.holder
    ref = shown_cred(a)[0]
    leases = me is not None and got.leasing
    if shut.why == "turn":
        return _turn(ctx, got, a, who, leases)
    if shut.why == "drain":
        return (f"was marked exclusive and is leased once the sessions that ran on its host then have ended "
                f"({', '.join(LS.draining(st, a, ix=ix))}): "
                + ("hand back with waiting_for=\"account\", or carry on without it" if leases else
                   "carry on without it and say so in your hand-back"))
    if shut.why == "owned":
        return f"is {who}'s own test account until that row releases it: use another account, or {_ask(ctx, 'one')}"
    head = "is a leased test account used by one row at a time — "
    if who is not None:
        return head + (f"its lease is held by {who}, which logging in or acting as it would disturb: use an account "
                       "you hold, or " + ("take another with lease_account (its refusal says how to wait when every "
                                          "one is leased)" if got.leasing else _ask(ctx, "it")))
    if leases and me is not None and any(c["cred"] == a["cred"] for c in LS.pool(st, me, ix=ix)):
        if len(LS.held(st, me, ix=ix)) < LS.PER_ROW:
            return head + f"nobody holds it yet: take it with lease_account(cred={ref!r}) first, then use it"
        return head + (f"nobody holds it, and you already hold {LS.PER_ROW} test account(s), "
                       f"the limit for a row: use those, or {_ask(ctx, 'it')}")
    return head + (f"no row holds it and {me or ctx.worker_id} cannot lease it (no row of its own, or its host's pool "
                   f"lacks it): {_ask(ctx, 'it')}")


def _how(ctx, got: Reading, cred: Mapping, shut: LS.Closed) -> str:
    """The refusal of credential `cred` to the calling row. For a retired session, a row that may use the account is told
    to log in afresh, and any other row why the account is closed to it."""
    st, ix, _ = got.lease
    a = shut.account
    ref, own = shown_cred(a)[0], a["cred"] == cred["cred"]
    if shut.why == "retired":
        said = f"is a session recorded before {ref} became exclusive"
        if (now := LS.closed(st, ctx.scope_item, a, ix=ix)) is None and ctx.role == "handler":
            said += (f": log in afresh with {ref} and record the new session with "
                     f"record_cred(cred={shown_cred(cred)[0]!r}, derived_from={ref!r})")
        elif now is None:
            said += f": your handler logs in afresh with {ref} and records the new session — say so in your hand-back"
        else:
            said += f", and {ref} {_says(ctx, got, now)}"
    elif own:
        said = _says(ctx, got, shut)
    else:
        said = f"is a session of {ref}, which {_says(ctx, got, shut)}"
    return f"refused: {_named(cred, 'a test account' if own else '')} {said}. Do not borrow another row's account."


def read(ctx, text: Pinned) -> Reading | None:
    """What the guard decides `text` by, at the head of its pair alone (else `StaleRead`); None when no test account is in
    use, or the text uses no credential but shared accounts."""
    st, ix, _ = lease = ctx.store.leased(text.lease)
    if not any(LS.account(st, c) for c in st["cred_approvals"]):
        return None
    named = [c for c, _to in used(st, text.reach) if not (LS.account(st, c) and LS.state(st, c, ix=ix) == LS.SHARED)]
    return Reading(lease, named, "lease_account" in ctx.tools) if named else None


def decided(ctx, got: Reading | None) -> Ruling:
    """The refusal of the first credential that `leases.closed` closes to the calling row, else the accounts it uses."""
    if got is None:
        return Ruling()
    st, ix, _ = got.lease
    used = []
    for cred in got.named:
        shut = LS.closed(st, ctx.scope_item, cred, ix=ix)
        if shut is not None:
            return Ruling(refusal=_how(ctx, got, cred, shut))
        if LS.account(st, cred):
            used.append(cred)
    return Ruling(held=used)


def record(_ctx, ruling: Ruling) -> str:
    """The refusal: the guard writes nothing."""
    return ruling.refusal
