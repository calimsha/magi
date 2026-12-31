"""What the ledger shows of each rule of engagement, as the client's report says it (`docs/security.md`, R7; ADR-0078): what
MAGI enforced, with what it refused or asked; what it counted; and what was given in words alone, of which it holds no
record. No line says that a rule was kept, and none names the product.

A line takes numbers, times and words of its own from the ledger, and as its text the value of a setting, which is the
operator's: no text of a session enters it. The numbers are of the whole engagement. A rule stands as it last did while the
work ran."""
from __future__ import annotations

import json
from bisect import bisect_left, bisect_right
from collections.abc import Callable, Collection, Iterable, Mapping
from datetime import UTC
from operator import itemgetter
from typing import TYPE_CHECKING, Any, Final, NamedTuple

from magi.clock import parse_stamp

from . import access as AC
from . import gate_ask as GA
from . import gates as GT
from . import holds as HD
from . import models as M
from .modes import Contact, Refusable

if TYPE_CHECKING:
    from .store import EventStore

_WORK: Final = ("handler.spawn", "helper.spawn", "pipeline.run")       # the first of these begins the work
_READ: Final = ("setting.set", "rule.refused", "login.try", "notice")
# what each kind of step of `roe.refused` is to a client
_STEPS: Final[Mapping[Refusable, str]] = {
    "noise": "Load, bursts and mass requests", "state-change": "Changes to a target",
    "destructive": "Deleting and destroying", "active-interaction": "Active contact with people or systems",
    "disclosure": "Disclosure to third parties", "cred-use": "Use of credentials found during the work",
    "crack": "Cracking of passwords"}
_UNTOLD: Final = "What the testing system could not tell from a command is not in this."
_ALWAYS: Final = M.TryLimit(tries=1, minutes=100 * 366 * 24 * 60)      # a window as long as any work


class Network(NamedTuple):
    """What the gateway before the machine the work ran from recorded of the contacts that left it."""
    listed: int             # those that the rules did not open, refused or let through
    refused: int
    paths: int              # the refused requests for a forbidden path
    whole: bool             # whether the record holds every contact


class Rule(NamedTuple):
    name: str
    items: tuple[str, ...]          # the rule as the operator set it
    said: str                       # what the records show of it


class Told(NamedTuple):
    """The rules by what the ledger shows of them."""
    enforced: tuple[Rule, ...]
    counted: tuple[Rule, ...]
    words: tuple[str, ...]          # the sentences of `roe.prohibited`, given in words alone
    before: str                     # the day until which an earlier version of MAGI recorded less, "" for none


def _day(ts: str) -> str:
    return ts[:10]


def _when(text: str | None) -> str:
    return at.astimezone(UTC).strftime("%Y-%m-%d %H:%M UTC") if (at := parse_stamp(text)) is not None else "no set time"


def _span(value: Mapping[str, Any]) -> str:
    return f"{_when(value.get('start'))} to {_when(value.get('end'))}"


def _many(n: int, one: str, more: str = "") -> str:
    return f"{n} {one if n == 1 else more or f'{one}s'}"


def _sentences(*parts: str) -> str:
    return " ".join(filter(None, parts))


class _Ledger:
    """What the rules are read from, at one head."""

    def __init__(self, store: EventStore, st: Mapping, mp: Mapping) -> None:
        self.st, self.mp = st, mp
        self.access, history = store.projected(AC.ACCESS), store.projected(GT.HISTORY)
        self.rulings = history.rulings()
        # the requests that got no answer: those that wait, and those that closed before one came
        self.unanswered = [*GT.pending(st), *(json.loads(gate) for gate, in history.ask(lambda conn: conn.execute(
            "SELECT gate FROM p_gate_events WHERE event = 'gate.close' AND was = 'pending'").fetchall()))]
        self.began = min((e["seq"] for k in _WORK for e in store.log.events_after(0, (k,), limit=1)), default=st["last_seq"] + 1)
        self.of: dict[str, list[dict[str, Any]]] = {kind: [] for kind in _READ}
        for e in store.log.tail(0, _READ):
            self.of[e["kind"]].append(e)

    def stood(self, key: str) -> list[tuple[Any, str]]:
        """The values setting `key` had while the work ran, each once in a row, with the time each was set; None before the first
        that the ledger records."""
        events = [e for e in self.of["setting.set"] if e["key"] == key]
        before = bisect_left([e["seq"] for e in events], self.began)
        out: list[tuple[Any, str]] = [] if before else [(None, "")]
        for e in events[max(0, before - 1):]:
            if not out or out[-1][0] != e.get("value"):
                out.append((e.get("value"), e["ts"]))
        return out

    def value(self, key: str) -> tuple[Any, str]:
        """(the value setting `key` last had while the work ran, what the report says of its changes meanwhile); a falsy one where
        it had none."""
        stood = self.stood(key)
        value, at = next((x for x in reversed(stood) if x[0]), (None, ""))
        if value is None or len(stood) == 1:
            return value, ""
        if not stood[-1][0]:
            return value, f"The rule was lifted on {_day(stood[-1][1])}, while the work ran."
        return value, f"The rule was set or changed while the work ran, last on {_day(at)}, and stands here as it was then."

    def refused(self, rule: str, step: str | None = None) -> str:
        n = len({e["actor"] for e in self.of["rule.refused"] if (e["rule"], e.get("step")) == (rule, step)})
        return f"It refused such a command in {_many(n, 'working session')}." if n else "It has no record of a command refused for this."

    def decided(self, of: Callable[[Mapping[str, Any]], bool]) -> str:
        """What came of the requests for a decision on gates that `of` holds of; "" where there was none."""
        n = {(status, by): sum(r.status == status and r.by_policy == by and of(r.gate) for r in self.rulings)
             for status in GT.DECIDED for by in (False, True)}
        unanswered = sum(map(of, self.unanswered))
        said = [f"{who} approved {n['approved', by]} and denied {n['denied', by]}{how}."
                for by, who, how in ((False, "The tester in charge", ""), (True, "The settings of this work", " without asking anyone"))
                if n["approved", by] or n["denied", by]]
        return _sentences(*said, f"{_many(unanswered, 'request')} got no answer." if unanswered else "")


# ---------------------------------------------------------------- what MAGI enforced

def _asks(kinds: Collection[str], asks: Collection[str] = ()) -> Callable[[Mapping[str, Any]], bool]:
    """Whether a gate is of one of `kinds` and no ask, or one of `asks`."""
    return lambda g: g["ask"] in asks if g.get("ask") else g["kind"] in kinds and GA.LOCKOUT not in (g.get("facts") or {})


# the steps at a target that wait for a decision, each with its gates
_HELD: Final = (("Changes", _asks(("state-change", "state-change-own"))),
                ("Deleting and destroying", _asks(("destructive",), (GT.BULK_DELETE, GT.DESTROY))),
                ("Stopping a machine or a service", _asks((), (GT.STOP,))),
                ("Load and floods", _asks(("noise",), (GT.FLOOD,))))


def _scope(at: _Ledger, contact: Contact) -> Rule:
    if contact == "none":
        return Rule("Scope", (), "This work is meant to contact no target, and the testing system did not check its commands "
                                 "against the scope.")
    asked = at.decided(_asks(("scope", "new-host")))
    return Rule("Scope and exclusions", (), _sentences(
        "The testing system read each command for the machines it names. It refuses one that names a machine on the list of exclusions, "
        "and one that names a machine outside the scope, unless the tester in charge or the settings of this work let that machine in.",
        at.refused("scope"), f"Requests to add a machine to the scope: {asked}" if asked else ""))


def _hours(at: _Ledger) -> Rule | None:
    (window, changed), (blackout, also) = at.value("roe.window"), at.value("roe.blackout")
    if not window and not blackout:
        return None
    held = sum(e["about"] == HD.WINDOW for e in at.of["notice"])
    items = (*([_span(window)] if window else []), *(f"not from {_span(b)}" for b in blackout or ()))
    return Rule("Testing hours", items, _sentences(
        "While testing is not allowed the testing system starts no work and refuses each new command. Work under way as such a time "
        "begins is given a few minutes to stop.", f"It paused the work for this {_many(held, 'time')}." if held else "It has no record of a pause for this.",
        at.refused("roe.window"), changed or also))


def _periods(stood: list[tuple[Any, str]], value: object) -> str:
    """The days between which a setting that `stood` so was `value`, "" where it never was."""
    ends = [*(ts for _, ts in stood[1:]), ""]
    return " and ".join(f"from {_day(ts)}{f' to {_day(end)}' if end else ''}" for (v, ts), end in zip(stood, ends, strict=True) if v == value)


def _depth(at: _Ledger) -> Rule | None:
    stood = at.stood("roe.depth")
    if not any(v == "recon" for v, _ in stood):
        return None
    tested = _periods(stood, "testing")
    return Rule("Looking without testing", (), _sentences(
        "The testing system refuses a command that does more to a target than look at it.", at.refused("roe.depth"),
        f"Testing was allowed {tested}." if tested else ""))


def _steps(at: _Ledger) -> list[Rule]:
    steps, changed = at.value("roe.refused")
    return [Rule(f"Refused: {_STEPS[x['step']][:1].lower()}{_STEPS[x['step']][1:]}", (x["sentence"],) if x.get("sentence") else (), _sentences(
        "The testing system refuses each command that it recognises as such a step and asks nobody for it.", at.refused("roe.refused", x["step"]),
        _UNTOLD, changed)) for x in steps or ()]


def _held(at: _Ledger) -> Rule | None:
    said = [f"{name}: {what}" for name, of in _HELD if (what := at.decided(of))]
    return Rule("Steps that need a decision", (), _sentences(
        "The testing system holds a command that it recognises as changing, deleting, stopping or flooding something at a target until the "
        "tester in charge or the settings of this work allow it.", *said, _UNTOLD)) if said else None


def _reserved(at: _Ledger) -> Rule | None:
    names, changed = at.value("roe.reserved_accounts")
    return Rule("Reserved accounts", tuple(names), _sentences(
        "The testing system refuses each command that it reads as a login to one of these accounts or as a change of one, and a login "
        "that does not tell its account.", at.refused("roe.reserved_accounts"),
        "A login or a change that it could not tell from a command is not in this.", changed)) if names else None


def _rate(at: _Ledger) -> Rule | None:
    rps, changed = at.value("roe.rate_limit_rps")
    return Rule("Request rate", (f"{rps:g} requests a second",), _sentences(
        "This rate limits how many commands and automated scans the testing system starts. It did not measure how many requests a command then sent.",
        changed)) if rps else None


def _scans(at: _Ledger) -> Rule | None:
    never, changed = at.value("roe.scan.never")
    return Rule("Automated scans", (), _sentences(
        f"{_many(len(never), 'kind')} of automated scan {'was' if len(never) == 1 else 'were'} ruled out, and the testing system "
        "starts none of them.", changed)) if never else None


def _paths(at: _Ledger, network: Network | None) -> Rule | None:
    paths, changed = at.value("roe.forbidden_paths")
    return Rule("Forbidden pages", tuple(paths), _sentences(
        "A gateway between the work and the network refuses requests for these pages.",
        "Its record is not at hand." if network is None else f"It refused {_many(network.paths, 'such request')}.",
        "" if network is None or network.whole else "Its record is not whole.", changed)) if paths else None


def _contacts(at: _Ledger, network: Network | None, gated: Callable[[object], bool]) -> Rule:
    stood = at.stood("pod.gateway")
    through = [f"The work reached the network {f'{_periods(stood, mode)} ' if len(stood) > 1 else ''}through a gateway that "
               + ("refuses what the rules do not open." if mode == "enforce" else "records what the rules do not open and lets it through.")
               for mode in dict.fromkeys(v for v, _ in stood if gated(v))]
    if through:
        through.append("The gateway's record is not at hand." if network is None else
                       f"The gateway recorded {_many(network.listed, 'contact')} that the rules did not open and refused {network.refused} "
                       f"of them.{'' if network.whole else ' Its record is not whole.'}")
    unseen = "" if all(gated(v) for v, _ in stood) else (
        f"{'For the rest of the time the' if through else 'The'} testing system did not observe the network, so it has no record of what a "
        "program contacted by itself.")
    return Rule("Contacts", (), _sentences(*through, unseen))


# ---------------------------------------------------------------- what MAGI counted

class _Until:
    """The tries of the ledger as the access projection gives them, up to time `now`."""

    def __init__(self, rows: list[tuple[int, str, str, str, int]]) -> None:
        self.rows, self.times, self.now = sorted(rows, key=itemgetter(3, 0)), sorted(r[3] for r in rows), ""

    def tries(self, accounts: Collection[str], since: str) -> Iterable[tuple[int, str, str, str, int]]:
        among = self.rows[bisect_left(self.times, since):bisect_right(self.times, self.now)]
        return among if AC.ANY in accounts else [r for r in among if r[1] in accounts or r[1] == AC.ANY]


def _most(at: _Ledger, limit: M.TryLimit) -> int:
    """The most tries that one account took in a window of `limit`, as `access.counted` counts them at the time of each; under
    `_ALWAYS`, where none ever leaves the window, at the time of the last."""
    view, sent, most = _Until(at.access.tries((AC.ANY,), "")), dict[tuple[str, str], set[str]](), 0
    for _, who, realm, ts, _ in view.rows:
        sent.setdefault((realm, view.times[-1] if limit is _ALWAYS else ts), set()).add(who)
    names = {realm: AC.called(at.st, at.mp, realm) for realm, _ in sent}
    for (realm, ts), accounts in sent.items():
        if (now := parse_stamp(ts)) is not None:
            view.now = ts
            most = max(most, *(n for n, _ in AC.counted(view, names[realm], accounts, limit, now).values()))
    return most


def _logins(at: _Ledger) -> Rule | None:
    said, changed = at.value("roe.logins")
    tries = at.of["login.try"]
    if not said and not tries:
        return None
    past = len({(e["actor"], e["at"]) for e in tries if e.get("limit") is None})       # one call leaves one for each realm
    asked = at.decided(lambda g: GA.LOCKOUT in (g.get("facts") or {}))
    if said:
        limit = M.TryLimit(tries=said["tries"], minutes=said["minutes"])
        most, span = _most(at, limit), _many(limit.minutes, "minute")
        items = (f"at most {_many(limit.tries, 'login')} for one account in any {span}",)
        counted = (f"Of the logins the testing system read, no account took more than {_many(most, 'try', 'tries')} in any {span}." if most
                   else "The testing system read no login that this limit counts.")
    else:
        items = ()
        counted = ("The testing system held logins against the lockout policy that it had read of the targets. Of the logins it read, no "
                   f"account took more than {_many(_most(at, _ALWAYS), 'try', 'tries')} in the whole of the work.")
    return Rule("Login attempts", items, _sentences(
        counted, f"Requests to go past the limit: {asked}" if asked else "",
        (f"In {_many(past, 'case')} such a decision let logins past the limit. Where their number was not known, the count takes them as "
         "one full limit.") if past else "",
        "Logins that it could not tell are not in this count: those a program makes in a way it does not read, and those typed at a "
        "prompt. Neither are logins with a credential known to work.", changed))


# ---------------------------------------------------------------- what was given in words alone

def _words(at: _Ledger) -> tuple[str, ...]:
    """The sentences of `roe.prohibited`, each once as it was written, with the day one ended that was lifted while the work ran."""
    out: dict[str, str] = {}
    stood = at.stood("roe.prohibited")
    for n, (sentences, _) in enumerate(stood):
        for s in sentences or ():
            out[s] = "" if s in (stood[-1][0] or ()) else next(ts for later, ts in stood[n + 1:] if s not in (later or ()))
    return tuple(f"{' '.join(s.split())}{f' (lifted on {_day(ts)})' if ts else ''}" for s, ts in out.items())


def read(store: EventStore, st: Mapping, mp: Mapping, contact: Contact, network: Network | None, gated: Callable[[object], bool]) -> Told:
    """The rules of engagement of `store`'s ledger, read inside a pin at whose head `st` and `mp` are. `contact`: what its kind of
    work contacts; `network`: what a gateway recorded, None where none did or its record is gone;
    `gated`: whether a value of `pod.gateway` asks for one."""
    at = _Ledger(store, st, mp)
    enforced = (_scope(at, contact), _contacts(at, network, gated), _hours(at), _depth(at), *_steps(at), _held(at), _reserved(at),
                _paths(at, network), _rate(at), _scans(at))
    return Told(tuple(r for r in enforced if r is not None), tuple(filter(None, (_logins(at),))), _words(at),
                _day(store.log.last_below(M.REFUSALS_FROM) or ""))
