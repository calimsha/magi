"""Where each account got in, was refused and was not tried, and what it holds: what `access.tried` tells, by account.

An account is one by its name with its domain, or with the host, or the service of a host, that it is local to. A
credential that names no account stands by its reference. A host goes by the coverage row it is of, and a range that was
tried whole by its own name."""
from __future__ import annotations

from collections.abc import Collection, Mapping
from dataclasses import dataclass
from functools import cached_property
from typing import Final

from .. import access as AC
from .. import placement as PL
from .. import rows as RW
from ..secret_gate import shown_cred
from ..text import on_lines
from .common import NAMES_SHOWN, some
from .planner import live_hosts, shown_hosts

ANSWERS: Final = ("admin", "runs", "opened", "restricted", "locked", "refused", "unseen")      # the most telling first
LOCAL: Final = "."           # the realm of an account of its host's own, as Windows writes it (`.\\root`)
LENS_ACCOUNTS = 20           # accounts of one standing the lens lists

_Id = tuple[str, str, str, str]     # (realm, account or reference, the host and the service it is local to)


class Pair(AC.Way):
    """A way whose host is as the page names it."""
    on: str                  # the host as the way names it


@dataclass(eq=False)
class Account:
    """One account with its pairs, the newest answer first; `realm` is its domain, or LOCAL. `at`: the host of the map, and
    the service of it, that it is local to."""
    realm: str
    at: tuple[str, str]
    pairs: list[Pair]

    @cached_property
    def _named(self) -> Pair:
        return self.pairs[0] if self.realm == LOCAL else {**self.pairs[0], "realm": self.realm}

    @cached_property
    def label(self) -> str:
        """Its name with what it is local to, or the reference of a credential that names none; one that reads as a secret
        is withheld."""
        p, (host, service) = self._named, self.at
        if not p["account"]:
            return shown_cred(p)[0]
        return AC.account_label(p) + (f" on {p['host']}" if host else "") + (f" {AC.service_label(service)}" if service else "")

    @cached_property
    def id(self) -> str:
        p = self._named
        return " ".join(map(AC.subject_key, filter(None, (AC.account_text(p) or p["cred"], *self.at))))

    @cached_property
    def standing(self) -> str:
        """The strongest right a login of it ever gave, else the most telling of its answers."""
        best = max(p["best"] for p in self.pairs)
        return AC.RIGHTS[best] if best else min((p["answer"] for p in self.pairs), key=ANSWERS.index)

    def untried(self, rows: Mapping[str, str], over: Collection[Pair]) -> dict[str, str]:
        """Those of `rows` (`hosts`) none of the pairs `over` is on; none for an account of one host."""
        tried = {p["host"] for p in over}
        return {} if self.at[0] else {h: si for h, si in rows.items() if h not in tried}


def was(p: Mapping) -> str:
    """The right pair `p` once gave that neither stands nor is its newest answer, "" for none."""
    return AC.RIGHTS[p["best"]] if p["best"] > max(p["shown"], p["said"], AC.right(p["answer"])) else ""


def _by_account(st: dict, mp: Mapping, names: Mapping[str, str]) -> dict[_Id, list[Pair]]:
    """The pairs of each account, `names` what the page calls a host (`shown_hosts`)."""
    out = dict[_Id, list[Pair]]()
    for w in AC.tried(st, mp):
        on, local = w["host"], not w["account"] or w["realm"] == w["host"]
        host = names.get(on, on) if RW.container(on) is None else on
        p: Pair = {**w, "host": host, "realm": host if local else w["realm"], "on": on}
        at, over = (on, w["service"] if w["place"] == AC.SERVICE else "") if local and w["account"] else ("", "")
        out.setdefault((LOCAL if local else w["realm"], w["account"].casefold() or w["cred"], at, over), []).append(p)
    return out


def count(st: dict, mp: Mapping) -> int:
    """How many accounts `accounts` gives."""
    return len(_by_account(st, mp, {}))


def _once(pairs: list[Pair]) -> list[Pair]:
    """`pairs` with each host, service and credential once, though one host of the page is two of the map. What a tool's
    database alone holds (`count` 0) replaces no answer of a login."""
    out: dict[tuple[str, ...], Pair] = {}
    for p in pairs:
        key = (p["host"], p["place"], p["service"], p["cred"])
        held = out.setdefault(key, p)
        if held is not p:
            kept = max(held, p, key=lambda x: (x["count"] > 0, 0 if x["count"] else x["best"]))
            out[key] = {**kept, "count": held["count"] + p["count"], "best": max(held["best"], p["best"]),
                        "shown": max(held["shown"], p["shown"]), "said": max(held["said"], p["said"])}
    return list(out.values())


def accounts(st: dict, mp: Mapping) -> list[Account]:
    """Every account with a recorded pair, those with the most pairs first, then by realm and name."""
    every = [(key, _once(pairs)) for key, pairs in _by_account(st, mp, shown_hosts(st, mp)).items()]
    return [Account(realm, (host, service), pairs) for (realm, _, host, service), pairs in sorted(every, key=lambda x: (-len(x[1]), x[0]))]


def hosts(st: dict) -> dict[str, str]:
    """The hosts an account may be tried on, as a pair names them → the row of each: no list, range or repository."""
    own: dict[str, str] = {}
    for si in live_hosts(st):
        if (host := RW.own_host(st, si)) is not None:
            own.setdefault(host, si)
    return {(top := PL.holder(st, host) or host): own.get(top, si) for host, si in own.items()}


def _pair_text(p: Pair) -> str:
    before = f", was {right}" if (right := was(p)) else ""
    when = p["last_ts"][:16].replace("T", " ") or "no time"
    return f"{p['host'] or 'destination not recorded'} {AC.service_label(p['service'])}{before} ({when})"


def _account_lines(a: Account, rows: Mapping[str, str]) -> list[str]:
    creds = dict.fromkeys(shown_cred({"cred": p["cred"]})[0] for p in a.pairs if p["cred"])
    held, left = AC.rights(a.pairs), list(a.untried(rows, a.pairs)) if a.standing in AC.RIGHTS else []
    more = len(held) - NAMES_SHOWN
    return [f"  {a.label}" + (f" ({', '.join(creds)})" if creds else ""),
            *(f"    holds {AC.right_text(r)}" for r in held[:NAMES_SHOWN]), *([f"    (+{more} more rights)"] if more > 0 else []),
            *(f"    {answer}: {some(on)}" for answer in ANSWERS
              if (on := [_pair_text(p) for p in a.pairs if p["answer"] == answer])),
            *([f"    not tried: {some(left)}"] if left else [])]


def access_view(st: dict, mp: Mapping) -> str:
    """The accounts by standing, each with what it holds, the hosts of each answer and, once it got in, those it was not
    tried on."""
    every, rows = accounts(st, mp), hosts(st)
    lines = [f"ACCESS {len(every)} accounts tried"]
    if any(not p["count"] for a in every for p in a.pairs):
        lines.append("(no time: found in a tool's database alone, which says that it worked once and never when)")
    for standing in ANSWERS:
        if not (of := [a for a in every if a.standing == standing]):
            continue
        lines += [f"-- {standing}: {len(of)} --", *(x for a in of[:LENS_ACCOUNTS] for x in _account_lines(a, rows))]
        if (more := len(of) - LENS_ACCOUNTS) > 0:
            lines.append(f"  (+{more} more)")
    return on_lines(lines)
