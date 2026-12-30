"""Where each account got in, was refused and was not tried: the recorded pairs (`state/access.py`) by account.

An account of a domain is the same one under every name the directory gives that domain. A host's own account is the
same one by its name on all hosts, since one name and value are tried on many. A credential that names no account stands
by its reference. A host goes by the coverage row it is of, and a range that was tried whole by its own name.

A use whose answer nobody read is left out where a later login of the account to that host, with the same credential or
none named, was answered: that is most likely the answer of the use."""
from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from functools import cached_property
from typing import Any, Final

from magi.redaction import looks_like_secret

from .. import access as AC
from .. import directory as D
from .. import rows as RW
from ..secret_gate import shown_cred
from ..text import on_lines
from .planner import live_hosts, shown_hosts

ANSWERS: Final = ("admin", "opened", "restricted", "locked", "refused", "unseen")      # the most telling first
LOCAL: Final = "."           # the realm of an account of its host's own, as Windows writes it (`.\\root`)
LENS_ACCOUNTS = 20           # accounts of one standing the lens lists
LENS_HOSTS = 12              # hosts of one answer it names

Pair = dict[str, Any]        # `access.COLUMNS`, and `at`: the host as the page names it


@dataclass(eq=False)
class Account:
    """One account with its pairs, the newest answer first; `realm` is its domain, or LOCAL."""
    realm: str
    pairs: list[Pair]

    @cached_property
    def _named(self) -> Pair:
        p = self.pairs[0]
        return p if self.realm == LOCAL else {**p, "realm": self.realm}

    @cached_property
    def label(self) -> str:
        """Its name, or the reference of a credential that names none; one that reads as a secret is withheld."""
        p = self._named
        return AC.account_label(p) if p["account"] else shown_cred(p)[0]

    @cached_property
    def id(self) -> str:
        p = self._named
        return AC.subject_key(AC.account_text(p) or p["cred"])

    @cached_property
    def standing(self) -> str:
        """The strongest right a login of it ever gave, else the most telling of its answers."""
        best = max(p["confirmed"] for p in self.pairs)
        return AC.RIGHTS[best] if best else min((p["answer"] for p in self.pairs), key=ANSWERS.index)


def service(p: Mapping) -> str:
    """The service pair `p` names, "" for none. It can be a worker's word, so one that reads as a secret is withheld."""
    return p["service"] if looks_like_secret(p["service"]) is None else "service withheld"


def was(p: Mapping) -> str:
    """The right pair `p` once gave and its newest answer does not, "" for none."""
    return AC.RIGHTS[p["confirmed"]] if p["confirmed"] > AC.right(p["answer"]) else ""


def _held(st: Mapping, mp: Mapping) -> dict[tuple[str, str], list[Pair]]:
    domains: dict[str, str] = {}
    out: dict[tuple[str, str], list[Pair]] = {}
    for p in AC.pairs(st, mp):
        realm = p["realm"]
        if realm == p["host"]:
            realm = LOCAL
        elif realm not in domains:
            domains[realm] = _domain(st, realm)
        out.setdefault((domains.get(realm, realm), p["account"].lower() or p["cred"]), []).append(p)
    return out


def _domain(st: Mapping, realm: str) -> str:
    return D.dns_name(st, realm) or next(
        (d["domain"] for d in st.get("directory") or () if D.same_domain(realm, d["domain"])), realm)


def count(st: Mapping, mp: Mapping) -> int:
    """How many accounts `accounts` gives."""
    return len(_held(st, mp))


def _once(pairs: list[Pair]) -> list[Pair]:
    """`pairs` with each host, service and credential once, though its realm or host was recorded under several names.
    What a tool's database alone holds (`count` 0) replaces no answer of a login."""
    out: dict[tuple[str, str, str], Pair] = {}
    for p in pairs:
        held = out.setdefault((p["at"], p["service"], p["cred"]), p)
        if held is not p:
            kept = max(held, p, key=lambda x: (x["count"] > 0, 0 if x["count"] else x["confirmed"]))
            out[p["at"], p["service"], p["cred"]] = {**kept, "count": held["count"] + p["count"],
                                                     "confirmed": max(held["confirmed"], p["confirmed"])}
    return list(out.values())


def accounts(st: dict, mp: Mapping) -> list[Account]:
    """Every account with a recorded pair, those with the most pairs first, then by realm and name."""
    names, out = shown_hosts(st, mp), []
    for (realm, name), pairs in _held(st, mp).items():
        for p in pairs:
            host: str = p["host"]
            p["at"] = names.get(host, host) if RW.container(host) is None else host
        pairs = _once(pairs)
        answered: dict[tuple[str, str], int] = {}      # (host, credential) → the position of the newest answer
        for p in pairs:
            at: str = p["at"]
            if p["answer"] != AC.UNSEEN and p["count"]:
                answered[at, p["cred"]] = max(p["last_seq"], answered.get((at, p["cred"]), 0))
        shown = [p for p in pairs if p["answer"] != AC.UNSEEN or p["confirmed"] or p["service"]
                 or max(answered.get((p["at"], cred), 0) for cred in (p["cred"], "")) < p["last_seq"]]
        out.append(((-len(shown), realm, name), Account(realm, shown)))
    return [a for _, a in sorted(out, key=lambda x: x[0])]


def hosts(st: dict) -> dict[str, str]:
    """The hosts an account may be tried on, as `Pair.at` names them → the row of each: no list, range or repository."""
    out: dict[str, str] = {}
    for si in live_hosts(st):
        if (host := RW.own_host(st, si)) is not None:
            out.setdefault(host, si)
    return out


def _pair_text(p: Pair) -> str:
    before = f", was {right}" if (right := was(p)) else ""
    when = p["last_ts"][:16].replace("T", " ") or "no time"
    return f"{p['at'] or 'destination not recorded'} {service(p) or 'service not recorded'}{before} ({when})"


def _some(texts: list[str]) -> str:
    more = len(texts) - LENS_HOSTS
    return ", ".join(texts[:LENS_HOSTS]) + (f" (+{more} more)" if more > 0 else "")


def _account_lines(a: Account, rows: Mapping[str, str]) -> list[str]:
    creds = dict.fromkeys(shown_cred({"cred": p["cred"]})[0] for p in a.pairs if p["cred"])
    tried = {p["at"] for p in a.pairs}
    left = [h for h in rows if h not in tried] if a.standing in AC.RIGHTS else []
    return [f"  {a.label}" + (f" ({', '.join(creds)})" if creds else ""),
            *(f"    {answer}: {_some(on)}" for answer in ANSWERS
              if (on := [_pair_text(p) for p in a.pairs if p["answer"] == answer])),
            *([f"    not tried: {_some(left)}"] if left else [])]


def access_view(st: dict, mp: Mapping) -> str:
    """The accounts by standing, each with the hosts of each answer and, once it got in, those it was not tried on."""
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
