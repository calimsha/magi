"""The reference model of the rights a run holds (`state/access.py::held`): the rules of docs/architecture/ledger.md
(Credentials and accounts) over the list of records itself, with the names tied as the ledger ties them at the end."""
from collections.abc import Collection, Mapping
from typing import NamedTuple

STRENGTH = {"opened": 1, "runs": 2, "admin": 3}


class Told(NamedTuple):
    """One answer a record gave, the records in ledger order. `realm` "": the host's own account."""
    seq: int
    basis: str
    account: str
    realm: str
    host: str
    place: str
    service: str
    cred: str
    answer: str
    finding: str | None = None
    link: str | None = None

    def falls(self, rejected: Collection[str]) -> bool:
        """Whether what it rests on is among `rejected`, the findings a review rejected and the links taken back."""
        return self.finding in rejected or self.link in rejected


def rights(told: list[Told], *, hosts: Mapping[str, str], domains: Mapping[str, str], barred: Collection[str],
           rejected: Collection[str]) -> dict[tuple, tuple[int, bool, bool, frozenset[str]]]:
    """(account, realm, host, place, service) -> (strength, a session claims more, in doubt, its credentials)."""
    ways: dict[tuple, list[Told]] = {}
    for t in told:
        host = hosts.get(t.host, t.host)
        local = t.realm in ("", t.host) or hosts.get(t.realm, t.realm) == host
        who = (t.account.lower() or t.cred, host if local else domains.get(t.realm, t.realm))
        ways.setdefault((*who, local and t.account != "", host, t.place, t.service, t.cred), []).append(t)
    out: dict[tuple, list[tuple[int, int, bool, str]]] = {}
    for (name, realm, _local, host, place, service, cred), of in ways.items():
        ended = [n for n, t in enumerate(of) if t.basis == "word" and t.answer == "refused"]
        # a database says no time, so it speaks of before any refusal
        live = [t for n, t in enumerate(of) if t.answer in STRENGTH and (n > ended[-1] and t.basis != "database" if ended else True)]
        words = [t for t in live if t.basis == "word"][-1:]
        shown, said = [t for t in live if t.basis != "word"], [t for t in words if not t.falls(rejected)]
        if cred in barred or not shown + said:
            continue
        by_tool, by_word = (max((STRENGTH[t.answer] for t in ts), default=0) for ts in (shown, said))
        if not (cred or by_word or by_tool == 3):
            continue
        since = max(0 if t.basis == "database" else t.seq for t in shown + said)
        doubt = any(t.answer == "refused" and t.basis != "word" and t.seq > since for t in of)
        out.setdefault((name, realm, host, place, service if place == "service" else ""), []).append(
            (max(by_tool, by_word), by_tool, doubt, cred))
    return {key: (best := max(w[0] for w in of), best > max(w[1] for w in of), all(w[2] for w in of if w[0] == best),
                  frozenset(w[3] for w in of) - {""}) for key, of in out.items()}


LEVEL = {1: "logs-in", 2: "runs", 3: "administers"}


def covers(a: tuple[str, str, str], b: tuple[str, str, str]) -> bool:
    """Whether foothold `a`, (host, service or "", level), covers `b`."""
    rank = {"logs-in": 1, "runs": 2, "administers": 3}
    return a[0] == b[0] and (a[1:] == ("", "administers") or a[1] == b[1] and (
        a[2] == b[2] or rank.get(a[2], 0) > rank.get(b[2], 9)))


def footholds(told: list[Told], *, hosts: Mapping[str, str], domains: Mapping[str, str], barred: Collection[str], rejected: Collection[str],
              accepted: Collection[str], down: Collection[str]) -> dict[tuple, tuple[frozenset[str], bool, str]]:
    """(host, service, level) -> (its accounts, whether it is a claim nobody checked, a word of why it is lost): what stands by
    `rights`, and what the records gave that nothing of it covers. `down`: the hosts whose path is down."""
    def claimed(ts: list[Told]) -> bool:
        """Whether no tool showed it and no review accepted a finding it rests on, one on a link taken back left out."""
        return all(t.basis == "word" and (t.finding not in accepted or t.link in rejected) for t in ts)
    stand: dict[tuple, set[str]] = {}
    for (name, realm, host, place, service), (strength, *_) in rights(
            told, hosts=hosts, domains=domains, barred=barred, rejected=rejected).items():
        stand.setdefault((host, service if place == "service" else "", LEVEL[strength]), set()).add(name if realm == host else f"{realm}\\{name}")
    gave: dict[tuple, dict[str, list[Told]]] = {}
    for t in told:
        if t.answer in STRENGTH and (t.cred or t.basis == "word" or t.answer == "admin"):
            host = hosts.get(t.host, t.host)
            local = t.realm in ("", t.host) or hosts.get(t.realm, t.realm) == host
            who = (t.account.lower() if local else f"{domains.get(t.realm, t.realm)}\\{t.account.lower()}") if t.account else t.cred
            gave.setdefault((host, t.service if t.place == "service" else "", LEVEL[STRENGTH[t.answer]]), {}).setdefault(who, []).append(t)
    out = {}
    for at, whose in stand.items():
        out[at] = (frozenset(whose), claimed([t for who in whose for t in gave[at].get(who, ())]), "down" if at[0] in down else "")
    gone = {at: of for at, of in gave.items() if not any(covers(s, at) for s in stand)}
    for at, of in gone.items():
        whose = {who: ts for who, ts in of.items() if not any(g != at and covers(g, at) and who in gone[g] for g in gone)}
        if whose:
            last = max((ts_ := [t for ts in whose.values() for t in ts]), key=lambda t: t.seq)
            out[at] = (frozenset(whose), claimed(ts_), "rejected" if last.finding in rejected else "taken back" if last.link in rejected
                       else "denied" if last.cred in barred else "no more")
    return out
