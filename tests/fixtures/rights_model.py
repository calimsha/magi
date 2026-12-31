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
        shown, said = [t for t in live if t.basis != "word"], [t for t in words if t.finding not in rejected]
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
