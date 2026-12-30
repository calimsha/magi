"""What a live row owes for what it achieved: a finding decision for each achieved facet, and the post-exploitation
checks of each account it gained. docs/architecture/stages.md (Owed records) tells what waits for them.

An achieved facet is settled by another `record_attempt` that names the finding which documents it, or says why it is no
finding. An account owes its checks once, however many wordings named it. Each check is answered by a fact on one of the
row's map hosts, `foothold.<check>=<identity>|<what it showed, or why it does not apply>`.

`owed` is derived from the ledger alone, so what one session leaves owed reaches the row's next one."""
from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from typing import TYPE_CHECKING

from . import accounts as AC
from . import facets as FC
from . import rows as RW
from . import tracks as TR

if TYPE_CHECKING:
    from .store import EventStore

FOOTHOLD = "foothold."          # how the name of a check's map fact begins
CHECKS: tuple[tuple[str, str], ...] = (
    ("privileges", "the identity's local privileges and group memberships"),
    ("services", "services and scheduled tasks, with their run-as account, binary path and ACLs"),
    ("listeners", "listening sockets bound to loopback or internal addresses, and what answers on them"),
    ("credential-stores", "saved credentials: credential manager and DPAPI vaults, config and history files"),
    ("directory-rights", "the directory rights the identity holds: ACL rights on objects, groups, delegation"),
)
SHOWN = 12                      # the owed records a text names; the rest are counted


@dataclass(frozen=True)
class Owed:
    """One thing a row owes: a finding decision for achieved facet `facet`, or check `check` of identity `identity`."""
    facet: str | None = None
    identity: str | None = None
    check: str | None = None

    @property
    def words(self) -> str:
        if self.facet is not None:
            return (f"facet {self.facet!r} is achieved: record its finding and then record_attempt(facet="
                    f"{self.facet!r}, outcome=\"achieved\", finding=\"F-…\"), or record_attempt(facet={self.facet!r}, "
                    "outcome=\"achieved\", not_a_finding=\"<why>\")")
        what = dict(CHECKS)[self.check or ""]
        return (f"as {self.identity}: {what} — record_map fact {FOOTHOLD}{self.check}={self.identity}|<what it showed, "
                "or why it does not apply>")


def identities(st: Mapping, si: str) -> dict[str, str]:
    """The accounts that the achieving records of row `si` named, by key, each as it was first named."""
    out: dict[str, str] = {}
    for _, f in FC.recorded(st, si):
        if f.get("achieved"):
            for account in map(AC.Account.model_validate, f.get("accounts") or ()):
                out.setdefault(AC.key(account), account.text)
    return {k: v for k, v in out.items() if k}


def _answered(mp: Mapping, si: str) -> set[tuple[str, str]]:
    """(check, identity key) of each foothold fact on a map host of row `si`."""
    return {(f["what"][len(FOOTHOLD):], AC.key(f.get("value") or ""))
            for h in RW.hosts_of(mp, si)
            for f in h.get("facts") or () if f.get("what", "").startswith(FOOTHOLD)}


def owed(st: Mapping, mp: Mapping, si: str) -> list[Owed]:
    """What row `si` owes, its facets first. A repository or a surface of one owes nothing: its facets are no
    exploitation."""
    if TR.coverage_row(st, si) is None or TR.row_kind(st, si) != TR.LIVE:
        return []
    out = [Owed(facet=f["name"]) for f, a in FC.recorded(st, si) if a.get("achieved") and not a.get("settled")]
    done = _answered(mp, si)
    for key, name in identities(st, si).items():
        out += [Owed(identity=name, check=c) for c, _ in CHECKS if (c, key) not in done]
    return out


def owed_by(store: EventStore, si: str) -> list[Owed]:
    """`owed` of the ledger as it stands, the snapshot and the map read at one head."""
    with store.borrowed() as (st, mp):
        return owed(st, mp, si)


def words(left: list[Owed]) -> str:
    """`left` as one list for a brief or a refusal."""
    lines = [f"- {o.words}" for o in left[:SHOWN]]
    if len(left) > SHOWN:
        lines.append(f"- … and {len(left) - SHOWN} more")
    return "\n".join(lines)


def brief_lines(st: Mapping, mp: Mapping, si: str, role: str) -> list[str]:
    """The spawn brief's owed records, which a handler alone is told."""
    left = owed(st, mp, si) if role == "handler" else []
    if not left:
        return []
    return [("OWED RECORDS — answer each before you hand back (the hand-back is refused until then, unless you are "
             "blocked on an access or a choice, or in a wrap-up turn):"), *words(left).splitlines()]
