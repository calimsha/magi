"""What a live row owes: a finding decision for each facet it achieved and, where it works the host, the post-exploitation
checks of each account that runs commands there. docs/architecture/stages.md (Owed records) tells what waits for them.

An achieved facet is settled by another `record_attempt` that names the finding which documents it, or says why it is no
finding. An account owes its checks once, whichever row gained it. Each check is answered by a fact on one of the row's map
hosts, `foothold.<check>=<identity>|<what it showed, or why it does not apply>`, whose identity names the account with its
realm.

`owed` is derived from the ledger alone, so what one session leaves owed reaches the row's next one."""
from __future__ import annotations

from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from typing import TYPE_CHECKING

from . import access as AC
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


def _checks(st: Mapping, mp: Mapping, si: str, gained: Iterable[AC.Right]) -> list[Owed]:
    """The checks of the accounts `gained` on the host of row `si` that no fact answers yet."""
    accounts = {"".join(AC.account_key(r)): AC.account_text(r._asdict()) or r.creds[0] for r in gained}
    if not accounts:
        return []
    hosts = RW.hosts_of(mp, si)
    names = RW.names_with(si, hosts)
    done = {(f["what"][len(FOOTHOLD):], AC.key_named(st, names, f.get("value") or ""))
            for h in hosts for f in h.get("facts") or () if f.get("what", "").startswith(FOOTHOLD)}
    return [Owed(identity=name, check=c) for key, name in accounts.items() for c, _ in CHECKS if (c, key.casefold()) not in done]


def owed(st: Mapping, mp: Mapping, si: str, held: AC.Held | None = None) -> list[Owed]:
    """What row `si` owes, its facets first. A repository or a surface of one owes nothing: its facets are no
    exploitation. `held`: what the run holds, for a caller that asks of many rows."""
    if (row := TR.coverage_row(st, si)) is None or TR.row_kind(st, si) != TR.LIVE:
        return []
    out = [Owed(facet=f["name"]) for f, a in FC.recorded(st, si) if a.get("achieved") and not a.get("settled")]
    if TR.works_host(row):
        out += _checks(st, mp, si, (held or AC.Held(st, mp, (si,))).on(si, AC.HOST, AC.RUNS_COMMANDS))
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
