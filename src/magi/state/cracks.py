"""The cracks that jobs of the pod ran, as the log holds them (`crack.run`): what each was given and how it ended. A crack counts
as tried once it went through all its guesses; one that was stopped or failed, or whose end nobody recorded, is unfinished."""
from __future__ import annotations

import hashlib
from collections.abc import Iterable, Mapping
from typing import TYPE_CHECKING, Any, Final, NamedTuple

if TYPE_CHECKING:
    from .store import EventStore

KIND: Final = "crack.run"


class Crack(NamedTuple):
    """One job's crack. `attacks` are those its line held, `end` the event that ended it, None while none is recorded."""
    job: str
    row: str
    tool: str
    attacks: tuple[Mapping[str, Any], ...]
    end: Mapping[str, Any] | None

    @property
    def whole(self) -> bool:
        return self.end is not None and bool(self.end.get("whole"))

    @property
    def tries(self) -> set[tuple[str, str]]:
        """Each hash it was given with each list and its rules, by their digests."""
        return {(on, by) for a in self.attacks for on in a["on"] for by in a["by"]}


def digest(*parts: str) -> str:
    """What names a hash, an account or a list in a crack's record: labelled, so that no gate reads a secret in it."""
    return "sha256:" + hashlib.sha256("\0".join(parts).encode()).hexdigest()


def cracks(store: EventStore) -> dict[str, Crack]:
    """Every crack by its job, oldest first; the first end recorded stands."""
    out: dict[str, Crack] = {}
    for e in store.log.tail(0, (KIND,)):
        if e["status"] == "started":
            out[e["job"]] = Crack(e["job"], e["scope_item"], e["tool"], tuple(e["attacks"]), None)
        elif (c := out.get(e["job"])) is not None and c.end is None:
            out[e["job"]] = c._replace(end=e)
    return out


def unfinished(held: Iterable[Crack]) -> dict[str, list[Crack]]:
    """By row, the cracks that did not finish, less those whose every try another crack finished."""
    held = list(held)
    done = {t for c in held if c.whole for t in c.tries}
    out: dict[str, list[Crack]] = {}
    for c in held:
        if not c.whole and not (c.tries and c.tries <= done):
            out.setdefault(c.row, []).append(c)
    return out


def words(c: Crack) -> str:
    """What a crack that did not finish leaves, with how far it came where its tool said so."""
    lists = ", ".join(dict.fromkeys(x for a in c.attacks for x in a["lists"])) or "guesses that no list holds"
    reached = (c.end or {}).get("reached")
    return (f"a crack of {_counted(a['hashes'] for a in c.attacks)} with {lists} did not finish"
            + (f": it came to {reached}" if reached else ""))


def _counted(hashes: Iterable[int]) -> str:
    n = sum(hashes)
    return f"{n} hash{'' if n == 1 else 'es'}"
