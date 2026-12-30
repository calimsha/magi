"""The two profiles of a pair as the content ships them, or with some keys changed. A test names a key, never the side,
work or owner, it stands on."""
from dataclasses import dataclass, replace
from typing import Any, Self

from fixtures.engyaml import PAIRS, pair

from magi.engagement.loader import load_owner, load_work
from magi.engagement.profile import OwnerProfile, WorkProfile
from magi.state.modes import Contact


@dataclass(frozen=True)
class Profiles(tuple[WorkProfile, OwnerProfile]):
    """The profiles of the pair `name`, unpacked as every function takes them: the work, then the owner."""
    name: str
    work: WorkProfile
    owner: OwnerProfile

    def __new__(cls, name: str, work: WorkProfile, owner: OwnerProfile) -> Self:
        return super().__new__(cls, (work, owner))


def profiles(name: str) -> Profiles:
    """The shipped profiles of the pair `name`, as `engyaml.pair` reads it."""
    p = pair(name)
    return Profiles(name, load_work(p.work), load_owner(p.owner))


def shipped() -> dict[str, Profiles]:
    """The shipped profiles of each pair with a short name."""
    return {name: profiles(name) for name in PAIRS}


def sides(name: str) -> tuple[OwnerProfile, Contact]:
    """The owner of the pair `name`, and what its work contacts."""
    prof = profiles(name)
    return prof.owner, prof.work.contact


def variant(prof: Profiles, **keys: Any) -> Profiles:
    """`prof` with `keys` in place of its own, none of them validated."""
    work, owner = ({k: v for k, v in keys.items() if k in side.model_fields} for side in (WorkProfile, OwnerProfile))
    assert keys.keys() == work.keys() | owner.keys(), f"no key of a profile: {sorted(keys)}"
    return replace(prof, work=prof.work.model_copy(update=work), owner=prof.owner.model_copy(update=owner))


def vary(c, **keys: Any) -> None:
    """`variant` of the profiles coordinator `c` decides by, in place."""
    c.work, c.owner = variant(Profiles("", c.work, c.owner), **keys)


def work_doc(name: str, **keys: Any) -> dict[str, Any]:
    """The work of the pair `name` as its file would say it, every default written out, for the model to validate."""
    return profiles(name).work.model_dump() | keys


def owner_doc(name: str, **keys: Any) -> dict[str, Any]:
    """The owner of the pair `name`, likewise."""
    return profiles(name).owner.model_dump() | keys
