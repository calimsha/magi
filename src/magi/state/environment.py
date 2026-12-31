"""The environment facts: which business object types a live target has and whether the run can create one
there, each the map fact `object:<type>=<state>[|<how it was seen>]`. `docs/architecture/stages.md` tells what
a row does with them (Business object types).

`named` says the type exists; the other states are results. `created`: with the account the session held.
`refused`: to the role of that account, so another role, or a right an accepted finding proves, may still
create one. `impossible`: no account creates one here. A type's state is its newest result: naming it again
takes none back. The states are fixed words, so a lens shows a type without a word of free text."""
from __future__ import annotations

from collections.abc import Iterable, Mapping, Sequence
from typing import Any, Final

from . import rows as RW
from . import tracks as TR
from .refusal import Refused

PREFIX: Final = "object:"                 # the `what` of an environment fact starts with it; the type follows
TYPE_MAX: Final = 32                      # characters of a business object type's slug
NAMED, CREATED, REFUSED, IMPOSSIBLE = "named", "created", "refused", "impossible"
RESULTS: Final = (CREATED, REFUSED, IMPOSSIBLE)
STATES: Final = (NAMED, *RESULTS)

# How a lens words each state: a fixed phrase per state, the only wording of a type's state the planner reads.
WORDS: Final[Mapping[str, str]] = {
    NAMED: "named",
    CREATED: "created",
    REFUSED: "refused for this role",
    IMPOSSIBLE: "impossible in this environment",
}
# What a state tells the session of the row, after its words (the spawn brief's lines).
_ANNOTATION: Final[Mapping[str, str]] = {
    NAMED: "no result is recorded",
    CREATED: "a test that needs one of its own registers it with record_fixture and creates it",
    REFUSED: ("another role may create one; when an accepted finding proves a right or an access that creates one, "
              "register the object with record_fixture(…, capability=\"F-n\") and create it with that finding"),
    IMPOSSIBLE: "no account creates one here: a test that needs one states this limit and does not try again",
}


def fact(type_: str, state: str, how: str = "") -> str:
    """The map fact spec that records business object type `type_` in `state`, observed `how`."""
    return f"{PREFIX}{type_}={state}" + (f"|{how}" if how else "")


def is_object_fact(what: str) -> bool:
    """Whether a map fact's `what` names a business object type (`object:<type>`)."""
    return what.startswith(PREFIX)


def _type(what: str) -> str | None:
    """The business object type fact name `what` names, None when it is not `object:<slug>` within TYPE_MAX."""
    name = what[len(PREFIX):] if is_object_fact(what) else ""
    return name if name and len(name) <= TYPE_MAX and TR.is_slug(name) else None


def check_fact(what: str, value: str) -> None:
    """Refused, naming what does not fit, unless `what=value` follows the environment fact convention."""
    if _type(what) is None:
        raise Refused(f"bad fact {what!r}: a business object type is recorded as {PREFIX}<type>, the type one slug "
                      f"(lower-case words joined by dashes, at most {TYPE_MAX} characters)")
    if value.strip() not in STATES:
        raise Refused(f"bad fact {what}={value!r}: its value is one of {', '.join(STATES)}; how it was seen goes after "
                      f"a `|` ({fact('<type>', CREATED, '<the request and the account>')})")


def recorded(facts: Iterable[Mapping[str, Any]]) -> dict[str, str]:
    """Each business object type `facts` (a fact history, oldest first) name → its state, in the order the types were
    first named. A fact that does not follow the convention is left out."""
    out: dict[str, str] = {}
    for f in facts:
        name, state = _type(str(f.get("what") or "")), str(f.get("value") or "").strip()
        if name is None or state not in STATES:
            continue
        if state in RESULTS or name not in out:
            out[name] = state
    return out


def types(st: Mapping[str, Any], mp: Mapping, si: str) -> dict[str, str]:
    """`types_on` of row `si` by its map."""
    return types_on(st, si, RW.hosts_of(mp, si, limit=1), RW.components(mp))


def types_on(st: Mapping[str, Any], si: str, hosts: Sequence[Mapping], comps: Sequence[dict]) -> dict[str, str]:
    """Row `si`'s business object types → their states, the last result read standing: that of the first of its map hosts
    `hosts` over its map component's over the source repository's, both of `comps`, the map's. Empty for a repository row
    or one of its surfaces."""
    if TR.is_repo(st, TR.host_of(si)):
        return {}
    repo = TR.code_of(st, si)
    source = RW.components_among(st, comps, repo) if repo else []
    own = [*RW.components_among(st, comps, si)[:1], *hosts[:1]]
    return recorded(f for x in (*source, *own) for f in x.get("facts") or [])


def brief_lines(states: Mapping[str, str]) -> list[str]:
    """The spawn brief's environment lines for a row whose types are `states` (`types`): each type, its state and what
    that state tells the session; none for a row whose map names no type."""
    if not states:
        return []
    return ["ENVIRONMENT (business object types of this target, and whether one can be created here):",
            *(f"  {name}: {WORDS[state]} — {_ANNOTATION[state]}" for name, state in states.items())]
