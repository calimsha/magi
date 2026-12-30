"""The row helpers of the folds. A coverage row is created with the columns every one has (`_cov_create`), and
any other field stays absent until something records it."""
from __future__ import annotations

from .. import lifecycle as LC
from .. import tracks as TR
from ..refusal import Refused
from ..rows import find


def row_hosts(st: dict, mp: dict, ev) -> tuple[str, ...]:
    """The map hosts an admission reads the standing of the row's facets over (`facets.standing`), by the
    host's name: the store loads every host it names."""
    return (TR.host_of(ev.scope_item),)


def _need(st: dict, section: str, key: str, val: object) -> dict:
    """For admissions: the row, refused when there is none."""
    r = find(st.get(section, []), key, val)
    if r is None:
        raise Refused(f"{section}[{val}] not found")
    return r


def _cov_create() -> dict:
    return {"state": LC.UNTOUCHED, "verdict": "not_reached", "note": "", "review": "none"}


def subject(st: dict, si: str, label: str) -> dict:
    """Row `si`'s row of `attempts` under `label` (`state/attempts.py`), created with no try counted."""
    rows = st.setdefault("attempts", [])
    held = next((a for a in rows if a["scope_item"] == si and a["facet"] == label), None)
    if held is None:
        held = {"scope_item": si, "facet": label, "attempts": 0}
        rows.append(held)
    return held
