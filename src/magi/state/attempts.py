"""What was tried on a coverage row's subjects: the `attempts` section and its one reading.
`docs/architecture/stages.md` tells the outcomes and the caps (Attempts and facets).

A row of `attempts` is one coverage row's subject under the label its records gave it: a facet's id, or a
success condition in words, which no facet need hold. A facet is matched to the rows that name it by its id or
by a name that compares equal; what that means for the facet (closed, waiting, open) is `facets.standing`'s. A
row that names no facet of its coverage row (`loose`) is a session's own subject: tried and counted, and
blocking nothing. The attempt ceiling counts the tries of all the subjects of a row, and a `structural`
outcome is none."""
from __future__ import annotations

import re
from collections.abc import Iterable, Mapping
from typing import Any, NamedTuple

from .frozen import rows_by

# Who raised a row's attempt ceiling, by the reason its grant records (`fold/coverage.py::_grant`): the operator's
# approval of the row's attempt-ceiling gate, or the ctf gate policy's (`coordinator/policy.py::open_gate_policy`).
CEILING_GRANTORS = {"operator": "the operator", "policy": "the ctf gate policy"}
SECTION = "attempts"


def of(st: Mapping, si: str) -> list[dict]:
    """Row `si`'s rows of `attempts`, in the order first recorded."""
    return list(rows_by(st.get(SECTION) or (), "scope_item", si))


def same_name(a: str, b: str) -> bool:
    """Two subject names compare without case and surplus spaces, a CVE-shaped one canonical: a comparison finds a
    subject and never merges two."""
    return _norm(a) == _norm(b)


_SPACES = re.compile(r"\s+")


def _norm(name: str) -> str:
    return _SPACES.sub(" ", facet_name(name.strip())).casefold()


def names(a: Mapping, f: Mapping) -> bool:
    """Row `a` of `attempts` names facet `f`: by its id, or by a name that compares equal to the facet's."""
    label = a.get("facet") or ""
    return label == f.get("id") or same_name(label, f.get("name") or "")


def on(st: Mapping, si: str, f: Mapping) -> dict:
    """What was recorded of facet `f` of row `si`: its rows of `attempts` read as one (`merged`), {} when none."""
    return merged(a for a in of(st, si) if names(a, f))


def labelled(st: Mapping, si: str, label: str) -> dict:
    """What was recorded of row `si`'s subject `label`, compared as a name (`same_name`), {} when nothing."""
    return merged(a for a in of(st, si) if same_name(a.get("facet") or "", label))


def loose(st: Mapping, si: str, facets: Iterable[Mapping]) -> list[dict]:
    """Row `si`'s rows of `attempts` that name none of `facets` (the row's): a session's own subjects."""
    if not (rows := of(st, si)):
        return []
    held = [(f.get("id"), _norm(f.get("name") or "")) for f in facets]     # as `names` compares, each name read once
    ids, called = {i for i, _ in held}, {name for _, name in held}
    return [a for a in rows if (label := a.get("facet") or "") not in ids and _norm(label) not in called]


_SUMS = ("attempts", "advanced")
_NEWEST = ("exhausted", "achieved_after")
_LISTS = ("accounts", "cves")
_DATED = ("answer", "said")


def merged(rows: Iterable[Mapping]) -> dict:
    """Rows of `attempts` that name one subject, by id or by name, read as one: tries summed, positions,
    answer and "does not apply" the newest, accounts and CVEs once each, any other field the last row's."""
    held = list(rows)
    if len(held) < 2:
        return dict(held[0]) if held else {}
    out: dict[str, Any] = {}
    for a in held:
        for k, v in a.items():
            if k in _SUMS:
                out[k] = out.get(k, 0) + (v or 0)
            elif k in _NEWEST:
                out[k] = v if out.get(k) is None else max(out[k], v) if v is not None else out[k]
            elif k in _LISTS:
                out[k] = [*out.get(k, ()), *(x for x in v or () if x not in out.get(k, ()))]
            elif k in _DATED:
                if v and (out.get(k) is None or v.get("after", 0) >= out[k].get("after", 0)):
                    out[k] = v
            else:
                out[k] = v
    return out


def after(a: Mapping, key: str, since: int) -> bool:
    """What `a` records at `key` (`exhausted`, `achieved_after`) came after position `since`. Both hold the
    position before their own record, so an equal one came after."""
    at = a.get(key)
    return at is not None and at >= since


def achieved(a: Mapping, since: int = 0) -> bool:
    """An achieved attempt was recorded on `a` after position `since` (a reopen's: `facets.since`)."""
    return bool(a.get("achieved")) and after(a, "achieved_after", since)


def exhausted(a: Mapping, since: int = 0) -> bool:
    """`a` was last exhausted after position `since`: no attempt closes it until something reopens it."""
    return after(a, "exhausted", since)


def effective_cap(st: dict, row: dict) -> int:
    """per_target_attempt_cap + every un-consumed grant (a credential's or the planner's revisit, an approved
    attempt-ceiling gate)."""
    base = st["control"]["per_target_attempt_cap"]
    bonus = sum(g.get("budget", 0) for g in row.get("revisits", []) if not g.get("consumed"))
    return base + bonus


def used(st: Mapping, si: str) -> int:
    """The tries counted on row `si`: the sum over its subjects."""
    return sum(int(a.get("attempts") or 0) for a in of(st, si))


def used_by_row(st: Mapping) -> dict[str, int]:
    """The tries counted on every row that has any (`used` for all rows at once), from one pass."""
    out: dict[str, int] = {}
    for a in st.get(SECTION) or ():
        if n := int(a.get("attempts") or 0):
            out[a["scope_item"]] = out.get(a["scope_item"], 0) + n
    return out


def tried(a: Mapping) -> bool:
    """`a` holds an attempt, of any outcome (an answer or a "does not apply" alone is none)."""
    return any(a.get(k) for k in ("attempts", "kind", "advanced", "achieved"))


def tried_on(st: Mapping, si: str) -> bool:
    """An attempt was recorded on row `si` (`tried`)."""
    return any(tried(a) for a in of(st, si))


def advances(st: Mapping, si: str) -> int:
    """The `advanced` attempts recorded on row `si`, over all its subjects: past `per_target_attempt_cap` of them an
    advanced attempt is counted (`fold/handlers.py::_attempt`)."""
    return sum(int(a.get("advanced") or 0) for a in of(st, si))


class Ceiling(NamedTuple):
    """A row's counted attempts (`used`) against its attempt ceiling (`cap`, `effective_cap`)."""
    used: int
    cap: int

    @property
    def reached(self) -> bool:
        """The row is at its ceiling: a fresh stage waits for its budget gate."""
        return self.used >= self.cap


def attempt_ceiling(st: dict, row: dict) -> Ceiling:
    """`row`'s counted attempts against its attempt ceiling."""
    return Ceiling(used(st, row["scope_item"]), effective_cap(st, row))


# A CVE id inside a name or given alone (any case, `-`/`_`/space separators): recorded canonical `CVE-YYYY-N`. Its digits
# are ASCII; one that a digit of any script follows is no id.
_CVE_FACET_RE = re.compile(r"\s*cve[\s_-]*([0-9]{4})[\s_-]*([0-9]{4,7})\s*", re.IGNORECASE)
_CVE_IN_NAME_RE = re.compile(r"(?<![A-Za-z0-9])cve[\s_-]*([0-9]{4})[\s_-]*([0-9]{4,7})(?!\d)", re.IGNORECASE)


def facet_name(name: str) -> str:
    """A subject's name as recorded: a CVE-shaped one canonical (`CVE-2021-41773`), any other as given (free text)."""
    m = _CVE_FACET_RE.fullmatch(name)
    return f"CVE-{m.group(1)}-{m.group(2)}" if m else name


def canonical_cve(text: str) -> str | None:
    """`text` as one CVE id in canonical form `CVE-YYYY-NNNN`, None when it is no single CVE id."""
    m = _CVE_FACET_RE.fullmatch(text)
    return f"CVE-{m.group(1)}-{m.group(2)}" if m else None


def tried_cve(label: str, cve: str | None) -> str | None:
    """The CVE a try under `label` that gives `cve` is of, canonical: that one, else the one id the label holds. None for a
    `cve` that is no CVE id, and for a label that holds none or several."""
    if cve is not None:
        return canonical_cve(cve)
    held = facet_cves(label)
    return held[0] if len(held) == 1 else None


def cves_of(a: Mapping) -> list[str]:
    """The CVEs row `a` of `attempts` is of: those its attempts named (`cves`) and the one its label is."""
    own = canonical_cve(a.get("facet") or "")
    return [*(a.get("cves") or ()), *([own] if own is not None else ())]


def facet_cves(name: str) -> list[str]:
    """The canonical CVE ids a subject's name holds, each once, in the order they appear."""
    return list(dict.fromkeys(f"CVE-{m.group(1)}-{m.group(2)}" for m in _CVE_IN_NAME_RE.finditer(name)))
