"""Fixtures and the removal of cleanup items: what a fixture is, which row holds it, which gate a state change
on it raises and whose decision a removal is. `docs/architecture/worker-tools.md` (Fixtures and removals) and
`docs/architecture/ledger.md` (Cleanup items and fixtures) tell the rules.

A fixture is an object a worker registers before it creates it on its target, a cleanup item from then on. Its
id comes from a namespace of its own (`fx-N`), so the id is what says an item is a fixture. The removal of any
other artifact is a `destructive` step and the operator's decision, since nothing in the ledger shows the run
made what it deletes; what is no artifact (a changed state, a capability, a session) its worker undoes."""
from __future__ import annotations

import re
from collections.abc import Callable, Mapping, Sequence
from typing import Any, Final

from . import gate_ask as GA
from . import gates as GT
from . import models as M
from .rows import find, same_target

ID_RE: Final = re.compile(r"fx-[1-9][0-9]*")
ARTIFACT: Final[M.CleanupKind] = "artifact"       # the cleanup kind of an object left on a target
GATE_KIND: Final[M.GateKind] = "destructive"      # the gate kind a removal gate records
FACT: Final = "cleanup"                # the fact of a removal gate: the id of the cleanup item it asks about
CHANGE_GATE_KIND: Final[M.GateKind] = "state-change-own"   # the gate kind of a state change on a fixture of its row
CHANGE_FACT: Final = GA.FIXTURE        # the fact of that gate: the id of the fixture it acts on
# whose decision the removal of a cleanup item is (`removal`): its worker's, or the operator's through its gate
FREE: Final = "free"
APPROVED: Final = "approved"
DENIED: Final = "denied"
UNDECIDED: Final = "undecided"
# the gate kinds whose approval covers a step of each kind that a command shows (`approved`): who may destroy may change
_COVERED_BY: Final[Mapping[str, tuple[M.GateKind, ...]]] = {
    "state-change": ("state-change", CHANGE_GATE_KIND, GATE_KIND), GATE_KIND: (GATE_KIND,)}
_SCHEME = re.compile(r"\bhttps?://", re.IGNORECASE)


def is_id(value: object) -> bool:
    """Whether `value` is a fixture id (`fx-N`)."""
    return isinstance(value, str) and ID_RE.fullmatch(value) is not None


def is_fixture(item: Mapping[str, Any]) -> bool:
    """Whether cleanup item `item` is a fixture: its id is a fixture id."""
    return is_id(item.get("id"))


def next_id(st: Mapping[str, Any]) -> str:
    """The id the next fixture takes: `fx-N`, N its place among the fixtures (a cleanup item is never removed)."""
    return f"fx-{sum(map(is_fixture, st.get('cleanup', []))) + 1}"


def cleanup_of(ev: M.FixtureAdd, fid: str) -> M.CleanupAdd:
    """The cleanup item fixture `fid` is from its registration `ev`: an open artifact, the target's when its author
    cannot remove it, else the run's."""
    return M.CleanupAdd(id=fid, what=ev.what, where=ev.where, cleanup_kind=ARTIFACT,
                        owner="target" if ev.removable is False else "us", removal=ev.removal,
                        scope_item=ev.scope_item, created_by=ev.created_by, host=ev.host, actor=ev.actor)


def stays(item: Mapping[str, Any]) -> bool:
    """Whether fixture `item` stays on the target: its author cannot remove it (`cleanup_of`)."""
    return item.get("owner") == "target"


def get(st: Mapping[str, Any], fid: str) -> dict | None:
    """The fixture with id `fid`, None when there is none."""
    return find(st.get("cleanup", []), "id", fid) if is_id(fid) else None


def registered(st: Mapping[str, Any], si: str, fid: str) -> dict | None:
    """Fixture `fid` when it is registered on row `si` and still owed (not removed, not waived), else None: whether
    a session on `si` that names `fid` names an object of its own row that is on the target."""
    item = get(st, fid)
    owed = item is not None and item.get("scope_item") == si and item.get("status") in M.CLEANUP_OWED
    return item if owed else None


def removes(st: Mapping[str, Any], mp: Mapping[str, Any], si: str, named: Sequence[str],
            of: Callable[[Mapping[str, Any]], bool] = is_fixture) -> bool:
    """Whether the items `of` that are registered on row `si` and still owed, its fixtures where nothing is said, spell each of `named`,
    all that a command says of what it removes, whole in their removal or their note; a URL on the host a fixture stands on by its
    path alone too."""
    told = [(_SCHEME.sub("", " ".join(f"{x.get('removal') or ''} {x.get('note') or ''}".split())),
             [same_target(st, mp, host) for host in [e["host"] for e in x.get("elsewhere") or ()] or [si]])
            for x in st.get("cleanup") or () if x.get("scope_item") == si and x.get("status") in M.CLEANUP_OWED and of(x)]

    def spells(text: str, form: str) -> bool:
        return re.search(rf"(?<![\w./-]){re.escape(form)}(?![\w/-]|\.\w)", text) is not None

    def spelled(word: str) -> bool:
        bare = _SCHEME.sub("", " ".join(word.split()))
        host, _, path = bare.partition("/") if _SCHEME.match(word) else ("", "", "")
        return any(spells(text, bare) or bool(path) and any(own(host) for own in stands) and spells(text, f"/{path}")
                   for text, stands in told)
    return bool(named) and all(map(spelled, named))


def approved(st: Mapping[str, Any], history: GT.History, si: str, kind: str, build: str = "") -> bool:
    """Whether an approval covers a step of `kind` that a command on row `si` shows: one that the row's stage in course asked, or
    the one that stands of `build`, the CVE of the build whose own files show the step. One that names items does while a fixture
    among them is owed, so that of another item's removal covers none, and none does once the operator ended what it names."""
    def covers(g: Mapping[str, Any]) -> bool:
        ids = GA.items(g)
        return ((not ids or any(registered(st, si, x) is not None for x in ids))
                and "denied" not in GA.turns(st, g, GA.rulings(history, g)).values())
    word = GA.stands(history, GA.BUILD, build, si) if build else None
    if word is not None and word.status == "approved" and word.kind in _COVERED_BY[kind]:
        return True
    return any(g["kind"] in _COVERED_BY[kind] and covers(g) for g in history.approvals(si, GT.stage_in_course(st, si)))


def names(st: Mapping[str, Any]) -> list[tuple[str, str]]:
    """(name, address) of each name a fixture still owed gives a host, as registered."""
    return [(n["name"], n["address"]) for x in st.get("cleanup") or () if x["status"] in M.CLEANUP_OWED for n in x.get("names") or ()]


def change_refusal(st: Mapping[str, Any], si: str, fid: object) -> str | None:
    """Why a state change that names `fid` (one fixture id, or a list of them) is no change of fixtures registered on
    row `si` and still owed; None when it is."""
    if isinstance(fid, list) and fid:
        return next((why for x in fid if (why := change_refusal(st, si, x)) is not None), None)
    item = get(st, fid) if isinstance(fid, str) else None
    if item is None:
        return (f"{fid!r} names no fixture: fixture is the id record_fixture replied with (fx-N) for an object you "
                "registered on your target")
    if registered(st, si, item["id"]) is not None:
        return None
    if item.get("scope_item") != si:
        return f"{fid} is a fixture another target registered, not yours: it is not your object to change"
    return (f"{fid} is {item.get('status')} and owed no more: a state change on a fixture names one of yours that is "
            "still owed (open or unresolved)")


def removal(item: Mapping[str, Any]) -> str:
    """Whose decision the removal of cleanup item `item` is: FREE (its worker's: a fixture, or an item that is no
    artifact), else the operator's, through the item's removal gate: APPROVED, DENIED, or UNDECIDED."""
    if is_fixture(item) or item.get("kind") != ARTIFACT:
        return FREE
    return item.get("removal_decision") or UNDECIDED


def removal_refusal(item: Mapping[str, Any]) -> str | None:
    """Why the ledger does not take a worker's removal of cleanup item `item` (`removal`); None when it does."""
    standing = removal(item)
    if standing in (FREE, APPROVED):
        return None
    if standing == DENIED:
        return (f"the operator denied the removal of {item['id']}: it stays on the target as it is, and what became of "
                "it goes in your hand-back")
    return (f"{item['id']} is an artifact that is no registered fixture: nothing in the ledger shows the run made what "
            "its removal deletes, so removing it is a destructive step the operator decides, and it is recorded "
            "resolved only once its removal gate is approved")


def removal_gate(si: str, item: Mapping[str, Any], how: str = "") -> dict[str, Any]:
    """The gate.open that asks the operator for the removal of cleanup item `item` of row `si`; `how`: the
    asking worker's own words for the removal."""
    asked = f" — the handler asks: {' '.join(how.split())}" if how.strip() else ""
    step = (f"remove {item['id']}, an artifact that is no registered fixture: {item.get('what')} @ "
            f"{item.get('where') or '-'} -> {item.get('removal') or 'no removal recorded'}{asked} — approve: the handler "
            "removes exactly this and records it resolved; deny: it stays on the target as it is")
    return GA.gate(GATE_KIND, si, step, **{FACT: item["id"]})


def carried(st: Mapping[str, Any], history: GT.History, cred: Mapping[str, Any]) -> GA.Word | None:
    """The decision that carries to test account `cred` from the fixture it was recorded as. A denial carries
    to every account recorded as the fixture, an approval to the first alone, while the fixture is owed."""
    si, fid = cred.get("owner"), cred.get("fixture")
    if not si or not fid:
        return None
    word = GA.stands(history, GA.FIXTURE, fid, si)
    if word is None or word.status == "denied":
        return word
    first = next(c["cred"] for c in st["cred_approvals"] if (c.get("owner"), c.get("fixture")) == (si, fid))
    return word if first == cred["cred"] and registered(st, si, fid) is not None else None


def change_gate(si: str, items: Sequence[Mapping[str, Any]], step: str, types: Sequence[str] = ()) -> dict[str, Any]:
    """The gate.open of a state change on fixtures `items` of row `si`, `step` the asking worker's words for
    it and `types` the types of object that stay on the target it asks about (`gate_ask.STAYS`)."""
    on = "; ".join(f"{x['id']}, a registered fixture of this target: {x.get('what')} @ {x.get('where') or '-'}"
                   + (f", which its author cannot remove ({x.get('removal')})" if stays(x) else "")
                   for x in sorted(items, key=lambda x: str(x["id"])))
    ids = sorted(str(x["id"]) for x in items)
    asks = {GA.STAYS: sorted(types)} if types else {}
    return GA.gate(CHANGE_GATE_KIND, si, f"{' '.join(step.split())} — on {on}") | {
        "facts": {CHANGE_FACT: ids[0] if len(ids) == 1 else ids, **asks}}


def gate_item(g: Mapping[str, Any]) -> str | None:
    """The id of the cleanup item gate `g` asks the removal of (its `cleanup` fact); None for any other gate."""
    named = (g.get("facts") or {}).get(FACT)
    return named if g.get("kind") == GATE_KIND and isinstance(named, str) else None


def open_gate(st: Mapping[str, Any], item: Mapping[str, Any]) -> dict | None:
    """The open gate, pending or decided, that asks for the removal of cleanup item `item`; None when none is open."""
    return next((g for g in GT.of(st, kind=GATE_KIND) if gate_item(g) == item["id"]), None)


def gated_item(st: Mapping[str, Any], g: Mapping[str, Any]) -> dict | None:
    """The cleanup item whose removal gate `g` decides: the item it names (`gate_item`) when that item is on the
    gate's own row and its removal is the operator's decision (`removal`), else None."""
    named = gate_item(g)
    item = find(st.get("cleanup", []), "id", named) if named else None
    if item is None or item.get("scope_item") != g.get("handler") or removal(item) == FREE:
        return None
    return item
