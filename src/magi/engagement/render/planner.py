"""The planner's view: the active standing orders, the planner's current picture and every earlier one, newest first, as
one Markdown document read from the ledger alone.

It is internal and no deliverable. Its file lies outside `renders/`, whose every file the web lists as a cut of the
report, and close-out ships only the documents of the deliverable set and the evidence they cite."""
from __future__ import annotations

from typing import TYPE_CHECKING

from magi.state import standing as SD

if TYPE_CHECKING:
    from magi.state.store import EventStore

VIEW_FILE = "planner-internal.md"
HEAD = "INTERNAL, no deliverable: the operator's standing orders and the planner's picture, never to hand on."


def _quoted(text: str) -> list[str]:
    return [f"> {line}".rstrip() for line in text.splitlines()]


def view(ledger: EventStore) -> tuple[str, int]:
    """The view and the ledger position it is of. A picture recorded after that position is not in it."""
    st = ledger.state
    at = int(st["last_seq"])
    pics, current = SD.pictures(ledger, at), SD.picture(st)
    out = [HEAD, "", f"Rendered from the ledger at position #{at}.", "", "# Standing orders", ""]
    for o in SD.active(st):
        on = f", on {', '.join(o['rows'])}" if o.get("rows") else ""
        out += [f"## {o['id']}, the {SD.author(o)}'s{on}, recorded {o['ts']}", "", *_quoted(o["text"]), ""]
    if not SD.active(st):
        out += ["No standing order is active.", ""]
    out += ["# The picture", ""]
    if current is None:
        out += ["The planner has no picture" + (": the operator reset it." if pics else "."), ""]
    for i, e in enumerate(pics):
        if i == int(current is not None):
            out += ["# Earlier pictures", ""]
        out += [f"## Picture #{e['seq']}, {e['ts']}", "", *_quoted(e["text"]), ""]
    return "\n".join(out).rstrip() + "\n", at
