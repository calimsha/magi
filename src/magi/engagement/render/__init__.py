"""A deliverable as a view over the ledger (ADR-0024): the same ledger and the same selection render the same bytes.

A `Selection` says which accepted findings a document holds, how it groups them and whom it is for. The numbering does
not depend on the audience, so the internal document is the key to the client's. No selection cuts the inventory.

The only prose is the report text the ledger holds, in the views of PROSE. A document lists what of it is missing in
`Rendered.owed` and prints the rest. A client's document that holds an internal name is returned refused, with its hits
and without its text, whoever asked for it."""
from __future__ import annotations

from collections.abc import Callable, Collection
from dataclasses import replace
from typing import TYPE_CHECKING

from magi.engagement.models import has_gateway
from magi.engagement.profile import Audience
from magi.state import engagement_rules as ER
from magi.state import not_tested as NT
from magi.state import paths as P
from magi.state.findings import accepted

from . import client, internal, inventory, planner, scrub
from .model import Hit, RefusedDocument, Rendered, Report, Selection, build, listed, said, some

if TYPE_CHECKING:
    from magi.state.store import EventStore

__all__ = ["AUDIENCE", "PROSE", "Hit", "RefusedDocument", "Rendered", "Selection", "documents", "listed", "planner",
           "render", "said", "some"]

_ADAPTERS: dict[str, Callable[[Report], list[Rendered]]] = {"client": client.documents, "internal": internal.documents}
# The audience each view is rendered for (`engagement.profile.View`).
AUDIENCE: dict[str, Audience] = {client.SUMMARY: "client", client.REPORT: "client", inventory.INVENTORY: "client",
                                 internal.LEDGER: "internal"}
PROSE = frozenset({client.SUMMARY, client.REPORT})      # the views that print the reporter's report text


def _finished(doc: Rendered, slug: str) -> Rendered:
    """A document as it is returned; each one passes here. A client's that holds an internal name is refused: its hits
    and no text."""
    if AUDIENCE[doc.view] != "client":
        return doc
    found = scrub.hits(doc.body, doc.ids, slug)
    return replace(doc, body="", refused=found) if found else doc


def _state(ledger: EventStore, network: ER.Network | None, *, internal: bool) -> tuple[dict, NT.NotTested, P.Paths, ER.Told | None]:
    """The ledger's snapshot, each accepted finding with its instances, what the run did not test, the ways to its ends and, for
    a client, what the ledger shows of the rules of engagement, in one read of the ledger."""
    # the loader imports this package for the views a kind of work may name
    from magi.engagement.loader import load_work
    with ledger.borrowed() as (st, mp):
        held = {f["id"]: f for f in ledger.instances.attached([f for f in st["findings"] if accepted(f)])}
        left, paths = NT.not_tested(ledger, st, mp), P.paths(st, mp)
        rules = None if internal else ER.read(ledger, st, mp, load_work(st["engagement"]["work"]).contact, network,
                                                 has_gateway)
    return {**st, "findings": [held.get(f["id"], f) for f in st["findings"]]}, left, paths, rules


def render(ledger: EventStore, selection: Selection, network: ER.Network | None = None) -> list[Rendered]:
    """The documents `selection` makes of `ledger`, for its audience. `network`: what the pod's gateway recorded."""
    internal = selection.audience == "internal"
    st, left, paths, rules = _state(ledger, network, internal=internal)
    report = build(st, ledger.runs, selection, left=left, paths=paths, ranking=ledger.ranking() if internal else None,
                   inventory=tuple(ledger.inventory.entries()) if internal else (), rules=rules)
    return [_finished(doc, report.slug) for doc in _ADAPTERS[selection.audience](report)]


def documents(ledger: EventStore, selection: Selection, views: Collection[str], network: ER.Network | None = None) -> list[Rendered]:
    """The documents of `ledger` that `views` name, each for its own audience, whatever audience `selection` names.
    There is no inventory while the ledger holds no asset."""
    cut = [v for v in views if v != inventory.INVENTORY]
    made = [doc for audience in dict.fromkeys(AUDIENCE[v] for v in cut)
            for doc in render(ledger, replace(selection, audience=audience), network) if doc.view in cut]
    whole = inventory.document(ledger) if len(cut) < len(views) else None
    return made + ([_finished(whole, ledger.state["engagement"]["slug"])] if whole is not None else [])
