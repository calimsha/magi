"""The attack chain's links, their review standing and their one-line form.

A link is identified by its `from`, `to` and `via`: recording one again updates its row in place, so its
number, its 1-based place in `attack_chain`, never changes. The current review of the finding a link names decides
whether it waits, counts or falls away; no review rewrites a link. docs/architecture/ledger.md tells what counts.
"""
from __future__ import annotations

from collections.abc import Mapping
from typing import Literal, get_args

LinkStatus = Literal["hypothesis", "confirmed", "failed"]
SHOWN_STATUSES = (*get_args(LinkStatus), "waiting")
REACHES = "chain_reaches"       # a row a link that names the other targets it reaches
_NOT_STANDING = frozenset({"hypothesis", "failed", "waiting"})


def links(st: Mapping, *, waiting: bool = False) -> list[tuple[int, dict]]:
    """Numbered links whose findings remain: accepted ones, and with `waiting` those awaiting review, labelled so.
    A link that names no finding waits for none."""
    reviews = {f["id"]: f.get("review") for f in st.get("findings") or ()}
    out = []
    for n, link in enumerate(st.get("attack_chain") or (), 1):
        review = reviews.get(link["finding"], "reject") if link.get("finding") else "accept"
        if review == "accept":
            out.append((n, link))
        elif waiting and review not in ("reject", "lead"):
            out.append((n, {**link, "status": "waiting"}))
    return out


def stands(link: dict) -> bool:
    """A confirmed link, or one recorded without a status, among the links its finding allows."""
    return link.get("status") not in _NOT_STANDING


def crossed(st: Mapping) -> list[dict]:
    """The links recorded as crossed that no rejected finding makes, those that await a review among them, each as
    recorded."""
    chain = st.get("attack_chain") or ()
    return [x for n, _ in links(st, waiting=True) if stands(x := chain[n - 1])]


def ends(link: Mapping) -> tuple[str, str, str]:
    """What identifies a link."""
    return link["from"], link["to"], link["via"]


def reaching(st: Mapping, hop: Mapping) -> dict | None:
    """The row that holds the other targets link `hop` reaches, None when no record of it named one."""
    return next((x for x in st.get(REACHES) or () if ends(x) == ends(hop)), None)


def gains(st: Mapping, hop: Mapping) -> bool:
    """Whether hop `hop`, not recorded yet, crosses to a state that no crossed link leads to: the same state by another
    route, or the same hop again, gives nothing more."""
    known = next((x for x in st.get("attack_chain") or () if ends(x) == ends(hop)), {})
    return stands({"status": hop.get("status") or known.get("status")}) and hop["to"] not in {x["to"] for x in crossed(st)}


def standing(st: Mapping) -> list[tuple[int, dict]]:
    """The links that stand, each with its number, in the chain's order."""
    return [(n, link) for n, link in links(st) if stands(link)]


def fmt_link(n: int, link: dict) -> str:
    """Link `n` on one line: its ends, technique and any credential reference, finding and status."""
    return (f"{n}. {link['from']} > {link['to']} via {link['via']}"
            + (f" (credential {link['credential']})" if link.get("credential") else "")
            + (f" (finding {link['finding']})" if link.get("finding") else "")
            + (f" [{link['status']}]" if link.get("status") else ""))
