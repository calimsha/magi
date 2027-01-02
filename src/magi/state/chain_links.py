"""The attack chain's links, their review standing and their one-line form.

A link is identified by its `from`, `to` and `via`: recording one again updates its row in place, so its
number, its 1-based place in `attack_chain`, never changes. The current review of the finding a link names decides
whether it waits, counts or falls away; no review rewrites a link. docs/architecture/ledger.md tells what counts.
"""
from __future__ import annotations

import json
from collections.abc import Collection, Mapping
from typing import Literal, get_args

LinkStatus = Literal["hypothesis", "confirmed", "failed"]
SHOWN_STATUSES = (*get_args(LinkStatus), "waiting")
REACHES = "chain_reaches"       # a row a link that names the other targets it reaches
ENDS = "chain_ends"             # … and one a link that names its ends by their fields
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


def crossed(st: Mapping) -> list[tuple[int, dict]]:
    """The links recorded as crossed that no rejected finding makes, those that await a review among them, each with its
    number and as recorded."""
    chain = st.get("attack_chain") or ()
    return [(n, x) for n, _ in links(st, waiting=True) if stands(x := chain[n - 1])]


def ends(link: Mapping) -> tuple[str, str, str]:
    """What identifies a link."""
    return link["from"], link["to"], link["via"]


def reaching(st: Mapping, hop: Mapping) -> dict | None:
    """The row that holds the other targets link `hop` reaches, None when no record of it named one."""
    return next((x for x in st.get(REACHES) or () if ends(x) == ends(hop)), None)


def ended(st: Mapping) -> dict[tuple[str, str, str], dict]:
    """The row that holds the ends of each link, by what identifies it; an older ledger's links, whose ends are free texts, have none."""
    return {ends(x): x for x in st.get(ENDS) or ()}


def loose(st: Mapping) -> list[tuple[int, dict]]:
    """Those of `links` that join nothing: an older ledger's, whose ends are free texts."""
    have = ended(st)
    return [(n, x) for n, x in links(st) if ends(x) not in have]


def gains(st: Mapping, hop: Mapping) -> bool:
    """Whether hop `hop`, not recorded yet, crosses to a state that no crossed link leads to: the same state by another
    route, or the same hop again, gives nothing more."""
    known = next((x for x in st.get("attack_chain") or () if ends(x) == ends(hop)), {})
    return stands({"status": hop.get("status") or known.get("status")}) and hop["to"] not in {x["to"] for _, x in crossed(st)}


def key_of(link: Collection[str]) -> str:
    """What `ends` gives as one text, as the projections keep it."""
    return json.dumps([*link], ensure_ascii=False)


def numbered(st: Mapping) -> dict[str, tuple[int, dict]]:
    """Each link by its `key_of`, with its number."""
    return {key_of(ends(x)): (n, x) for n, x in enumerate(st.get("attack_chain") or (), 1)}


def taken_back(st: Mapping, keys: Collection[str]) -> dict[str, int]:
    """Those of the links `keys` (`key_of`) that were recorded as failed, each with its number."""
    return {key: n for key, (n, x) in numbered(st).items() if key in keys and x.get("status") == "failed"} if keys else {}


def standing(st: Mapping) -> list[tuple[int, dict]]:
    """The links that stand, each with its number, in the chain's order."""
    return [(n, link) for n, link in links(st) if stands(link)]


def fmt_link(n: int, link: dict) -> str:
    """Link `n` on one line: its ends, technique and any credential reference, finding and status."""
    return (f"{n}. {link['from']} > {link['to']} via {link['via']}"
            + (f" (credential {link['credential']})" if link.get("credential") else "")
            + (f" (finding {link['finding']})" if link.get("finding") else "")
            + (f" [{link['status']}]" if link.get("status") else ""))
