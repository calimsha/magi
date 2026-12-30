"""The attack chain's links as readers see them: the link statuses, which links stand, and a link's one-line
form.

A link is identified by its `from`, `to` and `via`: recording one again updates its row in place, so its
number, its 1-based place in `attack_chain`, never changes. `docs/architecture/ledger.md` tells what a
standing link counts for (Chain links)."""
from __future__ import annotations

from collections.abc import Mapping
from typing import Literal

LinkStatus = Literal["hypothesis", "confirmed", "failed"]
_NOT_STANDING = frozenset({"hypothesis", "failed"})


def stands(link: dict) -> bool:
    """A confirmed link, or one recorded without a status."""
    return link.get("status") not in _NOT_STANDING


def standing(st: Mapping) -> list[tuple[int, dict]]:
    """The links that stand, each with its number, in the chain's order."""
    return [(n, link) for n, link in enumerate(st.get("attack_chain") or [], 1) if stands(link)]


def fmt_link(n: int, link: dict) -> str:
    """Link `n` on one line: its ends, its technique, the credential reference it used, the finding that makes it and
    its status (each only when it records one)."""
    return (f"{n}. {link['from']} > {link['to']} via {link['via']}"
            + (f" (credential {link['credential']})" if link.get("credential") else "")
            + (f" (finding {link['finding']})" if link.get("finding") else "")
            + (f" [{link['status']}]" if link.get("status") else ""))
