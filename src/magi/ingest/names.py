"""Hostname lists, one name a line, as `subfinder -silent` and `amass enum -passive` write them, read into one
`inventory.upsert` a name. A listed name is an observation of the inventory, never a target.

A line that is not one hostname (an address, a wildcard, a URL, a `host,ip` pair) refuses the whole file (ValueError).
`source` is taken because every parser takes it, and not read: an entry's `sources` name the program (`tool`)."""
from __future__ import annotations

from magi.addresses import address_key
from magi.state import inventory as IV
from magi.state import models as M


def name_key(raw: str) -> str | None:
    """The hostname `raw`, keyed as an inventory asset is; None for what is no hostname, an address included."""
    name = IV.keyed_host(raw)
    return name if name is not None and address_key(name) is None else None


def parse_names(text: str, *, tool: str, source: str = "", confidence: M.Confidence = "medium") -> list[dict]:
    names: dict[str, None] = {}
    for n, line in enumerate(text.removeprefix("\ufeff").split("\n"), 1):
        if not (raw := line.strip()):
            continue
        if (name := name_key(raw)) is None:
            raise ValueError(f"not a {tool} name list: line {n}: {raw[:80]!r} is no hostname")
        names[name] = None
    return [M.InventoryUpsert(asset=name, sources=[tool], confidence=confidence).model_dump(
        exclude={"actor"}, exclude_none=True) for name in names]
