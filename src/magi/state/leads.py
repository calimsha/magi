"""What an import from another engagement brings into this ledger (ADR-0023): `plan` turns each finding the other
engagement's review accepted into a lead on a row of this one, or says why not.

A lead carries the fields of `CARRIED` and names where it was accepted. It carries nothing else of that run: no draft,
evidence path, proof, job id, review note, reviewer or instance. A finding is left out when a carried text reads as a
secret or names an evidence file or a credential reference (`_withheld`), when no row of this engagement goes by it
(`_row`), and when this ledger already records its flaw on that host."""
from __future__ import annotations

from collections.abc import Iterator, Mapping
from dataclasses import dataclass, field

from pydantic import ValidationError

from magi.redaction import secret_place

from . import models as M
from . import rows as RW
from . import tracks as TR
from .findings import LEAD, accepted, findings
from .fold.findings import on_host
from .secret_gate import holds_ref

CARRIED = ("title", "severity", "root_cause", "fix_site", "affected", "preconditions")
_FREE_TEXT = ("title", "affected", "preconditions")     # the carried fields a worker worded


@dataclass(frozen=True)
class Plan:
    """What one import does: the `finding.lead` events it records, the findings whose flaw is `known` here already, and
    those `left` out, each with why. `accepted` counts all three."""
    events: list[dict] = field(default_factory=list)
    known: list[str] = field(default_factory=list)
    left: list[tuple[str, str]] = field(default_factory=list)
    accepted: int = 0


def _texts(value: object) -> Iterator[str]:
    """The strings of one carried value."""
    if isinstance(value, str):
        yield value
    elif isinstance(value, list):
        yield from (x for x in value if isinstance(x, str))


def _withheld(f: Mapping) -> str | None:
    """Why accepted finding `f` is not carried, None when it may be. A fix site is not read for an evidence path, since
    it is a path of the audited repository."""
    for k in CARRIED:
        for text in _texts(f.get(k)):
            if (place := secret_place(text)) is not None:
                return f"its {k.replace('_', ' ')} reads as a secret: {place}"
            if k in _FREE_TEXT and holds_ref(text):
                return f"its {k.replace('_', ' ')} names an evidence file or a credential reference"
    return None


def _row(names: RW.Names, src: Mapping, f: Mapping) -> str | None:
    """The row of this engagement that finding `f` of ledger `src` is placed on: the first that goes by its row there,
    its host or, unless that is a repository, its asset. None when there is none."""
    si = f.get("scope_item") or ""
    tried = [si, TR.host_of(si)] if si else []
    if not si or not TR.is_repo(src, TR.host_of(si)):
        tried += [TR.hostkey(x) for x in (si, f.get("affected") or "") if x]
    return next((row for n in dict.fromkeys(tried) if n and (row := names.owner_of(n)) is not None), None)


def _event(f: Mapping, si: str, ref: str) -> dict:
    """The `finding.lead` of accepted finding `f` of engagement `ref` on row `si`, unrated when its severity is not on
    the scale."""
    carried = {k: f[k] for k in CARRIED if f.get(k) and (k != "severity" or f[k] in M.SEVERITIES)}
    return {"kind": "finding.lead", **carried, "scope_item": si, "lead_from": f"{ref} {f['id']}"}


def plan(src: dict, dst: dict, mp: Mapping, ref: str) -> Plan:
    """The import of ledger snapshot `src`, of engagement `ref`, into this engagement's snapshot `dst` and map `mp`. Of
    two findings with the same flaw on one host here, the first brings the lead."""
    out = Plan(accepted=sum(map(accepted, findings(src))))
    names = RW.Names(dst, mp, vhosts=RW.vhosts(dst))
    seen = {**dst, "findings": list(dst["findings"])}       # this ledger's rows, then the leads already planned
    for f in findings(src):
        if not accepted(f):
            continue
        fid, root, site = str(f["id"]), f.get("root_cause"), f.get("fix_site")
        if not (root or site):
            out.left.append((fid, "it declares neither a root cause nor a fix site"))
        elif (why := _withheld(f)) is not None:
            out.left.append((fid, why))
        elif (si := _row(names, src, f)) is None:
            out.left.append((fid, f"no row of this engagement goes by {f.get('scope_item') or f.get('affected') or '-'}"))
        elif on_host(seen, si, root, site, f.get("affected")):
            out.known.append(fid)
        else:
            ev = _event(f, si, ref)
            try:
                M.FindingLead.model_validate(ev)
            except ValidationError as e:
                out.left.append((fid, f"its {e.errors()[0]['loc'][0]} is not one this ledger records"))
                continue
            out.events.append(ev)
            seen["findings"].append({**ev, "review": LEAD})
    return out
