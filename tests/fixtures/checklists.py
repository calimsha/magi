"""A checklist corpus written for a test, so that a test of the scan or of the content rules rests on no shipped
checklist, and as much of a coordinator as the scan reads (`Coord`)."""
import itertools
import os
from collections.abc import Iterable, Mapping
from datetime import UTC, datetime
from pathlib import Path
from types import SimpleNamespace
from typing import TYPE_CHECKING, Any, cast

import yaml
from fixtures.ledger_seed import held_grant

from magi.coordinator import checklists as CHK
from magi.coordinator import passes as PS
from magi.engagement.loader import load_owner
from magi.engagement.models import Roe, Scope

if TYPE_CHECKING:
    from magi.coordinator.loop import Coordinator

_MTIME = itertools.count(1)


def decl(id_: str, *, per: str = "row", phase: str = "recon", closes: Any = None, **kw: Any) -> dict:
    """One declaration of a checklist, closed by a `text` fact named after it unless `closes` is given."""
    return {"id": id_, "title": kw.pop("title", f"the {id_} step"), "phase": phase, "per": per,
            "closes": closes if closes is not None else {"fact": id_, "shape": "text"},
            "do": kw.pop("do", f"settle the {id_} step"), **kw}


def _write(p: Path, doc: object) -> None:
    """Write `doc` at `p` with an mtime no earlier write gave a file, so that a stat tells the edit apart."""
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(doc if isinstance(doc, str) else yaml.safe_dump(doc, sort_keys=False))
    t = 1_900_000_000_000_000_000 + next(_MTIME) * 1_000_000
    os.utime(p, ns=(t, t))


def corpus(root: Path, skills: Mapping[str, Iterable[dict] | str], *, live: Iterable[str] = (),
           repository: Iterable[str] = (), facets: Iterable[dict] = (), work: str = "flag-hunt",
           tools: Iterable[str] = ()) -> Path:
    """A content directory under `root`: a `checklist.yaml` per skill (a text is written as it is) and the file of the
    kind of work `work`. Called again, it writes over the last one, and a skill left out keeps its file."""
    content = root / "content"
    for skill, decls in skills.items():
        d = content / "skills" / skill
        (d / "references").mkdir(parents=True, exist_ok=True)
        if not isinstance(decls, str):
            decls = list(decls)
            for x in decls:
                if x.get("ref"):
                    (d / "references" / f"{x['ref']}.md").write_text(f"# {x['ref']}\n")
        _write(d / "checklist.yaml", decls)
    (content / "skills").mkdir(parents=True, exist_ok=True)
    _write(content / "work" / f"{work}.yaml",
           {"checklists": {"live": list(live), "repository": list(repository)},
            "facets": list(facets), "tools": list(tools)})
    return content


class Coord:
    """As much of the coordinator as `checklists.scan` reads. Its writes carry the ledger's grant, as the pass's do;
    what it logs goes to `lines` and the content faults it raises to `faults`."""

    def __init__(self, store, content: Path, *, work: str = "flag-hunt", checklists: list[str] | None = None) -> None:
        self.store = store
        self.rt = SimpleNamespace(content_dir=str(content))
        self.eng = SimpleNamespace(slug="eng", work=work, checklists=checklists, roe=Roe(), scope=Scope())
        self.owner = load_owner("lab")
        self.work = SimpleNamespace(nuclei_tags=[])
        self.settings = SimpleNamespace(value={"admission": "map"}.get)
        self.content_stamp = 0
        self.now = lambda: datetime.now(UTC)
        self.checklist_scan = CHK.ChecklistState()
        self.steps = PS.Steps(cast("Coordinator", self))
        self.lines: list[str] = []
        self.faults: list[str] = []
        self.telemetry = SimpleNamespace(log_once=self.lines.append)

    def log(self, msg: str) -> None:
        self.lines.append(msg)

    def apply_many(self, evs, *, reraise=()) -> None:
        for d in self.store.apply_many(evs, grant=held_grant(self.store)).deltas:
            self.log(f"  ledger: {d}")

    def decide(self, evs, at) -> Any:
        done = self.store.apply_decided([list(evs)], at, grant=held_grant(self.store))
        for d in done.deltas:
            self.log(f"  ledger: {d}")
        return done

    def content_fault(self, why: str) -> None:
        self.faults.append(why)


def scan(c: Coord) -> None:
    CHK.scan(cast("Coordinator", c))
