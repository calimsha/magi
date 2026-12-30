"""The instances of the findings, read from their table. They are no part of the snapshot: a finding of a wide scope has
hundreds, which every process would hold in memory and every write to the finding would copy. The finding's row in the
snapshot has a summary of them instead (`instance_summary`)."""
from __future__ import annotations

import json
from collections.abc import Callable, Collection, Iterable, Mapping, Sequence
from typing import Any, TypeVar

from . import db
from . import findings as F
from .fold import findings as FD

_T = TypeVar("_T")


class Instances:
    """The instances of one ledger. `projected` is called only inside a transaction of `reading`, so both are of one
    head."""

    def __init__(self, reading: Callable[[Callable[[Any], Any]], Any], projected: Callable[[str], Any]) -> None:
        self._reading = reading
        self._projected = projected

    def _run(self, read: Callable[[Any], _T]) -> _T:
        return self._reading(read)

    def of(self, ids: Iterable[str]) -> dict[str, list[dict]]:
        """The instances of each of the findings `ids` that has any, detached ones too, in the order recorded."""
        wanted = list(dict.fromkeys(ids))

        def read(conn: Any) -> dict[str, list[dict]]:
            if not wanted:
                return {}
            out: dict[str, list[dict]] = {}
            for fid, inst in db.instance_rows(conn, "finding IN (SELECT value FROM json_each(?))", (json.dumps(wanted),)):
                out.setdefault(fid, []).append(inst)
            return out
        return self._run(read)

    def attached(self, rows: Sequence[dict]) -> list[dict]:
        """The finding `rows`, those with instances as copies that carry them."""
        held = self.of(f["id"] for f in rows if f.get("instance_summary"))
        return [{**f, db.INSTANCES: held[f["id"]]} if f["id"] in held else f for f in rows]

    def every(self) -> dict[str, list[dict]]:
        def read(conn: Any) -> dict[str, list[dict]]:
            out: dict[str, list[dict]] = {}
            for fid, inst in db.instance_rows(conn):
                out.setdefault(fid, []).append(inst)
            return out
        return self._run(read)

    def owners(self, key: str) -> list[str]:
        """The findings with an instance, or an entry point of one, whose draft is `key` (`rows.ident`)."""
        def read(conn: Any) -> list[str]:
            drafts: FD.InstanceDrafts = self._projected(FD.INSTANCE_DRAFTS)
            return drafts.owners(key)
        return self._run(read)

    def of_draft(self, st: Mapping, key: str) -> tuple[dict, dict] | None:
        """(finding, record) of the instance or entry point whose draft is `key`, in the first finding of `st` that
        holds it, a copy with its instances. A detached one belongs to no finding."""
        held = self.of(self.owners(key))
        rows = [{**f, db.INSTANCES: held[f["id"]]} if f["id"] in held else f for f in st["findings"]]
        return FD.instance_of({"findings": rows}, key)

    def held(self, fid: str) -> list[dict]:
        """The `id`, `scope_item` and `path` of each instance of finding `fid` that is not detached, without reading the
        rest."""
        cols = ("id", "scope_item", "path")

        def read(conn: Any) -> list[dict]:
            return [dict(zip(cols, r, strict=True))
                    for r in db.instance_narrow(conn, cols, "finding = ? AND status != ?", (fid, F.DETACHED))]
        return self._run(read)

    def get(self, fid: str, ids: Collection[str]) -> list[dict]:
        wanted = list(dict.fromkeys(ids))

        def read(conn: Any) -> list[dict]:
            if not wanted:
                return []
            return [i for _, i in db.instance_rows(
                conn, "finding = ? AND id IN (SELECT value FROM json_each(?))", (fid, json.dumps(wanted)))]
        return self._run(read)

    def sketches(self) -> dict[str, list[dict]]:
        """By finding, the fields a filter reads of each instance that is not detached, without reading the rest."""
        cols = ("scope_item", "path", "draft", "artifact")

        def read(conn: Any) -> dict[str, list[dict]]:
            out: dict[str, list[dict]] = {}
            for r in db.instance_narrow(conn, ("finding", *cols), "status != ?", (F.DETACHED,)):
                out.setdefault(r[0], []).append(dict(zip(cols, r[1:], strict=True)))
            return out
        return self._run(read)

    def owner(self, rid: str) -> str | None:
        """The finding with the instance, or the entry point of one, whose id is `rid`. The entry points of a finding's
        own draft are on its row and not found here."""
        def read(conn: Any) -> str | None:
            drafts: FD.InstanceDrafts = self._projected(FD.INSTANCE_DRAFTS)
            return drafts.owner(rid)
        return self._run(read)

    def ids(self, si: str | None = None) -> set[str]:
        """The ids of the instances and of their entry points, recorded for row `si` or for any."""
        def read(conn: Any) -> set[str]:
            rows: FD.InstanceRows = self._projected(FD.INSTANCE_ROWS)
            return rows.ids(si)
        return self._run(read)

    def count(self) -> int:
        return self._run(lambda conn: int(conn.execute("SELECT count(*) FROM finding_instances").fetchone()[0]))
