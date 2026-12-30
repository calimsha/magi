"""smbmap CSV (`--csv FILE`), a listing or a recursive one, read into one `shares.upsert` a host: the shares the run
listed and what its identity could do on each. The file does not say who that was, so the caller does (`identity`).
Where it is unknown a share is recorded by its name alone.

No comment and no path is read. A malformed row refuses the whole file (ValueError)."""
from __future__ import annotations

import csv
import io

from magi.state import models as M

from .directory import Shares, host, run_identity, unbom

# (read, write)
_PRIVS = {"READ_ONLY": (True, False), "READ_WRITE": (True, True), "NO_ACCESS": (False, False)}
_COLUMNS = ("Host", "Share", "Privs")


def parse_smbmap_csv(text_: str, *, source: str = "", confidence: M.Confidence = "high",
                     identity: str | None = None) -> list[dict]:
    who = run_identity(identity)
    try:
        rows = csv.DictReader(io.StringIO(unbom(text_)))
        header = rows.fieldnames or []
        if missing := [c for c in _COLUMNS if c not in header]:
            raise ValueError(f"not smbmap CSV: the header has no {', '.join(missing)} column")
        shares = Shares()
        for n, row in enumerate(rows, 2):
            raw_host, share, privs = (row.get(c) for c in _COLUMNS)
            if raw_host is None or share is None or privs is None:
                raise ValueError(f"not smbmap CSV: row {n} lacks a Host, Share or Privs value")
            if privs.strip() not in _PRIVS:
                raise ValueError(f"not smbmap CSV: row {n}: Privs {privs[:40]!r} is none of {', '.join(_PRIVS)}")
            if host(raw_host) is None:
                raise ValueError(f"not smbmap CSV: row {n}: Host {raw_host[:80]!r} is no IP address or hostname")
            read, write = _PRIVS[privs.strip()]
            shares.add(raw_host, share, identity=who, read=read, write=write)
    except csv.Error as e:
        raise ValueError(f"not smbmap CSV: {e}") from None
    return shares.events(source=source, confidence=confidence)
