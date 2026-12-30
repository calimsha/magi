"""The engagements as the client lists them: the index, the Archive list, what the form of a new engagement offers, and
an engagement's next command. Creating, starting, stopping, archiving, restoring and deleting are registry commands. The
index blocks: a row's pod status may ask Docker."""
from __future__ import annotations

from collections.abc import Mapping
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, get_args

from pydantic import ValidationError

from magi.clock import parse_compact, parse_stamp, utc_stamp
from magi.engagement.hostlist import LIST_MAX
from magi.engagement.layout import archive_ref, engagements
from magi.engagement.loader import (
    host_name_hint,
    load_owners,
    load_works,
    parse_scope_line,
)
from magi.engagement.models import Deliverable, ScopeEntry
from magi.engagement.settings import SPECS
from magi.state import DB_NAME
from magi.state.db import LEDGER_FAILURES, recorded_pair
from magi.state.modes import Mode, Owner, Pair

from .tabs.findings import grouped
from .viewmodels import engagements_rows

# the registry commands `next_command` picks from
ROW_COMMANDS = ("start", "stop", "pod-up")
ERROR_MAX = 160              # characters of a refused ledger's reason on a page: the whole of `db.LedgerTooOld`'s
LEDGER_FILES = "the ledger's files could not be opened or read"     # an OSError's own text names absolute paths


def ago(ts: str | None, now: datetime | None = None) -> dict[str, str] | None:
    """A timestamp as `{"rel": "4 h ago", "iso": "2026-10-09T14:57:49Z"}`. Takes ISO 8601 or the archive stamp
    `20261009T123335Z`; None when absent or unparseable."""
    if not ts:
        return None
    when = parse_compact(ts) if "-" not in ts else parse_stamp(ts)
    if when is None:
        return None
    iso = utc_stamp(when)
    secs = int(((now or datetime.now(UTC)) - when).total_seconds())
    if secs < 0:
        rel = "just now" if secs > -60 else iso[:10]
    elif secs < 60:
        rel = "just now"
    elif secs < 3600:
        rel = f"{secs // 60} min ago"
    elif secs < 86400:
        rel = f"{secs // 3600} h ago"
    elif secs < 60 * 86400:
        rel = f"{secs // 86400} d ago"
    else:
        rel = iso[:10]
    return {"rel": rel, "iso": iso}


def next_command(alive: bool, pod_status: str, acts: dict[str, dict[str, Any]]) -> dict[str, Any]:
    """The command an engagement's line and header lead with, `a` its availability record. A run needs the pod, so Pod
    up comes before Start, which `then` holds."""
    if alive:
        return {"a": acts["stop"], "label": "Stop"}
    if pod_status != "running":
        return {"a": acts["pod-up"], "label": "Pod up", "then": acts["start"]}
    return {"a": acts["start"], "label": "Start"}


def ledger_error(e: Exception) -> str:
    """What a ledger's read raised, for the operator, without the paths that the text of an `OSError` names."""
    return f"{type(e).__name__}: {LEDGER_FILES if isinstance(e, OSError) else str(e)[:ERROR_MAX]}"


def _pair(d: Path) -> dict[str, str | None]:
    """The engagement's `work` and `owner` as its ledger records them, `?` for each it does not give; `error`: why the
    ledger does not read."""
    unread: dict[str, str | None] = {"work": "?", "owner": "?", "error": None}
    try:
        pair = recorded_pair(d / DB_NAME)
    except LEDGER_FAILURES as e:
        return {**unread, "error": ledger_error(e)}
    return unread | (pair._asdict() if pair else {})


def archived_rows(root: Path) -> list[dict[str, Any]]:
    """One row per archived engagement, the most recently archived first."""
    rows: list[dict[str, Any]] = [{"type": t, **_pair(d), "name": name, "slug": ref[0], "when": ago(ref[1])}
                                  for t, name, d in engagements(root, archived=True) if (ref := archive_ref(name))]
    rows.sort(key=lambda r: r["when"]["iso"] if r["when"] else "", reverse=True)
    return rows


def creation_model(rows: list[dict[str, Any]]) -> dict[str, Any]:
    """What the form of a new engagement offers. `rows`: the engagements there are. The form opens on the pair of the
    one worked on last, else on a flag hunt on a lab. `list_max`: the bytes a list of hosts holds at most."""
    works = [{"name": n, "description": w.description, "scope_kinds": list(w.scope_kinds),
              "per_finding": w.per_finding is not None, "depth": {o: w.depth_for(o) for o in get_args(Owner)}}
             for n, w in load_works().items()]
    owners = [{"name": n, "dir": o.directory, "description": o.description, "default_mode": o.default_mode,
               "modes": list(o.modes_allowed)} for n, o in load_owners().items()]
    worked = [(w["iso"], Pair(e["work"], e["owner"])) for e in rows if e["work"] != "?" and (w := ago(e["last_event"]))]
    opens = max(worked, key=lambda x: x[0])[1] if worked else Pair("flag-hunt", "lab")
    return {"works": works, "owners": owners, "default": opens._asdict(), "taken": [f"{e['type']}/{e['slug']}" for e in rows],
            "modes": sorted({m for o in owners for m in o["modes"]}) or list(get_args(Mode)),
            "depth": SPECS["roe.depth"],
            "platform": SPECS["deliverable.platform"], "platform_default": Deliverable().platform,
            "ineligible": SPECS["roe.ineligible"], "list_max": LIST_MAX}


def scope_preview(work: str, lines: list[str]) -> list[dict[str, Any]]:
    """How each scope line of the creation form reads, as `new` would read it. `allowed`: the kind of work `work` takes
    the line's kind; `error`: why the line does not read."""
    kind = load_works().get(work)
    out: list[dict[str, Any]] = []
    for line in lines:
        row: dict[str, Any] = {"line": line, "kind": None, "value": None, "commit": None, "first": False,
                               "hint": "", "error": "", "allowed": True}
        try:
            ent = parse_scope_line(line)
            ScopeEntry.model_validate(ent)
        except ValidationError as e:
            row["error"] = "; ".join(str(err["msg"]).removeprefix("Value error, ") for err in e.errors())
        except ValueError as e:                             # an empty line, or `first` on an entry that is no target
            row["error"] = str(e)
        else:
            row |= {"kind": ent["kind"], "value": ent["value"], "commit": ent.get("commit"),
                    "first": bool(ent.get("first")),
                    "hint": host_name_hint(ent["kind"], ent["value"]),
                    "allowed": kind is None or ent["kind"] in kind.scope_kinds}
        out.append(row)
    return out


def index_model(ctx, q: Mapping[str, str]) -> dict[str, Any]:
    """The engagements whose name, kind of work or owner holds `?q=`, a hyphen and a blank alike, the one worked on last
    first; `active`: those that run or wait for an answer of the operator's."""
    rows = sorted(engagements_rows(ctx.root, ctx.cfg, ctx.docker, ctx.runs.status), key=lambda e: e["last_event"] or "", reverse=True)
    asked = q.get("q", "").strip().lower().replace("-", " ")

    def found(e: dict[str, Any]) -> bool:
        return asked in " ".join((f"{e['type']}/{e['slug']}", e["work"], e["owner"])).lower().replace("-", " ")

    def line(e: dict[str, Any]) -> dict[str, Any]:
        a, _pod = ctx.actions(e["type"], e["slug"], slugs=ROW_COMMANDS, pod={"status": str(e["pod"])})
        return {**e, "id": f"{e['type']}/{e['slug']}", "name": e["slug"], "where": e["type"], "last": ago(e["last_event"]),
                "next": next_command(e["co_alive"], e["pod"], a)}
    groups: dict[str, list[dict[str, Any]]] = {"active": [], "rest": []}
    for e in rows:
        groups["active" if e["co_alive"] or e["yours"] else "rest"].append(e)
    return grouped(q, groups, found, line)
