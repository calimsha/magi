"""An engagement whose scope order holds a live target behind the audit of its repository."""
from pathlib import Path
from typing import Any

from fixtures.engyaml import amend_engagement, new_engagement
from fixtures.frozen import frozen_cfg
from fixtures.ledger_seed import seed, spawn

from magi.engagement.loader import sync_ledger
from magi.state import EventStore

REPO = "/workspace/app"                     # the pod-local repository audited
SURFACE = f"{REPO}#auth-session"            # one of its audit surfaces
LIVE_HOST = "shop.acme-corp.com"
LIVE = f"https://{LIVE_HOST}/"              # the live target whose source code REPO holds


def live_after(value: str = LIVE, *, kind: str = "url", after: bool = True, code: bool = True) -> dict[str, Any]:
    """The scope.in entry of live target `value`, ordered after REPO (`after`) and naming REPO its code (`code`)."""
    return {"kind": kind, "value": value, **({"after": [REPO]} if after else {}), **({"code": REPO} if code else {})}


def ordered(root: Path, *live: dict[str, Any], type_: str = "lab", mode: str = "supervised",
            out: tuple[str, ...] = ()) -> Path:
    """An engagement whose scope.in is REPO and `live` (default: `live_after()`), each with a coverage row;
    `worker:w1` handles REPO's audit surface."""
    entries = [{"kind": "repo", "value": REPO}, *(live or (live_after(),))]
    scope = {"in": entries, **({"out": [{"kind": "host", "value": h} for h in out]} if out else {})}
    d = amend_engagement(new_engagement(root, "e", type_, mode=mode), scope=scope, checklists=[])
    with EventStore(d) as st:
        sync_ledger(d, st, cfg=frozen_cfg())
        seed(st, *(e["value"] for e in entries))
        st.apply({"kind": "coverage.tracks", "scope_item": REPO, "tracks": [SURFACE.split("#")[1]]})
        spawn(st, SURFACE, worker_id="worker:w1")
    return d


def finish(store: EventStore) -> None:
    """REPO's audit surface closes clean, which lifts the order on what waits for it."""
    store.apply({"kind": "coverage.close", "scope_item": SURFACE, "verdict": "clean"})
