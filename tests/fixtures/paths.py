"""What the public-path checks (`tests/test_paths_*.py`) share: a small engagement in which every registry command finds
something to act on, and the readings of a ledger they check after it: what a path recorded, whether the kinds table
(`state/kinds.py`) gives each record its writer, and whether the log replays to the tables it left."""
from __future__ import annotations

from collections.abc import Iterable, Mapping
from pathlib import Path
from typing import Any

from fixtures.engyaml import edit_doc, new_engagement
from fixtures.frozen import frozen_cfg
from fixtures.ledger_seed import REPO, as_worker, cleaned, private, seed, spawn, surfaces

from magi.commands import lifecycle as L
from magi.engagement import settings as S
from magi.state import DB_NAME, EventStore
from magi.state import kinds as K
from magi.state.fold.registry import writer

R5, R6, R7, R8, R9 = (f"10.0.0.{n}" for n in range(5, 10))
WORKER = "worker:handler-1"
BURST = "a request loop on 10.0.0.9/session"        # the standing noise approval of R9


def _facet(si: str, n: int) -> dict:
    return {"kind": "facet.open", "scope_item": si, "declared": f"lab-methodology/check-{n}", "subject": {"per": "row"},
            "closes": {"fact": f"check-{n}", "shape": "text"}, "title": f"check {n}", "phase": "recon",
            "do": f"settle check {n}", "skill": "lab-methodology", "digest": "a" * 8}


def seeded_root(root: Path) -> Path:
    """labs/box1 under the engagements root `root`, beside labs/other, whose accepted finding an import reads, and an
    archived labs/old. Each row holds something for some registry command to act on."""
    other = new_engagement(root / "labs" / "other", "other", "lab")
    with EventStore(other) as s:
        seed(s, R5)
        s.apply({"kind": "finding.add", "title": "anonymous ftp", "severity": "medium", "scope_item": R5,
                 "draft": "findings/10.0.0.5-ftp.md", "artifact": "evidence/ftp.txt", "root_cause": "anonymous-ftp-write"})
        s.apply({"kind": "finding.review", "id": "F-001", "verdict": "accept"})
    new_engagement(root / "labs" / "old", "old", "lab")
    L.archive(root, "labs", "old", cfg={}, docker_client=lambda: None)
    d = new_engagement(root / "labs" / "box1", "box1", "lab")
    with edit_doc(d) as doc:
        doc["scope"]["in"] = [*({"kind": "host", "value": h} for h in (R5, R6, R7, R8, R9, "app.box1.lab")),
                              {"kind": "repo", "value": REPO}]
        doc["tracks"] = True
        doc["roe"]["provided_credentials"] = [{"username": "jdoe", "type": "password",
                                               "secret_file": "creds/jdoe.password"}]
    (d / "creds").mkdir(exist_ok=True)
    (d / "creds" / "jdoe.password").write_text("hunter2")
    with EventStore(d) as s:
        S.change_settings(d, s, {"budgets.max_concurrent_handlers": "3"}, cfg=frozen_cfg(), source="cli")
        seed(s, R5, R6, R7, R8, R9)
        spawn(s, R5, "map the surface", "mapped", worker_id=WORKER, binding="glm", session_id="sess-1")
        cleaned(s, R5, {"what": "marker file", "where": "/tmp/x", "cleanup_kind": "artifact"})
        s.apply({"kind": "map.upsert_host", "host": R5, "facts": ["signing_key=readable in /backup"]})
        s.apply({"kind": "gate.open", "scope_item": R5, "gate_kind": "state-change", "next_step": "write marker"})
        s.apply(_facet(R5, 1))
        as_worker(s, {"kind": "facet.waive", "scope_item": R5, "facet": "FT-1", "why": "absent",
                      "reason": "the host filters every TCP port but 80"}, WORKER)
        as_worker(s, {"kind": "deadend.add", "objective": "forge the cookie", "failure_signature": "the key is not known",
                      "target": R5, "deadend_kind": "structural", "unless": ["the signing key disclosed"],
                      "awaits": [{"kind": "judgement"}], "facet": "forge the cookie", "severity": "high"}, WORKER)
        seed(s, REPO)
        surfaces(s, REPO, "auth-session", "file-acl")
        s.apply({"kind": "chainlink", "from": R6, "to": R5, "via": "a reused ssh key"})
        s.apply({"kind": "gate.open", "scope_item": R6, "gate_kind": "operator",
                 "next_step": "which VPN profile reaches the lab?"})
        s.apply({"kind": "coverage.stage", "scope_item": R7, "how": "replace", "objective": "map the admin panel",
                 "stop_condition": "it is mapped"}, actor="operator")
        s.apply(_facet(R8, 2))
        s.apply({"kind": "facet.rule", "scope_item": R8, "rule_out": [{"id": "FT-2", "reason": "barred by the brief"}]},
                actor="planner")
        s.apply({"kind": "facet.rank", "ids": ["FT-2"], "reason": "the scan first"}, actor="planner")
        s.apply({"kind": "gate.open", "scope_item": R9, "gate_kind": "noise", "next_step": BURST,
                 "facts": {"burst": ["/session"]}})
        s.apply({"kind": "gate.decide", "scope_item": R9, "status": "approved", "next_step": BURST}, actor="operator")
        s.apply({"kind": "gate.close", "scope_item": R9, "next_step": BURST})
        s.apply({"kind": "coverage.set", "scope_item": R9, "state": "deferred"})
        s.apply({"kind": "goal.set", "goal_kind": "result", "text": "the root flag of the box is read"},
                actor="operator")
        s.apply({"kind": "goal.set", "goal_kind": "result", "text": "the user flag of the box is read"},
                actor="operator")
        s.apply({"kind": "goal.met", "id": "G-2", "note": "the flag is in evidence"}, actor="operator")
        s.apply({"kind": "order.add", "text": "work the admin API first"}, actor="operator")
        s.apply({"kind": "picture.set", "text": "the admin API first", "started_at": 1}, actor="planner")
        s.apply({"kind": "planner.turn", "cause": "host", "seen_to": 1, "read_to": 1, "started_at": 1, "answered": True,
                 "session_id": "sess-1", "binding": "opus"})
        s.apply({"kind": "inventory.upsert", "asset": "app.box1.lab", "cls": "in", "evidence": "a scope.in entry",
                 "live": True, "services": ["web"]})
    return d


def opening(d: Path, si: str, step: str) -> int:
    """The ledger position of the newest opening of the gate of row `si` asking `step`."""
    with EventStore(d) as s:
        return max(e["seq"] for e in s.log.events(kinds=("gate.open",), scope_item=si) if e["next_step"] == step)


def recorded(d: Path, after: int) -> list[dict]:
    """The records of the ledger of `d` past position `after`, oldest first."""
    with private(d) as s:
        return s.log.events(after)


def head(d: Path) -> int:
    with private(d) as s:
        return s.state["last_seq"]


def unadmitted(events: Iterable[Mapping[str, Any]]) -> list[tuple[str, str]]:
    """(kind, writer) of each event the kinds table does not give its writer. The events a `request` asks for count as
    its author's, as the pass would write them."""
    out = []
    for e in events:
        asked = e.get("events") if e["kind"] == "request" else None
        for x in (e, *({**a, "actor": e["actor"]} for a in asked or ())):
            if (w := writer(str(x.get("actor") or K.COORDINATOR))) not in K.KINDS[x["kind"]].writers:
                out.append((x["kind"], w))
    return out


def replays(root: Path) -> list[str]:
    """The ledgers under `root`, archived ones included, whose tables are no replay of their log, each opened with a
    cache of its own."""
    bad = []
    for f in sorted(root.rglob(DB_NAME)):
        with private(f.parent) as s:
            if not s.verify():
                bad.append(str(f.parent.relative_to(root)))
    return bad
