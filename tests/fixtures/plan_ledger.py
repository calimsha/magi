"""A ledger for the tests of what the operator reads of the planner's work: facets of every origin in each standing,
the planner's rank, standing orders of both authors and steers in each standing.

An id `FT-N` is a facet that a checklist declares or a repository's census seeds. An id `F-NNN` is a lead, a findings
row that reads as a facet of the row that owes it. A session's attempt at a subject opens no facet.

One steer is delivered, two lapsed with their stage, one is carried to the next stage and one waits. One standing
order is lifted."""
from fixtures.ledger_seed import REPO, as_worker, attempt, deadend, mk, ret, seed, spawn

from magi.state import EventStore
from magi.state.findings import is_lead

# the host that holds the facets, a repository with a surface, and a host closed with a lead of its own open
ROW, CENSUS, LEFT = "10.0.0.6", REPO, "10.0.0.8"
WORKER = "worker:w1"

_SCAN = {"kind": "facet.open", "scope_item": ROW, "declared": "lab-methodology/tcp-all", "subject": {"per": "row"},
         "closes": {"fact": "tcp-scan", "shape": "one-of", "values": ["all", "partial"]}, "title": "every TCP port",
         "phase": "recon", "do": "scan every TCP port of the host", "skill": "lab-methodology", "digest": "a" * 8}


def _declared(name: str, title: str, closes: dict) -> dict:
    return {**_SCAN, "declared": f"lab-methodology/{name}", "title": title, "closes": closes, "digest": name[0] * 8}


def every_facet(s: EventStore) -> dict[str, str]:
    """Record all of it in `s`; the facets' ids by the standing they show. The rows are put in scope first, as a run
    records the scope of the engagement file."""
    s.apply_many([{"kind": "scope.add", "section": "in", "entry_kind": kind, "value": v, "source": "engagement.yaml"}
                  for kind, v in (("host", ROW), ("repo", CENSUS), ("host", LEFT))])
    seed(s, ROW, CENSUS, LEFT)
    s.apply(_SCAN)
    s.apply(_declared("os", "the host's OS", {"fact": "os-family", "shape": "one-of", "values": ["linux", "windows"]}))
    s.apply(_declared("arch", "the architecture", {"fact": "arch", "shape": "one-of", "values": ["x86", "arm"]}))
    s.apply(_declared("web", "a web service", {"fact": "web", "shape": "flag"}))
    s.apply(_declared("services", "the services named", {"record": "ports-versioned"}))
    s.apply({"kind": "map.upsert_host", "host": ROW, "ports": ["22/tcp:ssh OpenSSH 9.6"]})
    spawn(s, ROW, "map the host", "every port named", worker_id=WORKER, binding="glm", session_id="s1",
          stage="unwritten", facets=["FT-1"], producer="first", why="first")
    as_worker(s, {"kind": "facet.waive", "scope_item": ROW, "facet": "FT-2", "why": "absent",
                  "reason": "the host filters every TCP port but 80"}, WORKER)
    as_worker(s, {"kind": "facet.answer", "scope_item": ROW, "facet": "FT-3", "value": "x86",
                  "evidence": "evidence/arch.txt"}, WORKER)
    s.apply({"kind": "facet.withdraw", "scope_item": ROW, "ids": ["FT-4"], "why": "condition"})
    panel = _lead(s, "the admin panel takes the vendor default", "the vendor guide names it", worker=WORKER)
    share = _lead(s, "the backup share is readable", "the smb banner", actor="planner", scope_item=ROW, basis=[ROW])
    vpn = _lead(s, "the vpn leaks the internal DNS", "the operator's note", actor="operator", scope_item=ROW)
    cookie = _lead(s, "forge the session cookie", "the cookie is unsigned", worker=WORKER)
    s.apply({"kind": "facet.rule", "scope_item": ROW,
             "rule_out": [{"id": panel, "reason": "the panel is the vendor's demo", "why": "other"}]}, actor="planner")
    s.apply({"kind": "facet.rule", "scope_item": ROW,
             "rule_out": [{"id": vpn, "reason": "out of scope for this box", "why": "barred"}]}, actor="operator")
    s.apply(deadend(ROW, objective="forge the session cookie", failure_signature="the signing key is not known",
                    unless=["the signing key disclosed"], facet="forge the session cookie", facets=[cookie],
                    severity="high"))
    s.apply({"kind": "coverage.tracks", "scope_item": CENSUS, "tracks": ["auth-session"],
             "facets": {"auth-session": ["login is throttled"]}})
    attempt(s, ROW, "default creds on the admin panel", "failed", actor=WORKER)
    s.apply({"kind": "facet.rank", "ids": [share, "FT-1"], "reason": "the share is the fastest route"},
            actor="planner")
    left = _lead(s, "the intranet shares a jump host", "the operator's note", actor="operator", scope_item=LEFT)
    _orders_and_steers(s, share)
    s.apply({"kind": "coverage.close", "scope_item": LEFT, "state": "deferred", "verdict": "exhausted_budget"})
    declared = {(f.get("decl") or {}).get("declared", "").split("/")[-1]: f["id"] for r in s.state["coverage"]
                for f in r.get("facets") or ()}
    (census,) = [f["id"] for r in s.state["coverage"] for f in r.get("facets") or () if f.get("origin") == "census"]
    return {"open": declared["tcp-all"], "planner": share, "census": census, "waiting": declared["os"],
            "answered": declared["arch"], "record": declared["services"], "planner-ruled": panel, "operator-ruled": vpn,
            "dormant": cookie, "withdrawn": declared["web"], "left": left}


def _lead(s: EventStore, claim: str, saw: str, *, actor: str | None = None, worker: str | None = None, **kw) -> str:
    """A lead as the planner or the operator records it (`actor`), or as `worker` hands it over from its row; its
    id."""
    ev = {"kind": "lead.add", "claim": claim, "saw": saw, **kw}
    if worker:
        as_worker(s, ev, worker)
    else:
        s.apply(ev, actor=actor)
    (found,) = [f["id"] for f in s.state["findings"] if is_lead(f) and f.get("title") == claim]
    return found


def _orders_and_steers(s: EventStore, lead: str) -> None:
    """The orders and the steers. A hand-back between the steers ends the stage of `ROW`, and a new start follows."""
    s.apply({"kind": "order.add", "text": "never touch the production share", "rows": [ROW]}, actor="operator")
    s.apply({"kind": "order.add", "text": "ask before any write", "source": lead}, actor="planner")
    s.apply({"kind": "order.add", "text": "stay inside the lab's range"}, actor="operator")
    s.apply({"kind": "order.withdraw", "id": "O-1"}, actor="operator")
    s.apply({"kind": "steer", "scope_item": ROW, "text": "try the backup share first"}, actor="operator")
    s.apply({"kind": "steer", "scope_item": ROW, "text": "the share before the panel"}, actor="planner")
    s.apply({"kind": "steer", "scope_item": ROW, "text": "os is linux", "trigger": "os=linux"}, actor="harness")
    s.apply({"kind": "steer", "scope_item": ROW, "text": "keep to port 80"}, actor="operator")
    s.apply({"kind": "session.read", "scope_item": ROW, "worker_id": WORKER, "upto": s.state["steers"][0]["at"]},
            actor="coordinator")
    ret(s, ROW, ending="handback", summary="mapped the host", status="idle")
    s.apply({"kind": "steer", "scope_item": ROW, "text": "start with the share"}, actor="operator")
    spawn(s, ROW, "take the share", "the share read", worker_id=WORKER, binding="glm", session_id="s2",
          stage="unwritten", facets=[lead], producer="planner", why="retired", read="replaced")


def plan_store(path) -> tuple[EventStore, dict[str, str]]:
    """A fresh lab ledger at `path` with `every_facet` recorded in it."""
    s = mk(path)
    return s, every_facet(s)
