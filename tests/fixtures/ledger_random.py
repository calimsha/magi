"""A random run of a ledger: events of most kinds, drawn from a seed against what the ledger holds by then and applied
as the writers apply them. The store refuses some, and those are part of the run. For tests that hold two ways of
reading or deriving one ledger equal.

Each group of events draws from a `random.Random` of its own, so that adding or asking for a group (`facets`,
`resumes`, `others`, `logins`) moves no draw of the rest. The histories (`_histories`) go further: they run sessions and file
findings on rows of their own (`_apart`), so the other events are applied or refused as they are without them."""
import hashlib
import random
import sqlite3
from collections.abc import Callable, Iterator, Sequence
from typing import get_args

from fixtures.ledger_seed import (
    attempt_event,
    deadend,
    finding_event,
    session_closed,
    session_opened,
    stamp_of,
)

from magi.clock import utc_stamp
from magi.state import EventStore, Refused
from magi.state import facets as FC
from magi.state import helpers as HS
from magi.state.models import BEGINS_STAGE, EVENT_FLOOR, FreshWhy, Producer, ResumedWhy, StageRead

ROWS = ("10.0.0.1", "10.0.0.2", "10.0.0.3", "10.0.0.4")
ROOT_CAUSES = ("weak-auth", "sqli-search", "open-redirect")
SEVERITIES = ("critical", "high", "medium", "low")
SITES = ("/login", "/admin")     # fix sites: a draft at another one on its host is an instance, at the same an entry point
CREDS = tuple(f"evidence/creds/c{n}.password" for n in range(6))
OWN = tuple(f"evidence/creds/t{n}.password" for n in range(4))      # test accounts a handler creates
ACCOUNTS = tuple(f"evidence/provided/a{n}.password" for n in range(3))
BULK = "bulk delete: "
STAGED = ("10.8.0.1", "10.8.0.2", "10.8.0.3")   # the rows the histories seed for their sessions and findings
NETWORKS = ("10.7.0.0/28", "10.7.1.0/28")       # the rows the histories seed to split (`coverage.decompose`)
PROMOTED = ("10.6.0.1", "10.6.0.2", "10.6.0.3")  # the rows the histories make as a promotion from the inventory would
BINDINGS = ("glm", "codex", "sonnet")
HISTORIES = 0.22                                # the share of a run's events the histories record something before
PROMOTIONS = 0.02                               # the share a promotion comes before
RUN_SEEDS = ("*.corp.test", "10.0.0.0/24", "www.corp.test")      # the seeds the pipelines' runs name
RUN_PIPELINES = ("ext-ports", "ext-web", "int-sweep")
RUNS = 0.05                                     # the share a pipeline's run comes before
FACETS = 0.08                                   # the share a record of a row's facets comes before
HELPERS = 0.08                                  # the share a helper booking's record comes before, with the facets
DECLARED = ("lab-methodology/tcp-all", "lab-methodology/udp-top", "web-recon/vhosts")
BEGUN = ("10.8.4.1", "10.8.4.2")                # the rows `_resumed` runs its sessions on
RESUMES = 0.1                                   # the share a session of `_resumed` comes before
OTHERS = 0.3                                    # the share a record of `_other` comes before
LOGINS = 0.5                                    # the share a record of the logins and of what ties their names comes before
SITED = {"dc.d0.test": ROWS[0], "web.d0.test": ROWS[1]}      # the rows' names, which the map learns at some time
DOMAIN = "d0.test"                              # the directory domain the scope of a run holds, of the three it records
BEGIN = sorted(BEGINS_STAGE)                    # the producers whose start begins a stage of its row's own
GO_ON = sorted(set(get_args(Producer)) - BEGINS_STAGE)     # those whose start runs aside or goes on with its stage


def _host(rnd: random.Random) -> str:
    return f"10.0.{rnd.randrange(3)}.{rnd.randrange(1, 12)}"


def _gates(st: dict, *statuses: str) -> list[dict]:
    """The open gates of `statuses`."""
    return [g for g in st["gates"]["open"] if g["status"] in statuses]


def _map_host(rnd: random.Random, i: int, row: str) -> tuple[dict, str]:
    ev = {"kind": "map.upsert_host", "host": _host(rnd), "hostnames": [f"h{rnd.randrange(30)}.corp.test"],
          "ports": [f"{rnd.choice((22, 80, 443, 8080))}/tcp:svc"], "facts": [f"k{rnd.randrange(4)}=v{i}|b"]}
    extra = rnd.random()
    if extra < 0.2:
        ev["scope_item"] = row
    elif extra < 0.35:
        ev["drop_hostnames"] = [f"h{rnd.randrange(30)}.corp.test"]
    elif extra < 0.5:
        ev["facts"].append(f"interface eth{rnd.randrange(2)}=10.0.{rnd.randrange(3)}.{rnd.randrange(1, 12)}/24|ip a")
    elif extra < 0.6:
        ev["facts"].append(f"route=10.0.{rnd.randrange(3)}.0/24 via 10.0.0.{rnd.randrange(1, 5)} dev tun0|ip r")
    return ev, "coordinator"


def _inventory(rnd: random.Random, i: int) -> tuple[dict, str]:
    ev: dict = {"kind": "inventory.upsert", "asset": f"a{rnd.randrange(40)}.corp.test", "sources": ["dns"]}
    if rnd.random() < 0.5:
        ev["resolves_to"] = [_host(rnd)]
    if rnd.random() < 0.4:
        ev["bucket"] = rnd.choice(("managed", "unpatched", "unmanaged", "stale"))
    if rnd.random() < 0.3:
        ev |= {"cls": rnd.choice(("owned", "third-party", "unknown")), "evidence": f"registrant {i}"}
    return ev, "coordinator"


def _cred(st: dict, rnd: random.Random, row: str) -> tuple[dict, str | None]:
    """A credential found on a row, or a test account: one provided, or one an active handler's worker created on its
    row, which the operator may approve."""
    pick = rnd.random()
    decided = {a["cred"]: a for a in st["accounts"]}
    if pick < 0.3:
        n = rnd.randrange(len(ACCOUNTS))
        if any(c["cred"] == ACCOUNTS[n] for c in st["cred_approvals"]) and ACCOUNTS[n] not in decided:
            return {"kind": "account.set", "cred": ACCOUNTS[n], "status": "approved",
                    "sharing": rnd.choice(("shared", "single-session", "exclusive"))}, "operator"
        return {"kind": "cred.set", "cred": ACCOUNTS[n], "type": "password", "username": f"acct{n}",
                "found_on": "provided", "suspected_on": [rnd.choice(ROWS)]}, None
    ev = {"kind": "cred.set", "cred": rnd.choice(CREDS), "type": "password", "username": f"u{rnd.randrange(6)}",
          "found_on": row, "suspected_on": [rnd.choice(ROWS)]}
    if pick < 0.45:
        ev["suspected_on"].append(rnd.choice(ROWS))
    elif pick < 0.65 and (held := [c["cred"] for c in st["cred_approvals"] if c["cred"] != ev["cred"]]):
        ev["derived_from"] = rnd.choice(held)
    elif pick < 0.8:
        active = [h for h in st["handlers"] if h["status"] == "active"]
        own = [c["cred"] for c in st["cred_approvals"]
               if c.get("owner") and (decided.get(c["cred"]) or {}).get("account") != "approved"]
        if active and pick < 0.74:
            h, n = rnd.choice(active), rnd.randrange(len(OWN))
            return {"kind": "cred.set", "cred": OWN[n], "type": "password", "username": f"t{n}",
                    "found_on": h["scope_item"], "suspected_on": [h["scope_item"]], "test_account": True}, h["worker_id"]
        if own and pick < 0.77:
            return {"kind": "account.set", "cred": rnd.choice(own), "status": "approved", "account": "approved"}, \
                "operator"
        ev |= {"test_account": True}
    return ev, None


def _lease(st: dict, rnd: random.Random) -> tuple[dict, str | None] | None:
    """A row of an account's host takes it, or the row that holds one gives it back."""
    held = [a for a in st["accounts"] if a.get("lease")]
    if held and rnd.random() < 0.5:
        c = rnd.choice(held)
        return {"kind": "account.release", "cred": c["cred"], "scope_item": c["lease"]}, None
    accounts = [c for c in st["cred_approvals"] if c["found_on"] == "provided" and c.get("suspected_on")]
    if not accounts:
        return None
    c = rnd.choice(accounts)
    return {"kind": "account.lease", "cred": c["cred"], "scope_item": rnd.choice(c["suspected_on"])}, None


def _gate(st: dict, rnd: random.Random, i: int, row: str) -> tuple[dict, str | None]:
    """A gate opened, asked again on a pending one's step with another kind, host or facts, decided, closed or
    used."""
    pending, pick = _gates(st, "pending"), rnd.random()
    bulk = [g for g in pending if g["next_step"].startswith(BULK)]
    approved = [g for g in _gates(st, "approved") if g["next_step"].startswith(BULK)]
    if pick < 0.25:
        return {"kind": "gate.open", "scope_item": row, "gate_kind": "state-change", "next_step": f"step {i}"}, None
    if pick < 0.37 and pending:
        g = rnd.choice(pending)
        if g["next_step"].startswith(BULK):
            return {"kind": "gate.open", "scope_item": g["handler"], "gate_kind": "destructive",
                    "next_step": g["next_step"], "ask": "bulk-delete", "facts": {"statements": [f"DELETE FROM r{i}"]}}, None
        again = rnd.choice(({"gate_kind": "scope", "host": f"10.9.0.{rnd.randrange(1, 30)}"},
                            {"gate_kind": "state-change", "facts": {"why": f"again {i}"}},
                            {"gate_kind": "operator", "ask": "stall"}))
        return {"kind": "gate.open", "scope_item": g["handler"], "next_step": g["next_step"], **again}, (
            "operator" if i % 2 else None)
    if pick < 0.57 and pending:
        g = rnd.choice(bulk if bulk and rnd.random() < 0.5 else pending)
        return {"kind": "gate.decide", "scope_item": g["handler"], "next_step": g["next_step"],
                "status": rnd.choice(("approved", "approved", "denied"))}, "operator"
    if pick < 0.67 and (decided := _gates(st, "pending", "approved", "denied")):
        g = rnd.choice(decided)
        return {"kind": "gate.close", "scope_item": g["handler"], "next_step": g["next_step"]}, None
    if pick < 0.85 and approved:
        g = rnd.choice(approved)
        return {"kind": "gate.use", "scope_item": g["handler"], "next_step": g["next_step"]}, None
    n = rnd.randrange(3)
    return {"kind": "gate.open", "scope_item": row, "gate_kind": "destructive", "next_step": f"{BULK}DELETE FROM t{n}",
            "ask": "bulk-delete", "facts": {"statements": [f"DELETE FROM t{n}"]}}, None


Recorded = tuple[dict, str | None]              # an event's fields and the actor that records it


def _apart(st: dict) -> list[str]:
    """The rows the histories run sessions and file findings on, never one of `ROWS`."""
    return [r["scope_item"] for r in st["coverage"] if r["scope_item"] in STAGED or r.get("parent") in NETWORKS]


def _handler(s: EventStore, si: str) -> dict | None:
    """The handler row of `si` when a session runs on it."""
    return next((h for h in s.state["handlers"] if h["scope_item"] == si and h["status"] == "active"), None)


def _spawn(si: str, i: int, **fields) -> dict:
    return {"kind": "handler.spawn", "scope_item": si, "objective": f"o{i}", "stop_condition": "s",
            "worker_id": f"worker:s{i}", "binding": BINDINGS[i % len(BINDINGS)], **fields}


def _handback(h: dict, i: int, **fields) -> dict:
    return {"kind": "handler.return", "scope_item": h["scope_item"], "status": "idle", "summary": f"handed back {i}",
            "ending": "handback", "cause": "work", "session_id": h.get("session_id"), **fields}


def _records(rnd: random.Random, *, begins: bool, resumed: bool) -> dict:
    """What a start's spawn says of itself: nothing on one start in five, since every field is optional, else a
    producer and a reason that fit whether it begins a stage and whether its session is resumed."""
    if rnd.random() < 0.2:
        return {}
    out: dict = {"producer": rnd.choice(BEGIN if begins else GO_ON),
                 "why": rnd.choice(get_args(ResumedWhy) if resumed else get_args(FreshWhy))}
    if begins and rnd.random() < 0.5:
        out["read"] = rnd.choice(get_args(StageRead))
    if rnd.random() < 0.3:
        out["facets"] = [f"FT-{n}" for n in rnd.sample(range(1, 9), rnd.randrange(1, 3))]
    return out


def _start(st: dict, rnd: random.Random, i: int, si: str) -> dict:
    """A session started on row `si`, which none runs on: resumed or fresh, on a stage of the row's own or aside.
    `_records` draws from a `random.Random` of the start's own, so it moves no draw of `rnd`."""
    handlers = {h["scope_item"]: h for h in st["handlers"] if h["scope_item"] not in BEGUN}
    own = handlers.get(si, {}).get("session_id")
    sessions = [h["session_id"] for h in handlers.values() if h.get("session_id")]
    apart = random.Random(f"start {i}")
    if sessions and rnd.random() < 0.4:
        sid = rnd.choice((own or f"nobody{i}", own or f"nobody{i}", rnd.choice(sessions), f"nobody{i}"))
        return _spawn(si, i, resume=True, session_id=sid, **({"stage": "aside"} if rnd.random() < 0.2 else {}),
                      **_records(apart, begins=False, resumed=True))
    at, aside = st["last_seq"], rnd.choice(({"revise": True}, {"reason": "consolidation"}, {"stage": "aside"}))
    stage = rnd.choice(({"authored": at}, {"authored": at}, {"authored": handlers.get(si, {}).get("authored", at)},
                        {"stage": "unwritten"}, {}, aside, aside))
    begins = "authored" in stage or stage.get("stage") == "unwritten"
    return _spawn(si, i, session_id=f"stage{i}", **stage, **_records(apart, begins=begins, resumed=False))


def _word(s: EventStore, h: dict, i: int, by: str) -> Iterator[Recorded]:
    """What wakes the stage the session of handler row `h` runs, a decided gate or the operator's steer, then the
    session's read that told it."""
    si, step, told = h["scope_item"], f"word {i}", {}
    if by == "steer":
        yield {"kind": "steer", "scope_item": si, "text": step}, "operator"
    else:
        yield {"kind": "gate.open", "scope_item": si, "gate_kind": "state-change", "next_step": step}, None
        yield {"kind": "gate.decide", "scope_item": si, "next_step": step, "status": "approved"}, "operator"
        told = {"told": {step: s.state["last_seq"]}}
    yield {"kind": "session.read", "scope_item": si, "worker_id": h["worker_id"], "upto": s.state["last_seq"], **told}, None


def _stage(s: EventStore, rnd: random.Random, i: int) -> Iterator[Recorded]:
    """One session of a histories' row, from its start to its hand-back; one that a refused hand-back left running is
    handed back in its place. A hand-back that names no next stage spends a stage a word reached."""
    if not any(r["scope_item"] in STAGED for r in s.state["coverage"]):
        yield {"kind": "coverage.seed", "items": list(STAGED)}, None
    st = s.state
    rows = _apart(st)
    if left := next((h for h in st["handlers"] if h["status"] == "active" and h["scope_item"] in rows), None):
        yield _handback(left, i), None
        return
    si = rnd.choice(rows)
    yield _start(st, rnd, i, si), None
    if (h := _handler(s, si)) is None:
        return
    if rnd.random() < 0.3:
        yield {"kind": "handler.ask", "scope_item": si, "question": f"which path first, {i}?"}, h.get("worker_id")
    if h.get("authored") is not None and not h.get("aside") and rnd.random() < 0.7:
        yield from _word(s, h, i, rnd.choice(("gate", "steer")))
    yield _handback(h, i, **({"next_objective": f"next {i}", "next_stop_condition": "s"} if rnd.random() < 0.3 else {})), None


def _resumed(s: EventStore, rnd: random.Random, i: int) -> Iterator[Recorded]:
    """One session of a row of `BEGUN`, its start chosen to cross a stage's marker in a resumed session. Most
    hand-backs name no next stage, which spends a woken one, so later starts meet a spent stage."""
    st = s.state
    if not any(r["scope_item"] in BEGUN for r in st["coverage"]):
        yield {"kind": "coverage.seed", "items": list(BEGUN)}, None
        st = s.state
    if left := next((h for h in st["handlers"] if h["status"] == "active" and h["scope_item"] in BEGUN), None):
        yield _handback(left, i), None
        return
    si, other = rnd.sample(BEGUN, 2)
    handlers = {h["scope_item"]: h for h in st["handlers"]}
    own, theirs = handlers.get(si, {}).get("session_id"), handlers.get(other, {}).get("session_id")
    at, pick = st["last_seq"], rnd.random()
    if own is None or pick < 0.2:
        begins = rnd.random() < 0.8
        stage = rnd.choice(({"authored": at}, {"authored": at}, {"stage": "unwritten"})) if begins else {}
        start = _spawn(si, i, session_id=f"begun{i}", **stage, **_records(rnd, begins=begins, resumed=False))
    else:
        begins = pick < 0.75
        stage = (rnd.choice(({"authored": at}, {"stage": "unwritten"}, {"authored": handlers[si].get("authored", at)}))
                 if begins else {})
        sid = theirs if theirs and rnd.random() < 0.15 else own
        start = _spawn(si, i, resume=True, session_id=sid, **stage, **_records(rnd, begins=begins, resumed=True))
    yield {**start, "worker_id": f"worker:r{i}"}, None
    if (h := _handler(s, si)) is None:
        return
    if h.get("authored") is not None and rnd.random() < 0.7:
        yield from _word(s, h, i, rnd.choice(("gate", "steer")))
    yield _handback(h, i, **({"next_objective": f"next {i}", "next_stop_condition": "s"} if rnd.random() < 0.2 else {})), None


def _network(s: EventStore, rnd: random.Random, i: int) -> Iterator[Recorded]:
    """A network row seeded, then worked by a session or split into hosts inside it."""
    net = rnd.choice(NETWORKS)
    if not any(r["scope_item"] == net for r in s.state["coverage"]):
        yield {"kind": "coverage.seed", "items": [net]}, None
    elif rnd.random() < 0.3:
        yield _spawn(net, i, session_id=f"stage{i}"), None
        if (h := _handler(s, net)) is not None:
            yield _handback(h, i), None
    else:
        base = net.rsplit(".", 1)[0]
        yield {"kind": "coverage.decompose", "scope_item": net,
               "hosts": sorted({f"{base}.{rnd.randrange(1, 15)}" for _ in range(rnd.randrange(1, 4))}),
               **({"standing": True} if rnd.random() < 0.5 else {})}, None


def _draft(st: dict, rnd: random.Random, i: int) -> Recorded | None:
    """A finding filed on a histories' row, a version of its draft, or a verdict that names the draft and a version of
    it."""
    if not (rows := _apart(st)):
        return None
    filed = [f for f in st["findings"] if f.get("draft") and f.get("scope_item") in rows]
    if not filed or rnd.random() < 0.2:
        return finding_event(rnd.choice(rows), f"h{i}", rnd.choice(ROOT_CAUSES), rnd.choice(SEVERITIES),
                             affected=f"/h{i}", fix_site=SITES[i % 2]), None
    f = rnd.choice(filed)
    held = next((d for d in st.get("drafts") or () if d["draft"] == f["draft"]), None)
    if held is None or rnd.random() < 0.5:
        return {"kind": "draft.version", "scope_item": f["scope_item"], "draft": f["draft"],
                "draft_sha": hashlib.sha256(f"{f['draft']} {i % 5}".encode()).hexdigest(),
                "writers": rnd.sample(BINDINGS, rnd.randrange(1, 3)), "owed": rnd.choice((True, True, False, None))}, None
    return {"kind": "finding.review", "id": f["id"], "verdict": rnd.choice(("accept", "revise", "reject")),
            "draft": f["draft"], "draft_sha": rnd.choice(held["shas"]), "reviewer": rnd.choice(BINDINGS),
            "note": f"reviewed {i}"}, None


def _turn(st: dict, rnd: random.Random, i: int) -> Iterator[Recorded]:
    """A turn of the planner's session, half of them after a picture its session recorded."""
    seen = st["last_seq"]
    turn = {"kind": "planner.turn", "cause": rnd.choice(("handback", "gate", "idle", "question")), "seen_to": seen,
            "read_to": seen if rnd.random() < 0.7 else max(0, seen - rnd.randrange(1, 9)), "answered": True,
            "session_id": f"plan{i % 3}", "binding": rnd.choice(BINDINGS), "records": rnd.randrange(5),
            "started_at": max(0, seen - rnd.randrange(4))}
    if rnd.random() < 0.5:
        told = {"status": {"where": f"step {i}", "next": f"step {i + 1}"}} if rnd.random() < 0.5 else {}
        yield {"kind": "picture.set", "text": f"picture {i}", "started_at": seen, **told}, "planner"
    yield turn, None


def _histories(s: EventStore, rnd: random.Random, i: int) -> Iterator[Recorded]:
    """What the histories record before the i-th event of a run, mostly nothing. Each event is drawn from the ledger
    as the one before it left it, so the caller applies one before it asks for the next."""
    if rnd.random() >= HISTORIES:
        return
    pick = rnd.random()
    if pick < 0.34:
        yield from _stage(s, rnd, i)
    elif pick < 0.42:
        yield {"kind": "setting.set", "key": "admission", "value": rnd.choice(("inventory", "map", "map"))}, None
    elif pick < 0.45:
        yield {"kind": "setting.set", "key": "mode", "value": rnd.choice(("supervised", "auto", "ctf"))}, None
    elif pick < 0.55:
        yield from _network(s, rnd, i)
    elif pick < 0.64:
        category = rnd.choice(("planner", "operator"))
        row = {"scope_item": rnd.choice(ROWS)} if rnd.random() < 0.5 else {}
        yield ({"kind": "journal", "category": category, "text": f"line {i}", **row},
               "operator" if category == "operator" and rnd.random() < 0.5 else None)
    elif pick < 0.68:
        yield {"kind": "checkpoint"}, None
    elif pick < 0.77:
        yield from _turn(s.state, rnd, i)
    elif pick < 0.82:
        yield {"kind": "run.idle", "reasons": f"{rnd.choice(ROWS)}: waits for the operator ({i})"}, None
    elif pick < 0.87:
        yield {"kind": "hop", "hop": rnd.choice(("fallback", "stuck-escalation", "retired", "rate-limited")),
               "scope_item": rnd.choice((*ROWS, None)), "binding": rnd.choice(BINDINGS),
               "from_binding": rnd.choice(BINDINGS), "reason": f"hop {i}"}, None
    elif (ev := _draft(s.state, rnd, i)) is not None:
        yield ev


def _promoted(rnd: random.Random, i: int) -> Recorded:
    """A row made with the origin a promotion from the inventory records (refused once the row exists)."""
    return ({"kind": "coverage.set", "scope_item": rnd.choice(PROMOTED), "note": f"promoted {i}",
             "origin": "inventory"}, "coordinator")


def _run(rnd: random.Random, i: int) -> Recorded:
    """A pipeline's run on a seed, the coordinator standing in for the session that ran it. Its jobs are few, so an
    end names a started run's job or another's."""
    ev = {"kind": "pipeline.run", "scope_item": rnd.choice(ROWS), "pipeline": rnd.choice(RUN_PIPELINES),
          "seed": rnd.choice(RUN_SEEDS), "subject": "80/tcp" if i % 3 == 0 else ""}
    job = f"20261209-120000-{rnd.randrange(6):06x}"
    pick = rnd.random()
    if pick < 0.35:
        return {**ev, "status": "started", "job": job, "share": i % 4 or None}, None
    if pick < 0.65:
        code = rnd.choice((0, 0, 1, 137))
        left = {"table": f"{i:064x}", "path": f"/workspace/recon/r{i}/t.tsv"} if code == 0 and i % 2 else {}
        cut = {"unreached": ["web.archive.org"]} if i % 5 == 0 else {}
        return {**ev, "status": "ended", "job": job, "exit": code, **left, **cut}, None
    if pick < 0.72:
        return {**ev, "status": "ended"}, None
    return {**ev, **({"status": "empty"} if i % 2 else {"status": "refused", "reason": f"refused {i}"})}, None


def _event(s: EventStore, rnd: random.Random, i: int) -> tuple[dict, str | None]:
    st = s.state
    row = rnd.choice(ROWS)
    handlers = {h["scope_item"]: h for h in st.get("handlers", ())}
    pick = rnd.random()
    if pick < 0.06:
        return {"kind": "journal", "category": "run", "text": f"note {i}"}, None
    if pick < 0.16:
        return _map_host(rnd, i, row)
    if pick < 0.19:
        return {"kind": "map.upsert_component", "component": f"repo/c{rnd.randrange(5)}", "language": "python"}, "coordinator"
    if pick < 0.24:
        return _inventory(rnd, i)
    if pick < 0.27:
        return {"kind": "shares.upsert", "host": rnd.choice((row, _host(rnd))), "confidence": "high",
                "shares": [{"name": f"S{rnd.randrange(3)}", "access": [{"identity": "anonymous", "read": True}]}]}, \
            "coordinator"
    if pick < 0.34:
        return attempt_event(row, f"facet-{rnd.randrange(6)}", rnd.choice(("failed", "advanced"))), None
    if pick < 0.37:
        return {"kind": "steer", "scope_item": row, "text": f"steer {i}"}, "operator"
    if pick < 0.49:
        return _gate(st, rnd, i, row)
    if pick < 0.56:
        return _cred(st, rnd, row)
    if pick < 0.58 and st["cred_approvals"]:
        return {"kind": "cred.use", "cred": rnd.choice(st["cred_approvals"])["cred"], "scope_item": row,
                "worker": f"worker:w{i}", "target": row}, None
    if pick < 0.61 and (lease := _lease(st, rnd)) is not None:
        return lease
    if pick < 0.69:
        # row and fix site by `i`: a draw here would move every later draw of a seed
        return finding_event(f"{row}:8080" if i % 3 == 0 else row, f"f{i}", rnd.choice(ROOT_CAUSES),
                             rnd.choice(SEVERITIES), affected=f"/p{i}", fix_site=SITES[i % 2]), None
    if pick < 0.77:
        free = [r for r in ROWS if r not in handlers or handlers[r]["status"] != "active"]
        if free:
            return {"kind": "handler.spawn", "scope_item": rnd.choice(free), "objective": f"o{i}", "stop_condition": "s",
                    "worker_id": f"worker:w{i}", "session_id": f"sess{i}"}, None
    if pick < 0.83:
        active = [r for r, h in handlers.items() if h["status"] == "active"]
        if active:
            return {"kind": "handler.return", "scope_item": rnd.choice(active), "status": "idle",
                    "summary": f"done {i}", "work_calls": rnd.randrange(4)}, None
    if pick < 0.87:
        return deadend(row, objective=f"obj {i}", failure_signature=f"sig {i}"), None
    if pick < 0.89:
        return {"kind": "coverage.seed", "items": [f"10.1.0.{rnd.randrange(1, 30)}"]}, None
    if pick < 0.92:
        return {"kind": "scope.rule", "host": f"10.9.0.{rnd.randrange(1, 30)}", "action": "allow", "note": "n"}, "operator"
    if pick < 0.95:
        return {"kind": "directory.upsert", "domain": f"d{rnd.randrange(3)}.test", "hosts": [row],
                "users": [{"name": f"user{rnd.randrange(5)}"}]}, "coordinator"
    if pick < 0.97:
        return {"kind": "setting.set", "key": "budgets.max_concurrent_handlers", "value": rnd.randrange(2, 6)}, None
    return {"kind": "coverage.close", "scope_item": row, "state": "covered", "verdict": "clean", "note": f"x{i}"}, None


def _facet_ids(st: dict, si: str) -> list[str]:
    return [f["id"] for r in st["coverage"] if r["scope_item"] == si for f in r.get("facets") or ()]


def _facets(s: EventStore, rnd: random.Random, i: int) -> Recorded:
    """One record about a row's facets, by a writer that may make it: a facet opened, answered, waived, ruled, ranked
    or withdrawn, a lead, or an attempt or a dead end that names a facet."""
    st = s.state
    si = rnd.choice(ROWS)
    ids = _facet_ids(st, si)
    h = _handler(s, si)
    worker = h["worker_id"] if h is not None else "worker:nobody"
    fid = rnd.choice(ids or ["FT-1"])
    pick = rnd.random()
    if pick < 0.25:
        name = rnd.choice(DECLARED)
        shape = rnd.choice(({"shape": "names"}, {"shape": "one-of", "values": ["all", "partial"]}, {"shape": "text"}))
        return {"kind": "facet.open", "scope_item": si, "declared": name, "subject": {"per": "row"},
                "closes": {"fact": name.partition("/")[2], **shape}, "title": name.partition("/")[2],
                "phase": "recon", "do": "read it", "skill": name.partition("/")[0],
                "digest": f"{rnd.randrange(3)}" * 8}, "coordinator"
    if pick < 0.35:
        return {"kind": "facet.answer", "scope_item": si, "facet": fid,
                "value": rnd.choice(("all", ["a", "b"], "words")), "evidence": f"evidence/a{i}.txt"}, worker
    if pick < 0.45:
        return {"kind": "facet.waive", "scope_item": si, "facet": fid, "why": "absent",
                "reason": f"nothing to read on it {i}"}, worker
    if pick < 0.6:
        how = rnd.choice(("accept", "refuse", "rule_out", "reopen"))
        body = [fid] if how == "accept" else [{"id": fid, "reason": f"the ruling of {i}"}]
        return {"kind": "facet.rule", "scope_item": si, how: body}, rnd.choice(("planner", "operator"))
    if pick < 0.65:
        return {"kind": "facet.rank", "ids": ids[:2]}, "planner"
    if pick < 0.7:
        return {"kind": "facet.withdraw", "scope_item": si, "ids": [fid], "why": "content"}, "coordinator"
    if pick < 0.82:
        lead: dict = {"kind": "lead.add", "claim": f"the lead of record {i} holds", "saw": f"a reply to probe {i}"}
        if rnd.random() < 0.3:
            lead |= {"site": f"/lead{i}", "name": f"lead {i}"}
        if rnd.random() < 0.5:
            return lead, worker
        return {**lead, "scope_item": si, **({"source": si} if rnd.random() < 0.5 else {})}, rnd.choice(
            ("planner", "operator"))
    if pick < 0.92:
        return {"kind": "attempt", "scope_item": si, "facet": fid,
                "outcome": rnd.choice(("failed", "structural", "achieved"))}, worker
    return {"kind": "deadend.add", "objective": f"route {i}", "failure_signature": f"sig {i}", "target": si,
            "deadend_kind": "transient", "facets": [fid], **({"name": f"no route {i}"} if i % 2 else {})}, None


def _helper(s: EventStore, rnd: random.Random, i: int) -> Recorded:
    """One record of a helper booking: a product facet for it to look up, the booking, or its return. Now and then a
    return names a label its booking does not hold, or the booking is the operator's, which the store refuses."""
    st = s.state
    si = rnd.choice(ROWS)
    running = HS.running(st, si)
    pick = rnd.random()
    if pick < 0.2:
        product = f"openssh {rnd.randrange(7, 9)}.{rnd.randrange(4)}"
        return {"kind": "facet.open", "scope_item": si, "declared": "cve-research/advisory-lookup",
                "subject": {"per": "product", "key": product, "label": product}, "closes": {"record": "research"},
                "title": "advisories of the product", "phase": "recon", "do": "look the product up",
                "skill": "cve-research", "digest": "b" * 8}, "coordinator"
    if pick < 0.45 or not running:
        return {"kind": "helper.spawn", "role": "cve", "scope_item": si,
                "asked": {"task": f"look up {i}", "facets": HS.listed(FC.open_research(st, si))}}, \
            rnd.choice(("coordinator",) * 9 + ("operator",))
    b = rnd.choice(running)
    said = [x for x in HS.labels(b) if rnd.random() < 0.7] + (["P99"] if rnd.random() < 0.1 else [])
    return {"kind": "helper.return", "id": b["id"], "scope_item": si,
            "ending": rnd.choice(("handback", "handback", "no_handback", "cut")), "cause": "work",
            "summary": f"looked up {i}", "researched": said}, "coordinator"


def _other(s: EventStore, rnd: random.Random, i: int) -> Recorded:
    """One record of a kind no other group makes. One that names what the ledger does not hold, or a worker's when no
    session runs, is refused."""
    st = s.state
    si = rnd.choice(ROWS)
    h = next((h for h in st["handlers"] if h["status"] == "active" and h["scope_item"] in ROWS), None)
    worker, own = (h["worker_id"], h["scope_item"]) if h is not None else ("worker:nobody", si)
    goals = [g["id"] for g in st.get("goals") or ()] or ["G-1"]
    orders = [o["id"] for o in st.get("orders") or ()] or ["O-1"]
    owed = [c["id"] for c in st.get("cleanup") or ()] or ["cl-1"]
    port = 4440 + rnd.randrange(4)
    made: tuple[Recorded, ...] = (
        ({"kind": "goal.set", "goal_kind": "result", "text": f"the flag number {i} is read"},
         rnd.choice(("operator", "planner"))),
        ({"kind": "goal.met", "id": rnd.choice(goals), "note": f"read at {i}"}, "operator"),
        ({"kind": "goal.withdraw", "id": rnd.choice(goals), "reason": f"moot at {i}"}, "planner"),
        ({"kind": "order.add", "text": f"order {i}", "rows": [si]}, "operator"),
        ({"kind": "order.withdraw", "id": rnd.choice(orders)}, "operator"),
        ({"kind": "finish", "note": f"enough at {i}"}, "operator"),
        ({"kind": "finish.withdraw", "reason": f"more at {i}"}, "operator"),
        ({"kind": "coverage.stage", "scope_item": si, "how": "replace", "objective": f"the operator's stage {i}",
          "stop_condition": "it is done"}, "operator"),
        ({"kind": "handler.end", "scope_item": own, "how": "wrap_up", "reason": f"enough at {i}"}, "planner"),
        ({"kind": "listener.alloc", "port": port, "handler": own, "purpose": "callback"}, worker),
        ({"kind": "listener.release", "port": port}, "coordinator"),
        ({"kind": "cleanup.add", "what": f"marker {i}", "cleanup_kind": "state-change"}, worker),
        ({"kind": "cleanup.set", "id": rnd.choice(owed), "status": "resolved"}, worker),
        ({"kind": "fixture.add", "what": f"user t{i}", "where": own, "removal": "delete it",
          **({"removable": False, "type": "message"} if i % 2 else {})}, worker),
        ({"kind": "chainlink", "from": own, "to": rnd.choice(ROWS), "via": f"a key of {i}",
          **({"facet": f"FT-{i}"} if i % 2 else {})}, worker),
        ({"kind": "scope.counted", "hosts": [_host(rnd)]}, worker),
        ({"kind": "surface.notes", "host": si, "notes": f"screen {i}"}, "coordinator"),
        ({"kind": "notice", "about": "goals met"}, "coordinator"))
    return rnd.choice(made)


def _login(s: EventStore, rnd: random.Random, i: int) -> Recorded:
    """What came of a login on one of ROWS, by its address or its name, or a record that changes what the logins say: a name of
    a host or a second address of it, the directory's own, an approval, a review."""
    st, pick = s.state, rnd.random()
    creds = [c["cred"] for c in st["cred_approvals"]]
    host, name = rnd.choice((*ROWS, *SITED)), rnd.choice((*SITED,))
    if pick < 0.12:
        return {"kind": "map.upsert_host", "host": SITED[name], "hostnames": [name], "run": "host-ports",
                "ports": ["445/tcp:smb", *(("88/tcp:kerberos-sec", "389/tcp:ldap") if name.startswith("dc") else ())],
                "facts": [f"domain={rnd.choice((DOMAIN, 'D0'))}|nxc"],
                **({"addresses": [rnd.choice(ROWS)]} if rnd.random() < 0.3 else {})}, "coordinator"
    if pick < 0.17:
        return {"kind": "directory.upsert", "domain": DOMAIN, "netbios": "D0", "hosts": [ROWS[0]]}, "coordinator"
    if pick < 0.27 and creds:
        return {"kind": "account.set", "cred": rnd.choice(creds), "status": rnd.choice(("approved", "denied"))}, "operator"
    if pick < 0.32 and st["findings"]:
        return {"kind": "finding.review", "id": rnd.choice(st["findings"])["id"], "verdict": rnd.choice(("accept", "reject"))}, "coordinator"
    if pick < 0.37 and creds:
        return {"kind": "cred.set", "cred": f"loot/session{rnd.randrange(3)}", "type": "token", "found_on": ROWS[1], "derived_from": rnd.choice(creds)}, None
    if pick < 0.45:
        return {"kind": "login.try", "realm": rnd.choice((host, DOMAIN)), "accounts": {f"u{n}": rnd.randint(1, 3) for n in rnd.sample(range(4), 2)},
                "limit": rnd.choice((None, {"tries": 9, "minutes": 30, "quiet": rnd.random() < 0.5})), "at": utc_stamp()}, "coordinator"
    service, place = rnd.choice((("smb", "host"), ("ssh", "host"), ("443/tcp", "service")))
    cred, answer = rnd.choice((*creds, "")), rnd.choice(("admin", "runs", "opened", "opened", "refused") if place == "host" else ("admin", "opened", "refused"))
    ev = {"kind": "login.seen", "service": service, "place": place, "cred": cred}
    working = next((h["worker_id"] for h in st["handlers"] if h["status"] == "active" and h.get("worker_id")), None)
    if pick < 0.6 and working is not None:
        known = [f["id"] for f in st["findings"] if f.get("review") not in ("lead", "reject")]
        return {**ev, "basis": "word", "answers": {answer: {host: [] if cred else [f"u{rnd.randrange(4)}"]}},
                **({"finding": rnd.choice(known)} if known and rnd.random() < 0.5 else {})}, working
    return {**ev, "realm": rnd.choice(("d0", DOMAIN, host, "")), "answers": {answer: {host: [f"u{rnd.randrange(4)}"]}}}, None


def pooled_host(rnd: random.Random, addresses: Sequence[str], names: Sequence[str], rows: Sequence[str] = ()) -> dict:
    """A `map.upsert_host` whose addresses and names come from small pools, so that the hosts of a run share them: an
    address may be listed as a name, or named as another host's own."""
    ev: dict = {"kind": "map.upsert_host", "host": rnd.choice(addresses if rnd.random() < 0.7 else names)}
    if rnd.random() < 0.07:
        return {**ev, "host": rnd.choice(addresses), "drop_hostnames": [rnd.choice(names)]}
    if rnd.random() < 0.5:
        ev["hostnames"] = rnd.sample(names, rnd.randrange(1, 3))
    elif rnd.random() < 0.1:
        ev["hostnames"] = [rnd.choice(addresses)]
    if rows and rnd.random() < 0.1:
        ev["scope_item"] = rnd.choice(rows)
    if rnd.random() < 0.4:
        ev["addresses"] = [f"{a}/32" for a in rnd.sample(addresses, rnd.randrange(1, 3))]
    elif rnd.random() < 0.1:
        ev["facts"] = [f"route=10.9.0.0/24 via {rnd.choice(addresses)} dev tun0|ip r"]
    return ev


def random_run(s: EventStore, seed: int, n: int, each: Callable[[dict, str | None, bool], object] | None = None, *,
               facets: bool = False, resumes: bool = False, others: bool = False, logins: bool = False) -> dict[str, int]:
    """Apply `n` random events drawn from `seed`; how many of each kind were applied, and under `refused` how many the
    store refused. `each(event, actor, applied)` runs after every event."""
    rnd = random.Random(seed)
    more = random.Random(f"histories {seed}")
    if not s.state["coverage"]:
        s.apply_many([*({"kind": "scope.add", "section": "in", "entry_kind": kind, "value": value,
                         "source": "engagement.yaml"} for kind, value in (*(("host", r) for r in ROWS),
                                                                          ("domain", DOMAIN))),
                      {"kind": "coverage.seed", "items": list(ROWS)}])
    tally: dict[str, int] = {}

    def record(ev: dict, actor: str | None) -> None:
        returning = _handler(s, ev["scope_item"]) if ev["kind"] == "handler.return" else None
        try:
            s.apply(ev, actor=actor, stamp=stamp_of(s, actor))
        except Refused:
            tally["refused"] = tally.get("refused", 0) + 1
            applied = False
        else:
            tally[ev["kind"]] = tally.get(ev["kind"], 0) + 1
            applied = True
            if ev["kind"] == "handler.spawn" and ev.get("worker_id"):
                session_opened(s, ev["scope_item"], ev["worker_id"], binding=ev.get("binding"),
                               session_id=ev.get("session_id"))
            elif returning is not None and returning.get("worker_id"):
                session_closed(s, returning["worker_id"], ev.get("ending"))
        if each is not None:
            each(ev, actor, applied)
    promote = random.Random(f"promotions {seed}")
    runs = random.Random(f"pipelines {seed}")
    facet_rnd = random.Random(f"facets {seed}")
    crossed = random.Random(f"resumes {seed}")
    helper_rnd = random.Random(f"helpers {seed}")
    other_rnd = random.Random(f"others {seed}")
    login_rnd = random.Random(f"logins {seed}")
    for i in range(n):
        for ev, actor in _histories(s, more, i):
            record(ev, actor)
        if promote.random() < PROMOTIONS:
            record(*_promoted(promote, i))
        if runs.random() < RUNS:
            record(*_run(runs, i))
        if facets and facet_rnd.random() < FACETS:
            record(*_facets(s, facet_rnd, i))
        if facets and helper_rnd.random() < HELPERS:
            record(*_helper(s, helper_rnd, i))
        if resumes and crossed.random() < RESUMES:
            for ev, actor in _resumed(s, crossed, i):
                record(ev, actor)
        if others and other_rnd.random() < OTHERS:
            record(*_other(s, other_rnd, i))
        if logins and login_rnd.random() < LOGINS:
            record(*_login(s, login_rnd, i))
        record(*_event(s, rnd, i))
    con = sqlite3.connect(f"file:{s.path}?mode=ro", uri=True)
    try:
        oldest = con.execute("SELECT MIN(v) FROM events").fetchone()[0]
    finally:
        con.close()
    assert oldest is None or oldest >= EVENT_FLOOR, f"the run recorded an event at v{oldest}, below the floor"
    return tally
