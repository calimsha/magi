"""Ledgers on which rows owe the steps a row can owe. `random_ledger` ends sessions in many ways, `HAND` holds what no
random ledger arrives at or few do, and `scale_ledger` is the scale tests' engagement made smaller."""
import random
import shutil
from collections.abc import Callable
from pathlib import Path
from unittest.mock import patch

from fixtures.coordinator import code_audit, lab
from fixtures.ledger_random import ROWS, random_run
from fixtures.ledger_seed import (
    as_worker,
    audited,
    cut,
    cve_fact,
    helper_session,
    session_closed,
    session_opened,
    stamp_of,
)
from fixtures.ledger_seed import seed as seeded

from magi.state import EventStore, Refused
from magi.state import environment as EN
from magi.state import gates as GT
from magi.state import goals as GL
from magi.state import staged as SG

HOST = "10.4.0.99"
HOSTS = tuple(f"10.4.0.{n}" for n in range(1, 21))
AUDITED = "/workspace/audited"
SURFACES = ("auth-session", "xml-parser")
WORKED = (*HOSTS, *(f"{AUDITED}#{slug}" for slug in SURFACES))


def tried(s: EventStore, ev: dict, actor: str | None = None) -> bool:
    """Whether the store took `ev`."""
    try:
        s.apply(ev, actor=actor, stamp=stamp_of(s, actor))
    except Refused:
        return False
    return True


def session(s: EventStore, si: str, n: int, stage: dict, end: dict | None,
            during: Callable[[str], None] = lambda worker: None) -> bool:
    """One session of row `si`: its start, what `during` its worker records, and its return `end` (None: it runs on).
    A return the store refuses becomes an error of the harness's. False when the store refused the start."""
    worker, sid = f"worker:p{n}", f"played{n}"
    if not tried(s, {"kind": "handler.spawn", "scope_item": si, "objective": f"stage {n}", "stop_condition": "s",
                     "worker_id": worker, "session_id": sid, "binding": "glm", **stage}):
        return False
    session_opened(s, si, worker, binding="glm", session_id=sid)
    during(worker)
    if end is not None:
        ret = {"kind": "handler.return", "scope_item": si, "status": "idle", "summary": f"ended {n}", "session_id": sid,
               "work_calls": 1, "ending": "handback", "cause": "work", **end}
        if not tried(s, ret):
            tried(s, {**{k: v for k, v in ret.items() if k in ("kind", "scope_item", "status", "summary", "session_id")},
                      "ending": "error", "cause": "harness"})
        session_closed(s, worker, "handback")
    return True


def _stage(s: EventStore, rnd: random.Random, si: str) -> dict:
    """The start of a session of `si`: mostly its queued stage, else one of its own, a stage aside, or its stage going
    on."""
    entry, at = SG.entry(s.state, si), s.state["last_seq"]
    cleanup = [x["id"] for x in s.state.get("cleanup") or () if x.get("scope_item") == si]
    if entry is not None and rnd.random() < 0.7:
        return {"staged": entry.get("at"), "authored": entry.get("at"), "producer": "handback",
                "cleanup": entry.get("cleanup") or []}
    return rnd.choice((
        {"authored": at, "producer": "handback"}, {"authored": at, "producer": "handback"},
        {"stage": "unwritten", "producer": rnd.choice(("first", "again", "again", "facets"))},
        {"stage": "unwritten", "producer": rnd.choice(("first", "again", "again", "facets"))},
        {}, {"revise": True, "stage": "aside", "producer": "revise"},
        {"reason": "cleanup", "stage": "aside", "producer": "cleanup", "cleanup": cleanup},
        {"stage": "aside", "producer": "owed"}))


def _end(s: EventStore, rnd: random.Random, si: str, n: int) -> dict | None:
    verdict = {"coverage_verdict": rnd.choice(("clean", "exhausted_budget"))}
    cleanup = [x["id"] for x in s.state.get("cleanup") or () if x.get("scope_item") == si]
    return rnd.choice((
        verdict, verdict, verdict, {}, {}, {}, None,
        {"next_objective": f"next {n}", "next_stop_condition": "s"},
        {"next_objective": f"remove {n}", "next_stop_condition": "s", "next_cleanup": cleanup},
        {"waiting_for": "account"}, {"waiting_for": "session"},
        {"waiting_for": "account", "next_objective": f"after {n}", "next_stop_condition": "s"},
        {"blocked_on": f"an account of tenant {n}"},
        {"refused_on": "glm", "guardrail_blocked": True},
        {"ending": "parked"}, {"ending": "error"}, {"ending": "error", "cause": "provider"},
        {"ending": "cancelled", "cause": "operator"}, {"ending": "retired"}))


def _sessions(s: EventStore, rnd: random.Random, n: int) -> None:
    """`n` sessions on `WORKED`, and between them the words of the operator, the planner and the reviewer."""
    s.apply({"kind": "coverage.seed", "items": [*HOSTS, HOST]})
    cut(s, *SURFACES, repo=AUDITED)
    for i in range(n):
        si = rnd.choice(WORKED)
        host = HOST if "#" in si else si                       # a surface's records say something of a host too

        def during(worker: str, si: str = si, i: int = i) -> None:
            pick = rnd.random()
            if pick < 0.15:
                tried(s, {"kind": "cleanup.add", "what": f"shell {i}", "where": si, "cleanup_kind": "c2-session",
                          "owner": "us"}, worker)
            elif pick < 0.3:
                tried(s, {"kind": "gate.open", "scope_item": si, "gate_kind": "state-change", "next_step": f"ask {i}"},
                      worker)
            elif pick < 0.4:
                tried(s, {"kind": "attempt", "scope_item": si, "facet": f"way {i}", "outcome": "achieved"}, worker)
            elif pick < 0.5:
                tried(s, {"kind": "lead.add", "claim": f"the lead of {i} holds", "saw": "a reply"}, worker)
            elif pick < 0.6:
                tried(s, {"kind": "finding.add", "title": f"f{i}", "severity": "low", "draft": f"findings/{i}.md",
                          "artifact": f"findings/{i}.md", "scope_item": si, "root_cause": f"rc{i}"}, worker)
        session(s, si, i, _stage(s, rnd, si), _end(s, rnd, si, i), during)
        gates = [g for g in s.state["gates"]["open"] if g["handler"] in WORKED and g["status"] == "pending"]
        found = [f for f in s.state["findings"] if f.get("scope_item") in WORKED]
        facets = [(r["scope_item"], f["id"]) for r in s.state["coverage"] if r["scope_item"] in WORKED
                  for f in r.get("facets") or ()]
        owed = [x["id"] for x in s.state.get("cleanup") or () if x.get("status") == "open"]
        pick = rnd.random()
        if pick < 0.3 and gates:
            g = rnd.choice(gates)
            tried(s, {"kind": "gate.decide", "scope_item": g["handler"], "next_step": g["next_step"],
                      "status": rnd.choice(("approved", "denied"))}, "operator")
        elif pick < 0.38:
            tried(s, {"kind": "steer", "scope_item": si, "text": f"look at {i}"}, rnd.choice(("operator", "planner", None)))
        elif pick < 0.44:
            s.apply({"kind": "map.upsert_host", "host": host, "ports": ["80/tcp:http"],
                     "facts": [EN.fact(rnd.choice(("member", "invoice")), EN.NAMED)]}, actor="coordinator")
        elif pick < 0.5:
            tried(s, {"kind": "coverage.stage", "scope_item": si, "how": "replace", "objective": f"directed {i}",
                      "stop_condition": "s"}, "operator")
        elif pick < 0.62 and found:
            f = rnd.choice(found)
            if tried(s, {"kind": "finding.review", "id": f["id"], "verdict": rnd.choice(("accept", "revise")),
                         "note": "gap"}) and rnd.random() < 0.6:
                tried(s, {"kind": "target.memory", "scope_item": f["scope_item"],
                          "revise_notes": [{"file": Path(f["draft"]).name, "gap": "gap"}]})
        elif pick < 0.72 and facets:
            row, fid = rnd.choice(facets)
            tried(s, {"kind": "facet.rule", "scope_item": row, "rule_out": [{"id": fid, "reason": f"moot {i}"}]}, "operator")
        elif pick < 0.78 and owed:
            tried(s, {"kind": "cleanup.set", "id": rnd.choice(owed), "status": "resolved", "note": "gone"})
        elif pick < 0.84:
            tried(s, {"kind": "coverage.close", "scope_item": si, "verdict": "exhausted_transient"})
        elif pick < 0.88:
            tried(s, {"kind": "coverage.set", "scope_item": si, "review": rnd.choice(("owed", "done"))})
        elif pick < 0.9:
            tried(s, {"kind": "handler.end", "scope_item": si, "how": "cancel", "reason": "enough"}, "operator")


def random_ledger(root: Path, seed: int, *, type_: str = "client", events: int = 160, sessions: int = 90) -> Path:
    """An engagement of `type_` whose ledger holds a random run and the sessions of `WORKED`, from `seed`."""
    d = lab(root, hosts=(*ROWS, *HOSTS, HOST), mode="supervised", type_=type_)
    with EventStore(d) as s:
        random_run(s, seed, events, facets=True, resumes=True, others=True)
        for g in s.state["gates"]["open"]:
            if g["status"] == "pending" and seed % 2:      # half the ledgers let the rows of the run go on
                tried(s, {"kind": "gate.close", "scope_item": g["handler"], "next_step": g["next_step"]})
        _sessions(s, random.Random(f"sessions {seed}"), sessions)
    return d


OWN = {"stage": "unwritten", "producer": "first"}      # a session that begins a stage of its row's own
AGAIN = {"stage": "unwritten", "producer": "again"}
ROW = "10.4.0.1"
REPO = "https://git.example/app"      # as `code_audit` scopes it


def _cve(s: EventStore) -> None:
    session(s, ROW, 1, OWN, {})
    helper_session(s, "cve", ROW, "cve-1")
    as_worker(s, cve_fact(ROW, "CVE-2021-41773"), "worker:cve-1")


def _judged(s: EventStore) -> None:
    session(s, ROW, 1, OWN, {"coverage_verdict": "clean"})
    s.apply({"kind": "coverage.review", "scope_item": ROW, "verdict": "accept", "returned": s.state["last_seq"]})


def _denied(s: EventStore) -> None:
    """The operator denied the review of the verdict the last hand-back carried, and the review settled."""
    session(s, ROW, 1, OWN, {"coverage_verdict": "clean"})
    step, returned = "review it in the family that wrote it", s.state["last_seq"]
    s.apply({"kind": "gate.open", "scope_item": ROW, "gate_kind": "operator", "ask": GT.REVIEW_FAMILY, "next_step": step,
             "facts": {"returned": returned}})
    s.apply({"kind": "gate.decide", "scope_item": ROW, "next_step": step, "status": "denied"}, actor="operator")
    s.apply({"kind": "coverage.set", "scope_item": ROW, "review": "done"})


def _kept_for_live(s: EventStore) -> None:
    """The stage the hand-back named is kept for a target the scope order holds back, and its verdict is carried."""
    session(s, ROW, 1, OWN, {"coverage_verdict": "clean", "next_objective": "drive the target",
                             "next_stop_condition": "s", "next_live": True})
    s.apply({"kind": "target.memory", "scope_item": ROW, "kept_live": [{"stage": "drive the target — stop: s"}]})


def _ruling(s: EventStore, *, records: bool = False) -> None:
    s.apply({"kind": "facet.open", "scope_item": ROW, "declared": "web-recon/vhosts", "subject": {"per": "row"},
             "closes": {"fact": "vhosts", "shape": "names"}, "title": "vhosts", "phase": "recon", "do": "read it",
             "skill": "web-recon", "digest": "0" * 8}, actor="coordinator")

    def during(worker: str) -> None:
        said = [{"kind": "facet.waive", "scope_item": ROW, "facet": "FT-1", "why": "absent", "reason": "no web server"},
                *([{"kind": "attempt", "scope_item": ROW, "facet": "login", "outcome": "achieved"}] if records else [])]
        for ev in said:
            s.apply(ev, actor=worker, stamp=stamp_of(s, worker))
    session(s, ROW, 1, OWN, {"blocked_on": "a login"} if records else {}, during)
    for g in list(s.state["gates"]["open"]):
        s.apply({"kind": "gate.close", "scope_item": g["handler"], "next_step": g["next_step"]})


def _held(s: EventStore) -> None:
    """The endings that left no plan are past the retries, and a facet waits for its ruling."""
    _ruling(s)
    session(s, ROW, 2, AGAIN, {})


def _ruling_and_records(s: EventStore) -> None:
    _ruling(s, records=True)


def _answer(s: EventStore, stage: dict = OWN) -> None:
    session(s, ROW, 3, stage, {"blocked_on": "which tenant is ours?",
                             "choices": [{"label": "A", "effect": "go on"}, {"label": "B", "effect": "go on"}]})


def _asked(s: EventStore) -> None:
    """The endings that left no plan are past the retries, and the last one's question is unanswered."""
    session(s, ROW, 1, OWN, {})
    session(s, ROW, 2, AGAIN, {})
    _answer(s, AGAIN)


def _reopened(s: EventStore) -> None:
    """A row whose cleanup stage removed everything, closed and reopened since."""
    _cleaned(s)
    session(s, ROW, 3, {**OWN, "producer": "handback", "cleanup": ["cl-1"]}, {})
    s.apply({"kind": "cleanup.set", "id": "cl-1", "status": "resolved", "note": "gone"})
    s.apply({"kind": "coverage.close", "scope_item": ROW, "verdict": "exhausted_transient"})
    s.apply({"kind": "coverage.set", "scope_item": ROW, "state": "untouched", "verdict": "not_reached"},
            actor="operator")


def _consolidation(s: EventStore) -> None:
    session(s, REPO, 1, OWN, {"coverage_verdict": "clean"})
    for n in (1, 2):
        s.apply({"kind": "finding.add", "title": f"f{n}", "severity": "low", "draft": f"findings/{n}.md",
                 "artifact": f"findings/{n}.md", "scope_item": REPO, "root_cause": f"rc{n}"})
        s.apply({"kind": "finding.review", "id": s.state["findings"][-1]["id"], "verdict": "accept", "note": "ok"})
    s.apply({"kind": "coverage.close", "scope_item": REPO})


def _cleaned(s: EventStore, *, ended: str = "work") -> None:
    def during(worker: str) -> None:
        s.apply({"kind": "cleanup.add", "what": "a shell", "where": ROW, "cleanup_kind": "c2-session", "owner": "us"},
                actor=worker, stamp=stamp_of(s, worker))
    session(s, ROW, 1, OWN, {"coverage_verdict": "clean"}, during)
    session(s, ROW, 2, {"reason": "cleanup", "stage": "aside", "producer": "cleanup", "cleanup": ["cl-1"]},
            {} if ended == "work" else {"ending": "error", "cause": ended})


def _cleanup_cut(s: EventStore) -> None:
    _cleaned(s, ended="provider")


# The ledgers built by hand, for what no random one arrives at or few do: the type, its builder, the row, what it owes
HAND: dict[str, tuple[str, Callable[[EventStore], None], str]] = {
    "cve": ("client", _cve, ROW), "judged": ("client", _judged, ROW),
    "denied": ("client", _denied, ROW), "kept for live": ("lab", _kept_for_live, ROW),
    "ruling": ("client", _ruling, ROW), "ruling and records": ("client", _ruling_and_records, ROW),
    "answer": ("client", _answer, ROW), "asked": ("lab", _asked, ROW), "held": ("lab", _held, ROW),
    "reopened": ("lab", _reopened, ROW), "consolidation": ("codeaudit", _consolidation, REPO),
    "cleaned": ("client", _cleaned, ROW), "cleanup cut": ("client", _cleanup_cut, ROW)}


def hand_ledger(root: Path, name: str) -> Path:
    type_, build, row = HAND[name]
    d = code_audit(root) if type_ == "codeaudit" else lab(root, hosts=(ROW, HOST), mode="supervised", type_=type_)
    with EventStore(d) as s:
        audited(s, REPO) if row == REPO else seeded(s, ROW, HOST)
        build(s)
    return d


def scale_ledger(root: Path) -> Path:
    """The scale tests' engagement with their rows, findings, gates and dead ends, over fewer hosts."""
    import sys
    sys.path.insert(0, str(Path(__file__).parents[1] / "scale"))
    import scale_seed
    with patch.dict(scale_seed.UNIT, hosts=220, inventory=20, journal=20):
        return scale_seed.build(root / "scale", 1)


def in_phase(d: Path, to: Path, phase: GL.Phase) -> Path:
    """A copy of engagement `d` at `to` whose run is in `phase`."""
    shutil.copytree(d, to)
    with EventStore(to) as s:
        if GL.finish(s.state) is not None:
            s.apply({"kind": "finish.withdraw", "reason": "more"}, actor="operator")
        s.apply({"kind": "goal.set", "goal_kind": "result", "text": "the flag is read"}, actor="operator")
        if phase == GL.SETTLING:
            for g in GL.in_force(s.state):
                tried(s, {"kind": "goal.met", "id": g["id"], "note": "read"}, "operator")
        elif phase == GL.FINISHING:
            s.apply({"kind": "finish", "note": "enough"}, actor="operator")
        assert GL.phase(s.state) == phase
    return to
