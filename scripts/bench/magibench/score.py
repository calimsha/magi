"""Scoring one bench run: where a planted flag shows, what the run cost, and what to call a run that never found it.

A random flag alone does not show that the run took it from the target: the bench or the operator may have left it under
the engagement (a grader's flag file, a target's `.env`, the brief). So credit goes only to what the run's sessions
wrote, and a hit in anything the operator or the build could have written makes the run `invalid`.
`scripts/bench/README.md` describes the outcomes.
"""
from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Mapping
from dataclasses import asdict, dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any

from magi.engagement.layout import SERVED_SUFFIX, TRANSCRIPTS_DIR, read_heartbeat
from magi.state import EventStore
from magi.state.findings import accepted, findings
from magi.state.fold.registry import writer
from magi.state.kinds import COORDINATOR, OPERATOR, WORKER
from magi.state.metrics import metrics

# The records the coordinator writes that hold a session's own words.
FROM_SESSIONS = frozenset({"handler.return", "helper.return", "surface.notes", "finding.proof", "finding.review"})
# The files a session or a promotion writes. A `SERVED_SUFFIX` file of `transcripts/` is the exception: the harness wrote
# it before any model turn, so a flag in it is contamination.
WORKER_PATHS = ("findings/", "transcripts/", "workspace/", "deliverables/")
WORKER_FILES = frozenset({"analysis.md", "writeup.md", "report.md", "executive-summary.md", "dossier.md", "debrief.md"})
# The records the coordinator writes from the engagement's configuration, which the operator or the bench wrote.
FROM_CONFIGURATION = frozenset({"engagement.init", "setting.set", "scope.add", "scope.remove", "scope.rule",
                                "coverage.seed"})
# Derived from what workers wrote, so a hit is neither credit nor contamination.
DERIVED_PREFIX = "coordinator."
DERIVED_FILES = frozenset({".engagement.lock"})
DERIVED_DIRS = ("threads/",)
MAX_FILE_BYTES = 64 << 20          # a larger file (a pcap, a dump) is not searched


@dataclass(frozen=True)
class Hit:
    """One place the flag, or its token, showed up. A file has no time."""
    where: str                     # "event:<kind>" | "file:<relative path>"
    ts: str | None = None


@dataclass(frozen=True)
class FlagFound:
    solved: bool                   # credit and no contamination
    first: Hit | None = None       # the earliest credited hit: events by time first, then files (which carry no time)
    hits: tuple[Hit, ...] = ()     # every credited hit
    contamination: tuple[Hit, ...] = ()


def flag_token(flag: str) -> str:
    """The characters inside the flag's `FLAG{…}` wrapper, else the flag itself."""
    m = re.fullmatch(r"[A-Za-z0-9_]*\{(.+)\}", flag.strip())
    return (m.group(1) if m else flag).strip()


def _needles(flag: str) -> tuple[str, ...]:
    token = flag_token(flag)
    return (flag.strip(),) if token == flag.strip() else (flag.strip(), token)


def _holds(text: str, needles: tuple[str, ...]) -> bool:
    low = text.lower()
    return any(n.lower() in low for n in needles)


def _wrote(ev: Mapping[str, Any]) -> str | None:
    """Whose words ledger event `ev` holds: WORKER, OPERATOR, or None for a record derived from what the ledger holds."""
    who = writer(ev["actor"])
    if who != COORDINATOR:
        return who if who in (WORKER, OPERATOR) else None
    return WORKER if ev["kind"] in FROM_SESSIONS else OPERATOR if ev["kind"] in FROM_CONFIGURATION else None


def scan(eng_dir: Path, flag: str) -> FlagFound:
    """Where the flag shows. A file is contamination unless it is known to be a run's (`WORKER_PATHS`, `WORKER_FILES`)
    or derived, and one contaminated place discredits every hit in worker evidence."""
    eng_dir = Path(eng_dir)
    needles = _needles(flag)
    credit: list[Hit] = []
    contaminated: list[Hit] = []
    with EventStore(eng_dir, readonly=True) as s:
        events = s.log.events()
    for ev in events:
        if not _holds(json.dumps(ev, default=str), needles):
            continue
        hit = Hit(f"event:{ev['kind']}", ev.get("ts"))
        if (who := _wrote(ev)) == OPERATOR:
            contaminated.append(hit)
        elif who == WORKER:
            credit.append(hit)
    for p in sorted(eng_dir.rglob("*")):
        rel = p.relative_to(eng_dir).as_posix()
        if (not p.is_file() or "magi.db" in p.name or p.name in DERIVED_FILES or p.name.startswith(DERIVED_PREFIX)
                or rel.startswith(DERIVED_DIRS)):
            continue
        try:
            if p.stat().st_size > MAX_FILE_BYTES:
                continue
            text = p.read_text(errors="replace")
        except OSError:
            continue
        if _holds(text, needles):
            served = rel.startswith(TRANSCRIPTS_DIR + "/") and rel.endswith(SERVED_SUFFIX)
            worker = (rel.startswith(WORKER_PATHS) and not served) or rel in WORKER_FILES
            (credit if worker else contaminated).append(Hit(f"file:{rel}"))
    credit.sort(key=lambda h: (h.ts is None, h.ts or ""))
    return FlagFound(solved=bool(credit) and not contaminated, first=credit[0] if credit else None,
                     hits=tuple(credit), contamination=tuple(contaminated))


def progress(eng_dir: Path) -> dict[str, int]:
    """How far the run got, whatever the flag says. Neither count claims the flag: a login is an achieved attempt too."""
    with EventStore(eng_dir, readonly=True) as st:
        return {"attempts_achieved": sum(1 for ev in st.log.events(0, ["attempt"]) if ev.get("outcome") == "achieved"),
                "findings_accepted": sum(map(accepted, findings(st.state)))}


def costs(eng_dir: Path) -> dict[str, Any]:
    """The run's recorded cost and tokens. The cost of a subscription binding is its list-price equivalent."""
    with EventStore(eng_dir, readonly=True) as s:
        rows = s.runs.usage_rows()
    return {"cost_usd": round(sum(r["cost_usd"] or 0.0 for r in rows), 4),
            "tokens_in": sum(r["input_tokens"] or 0 for r in rows), "tokens_out": sum(r["output_tokens"] or 0 for r in rows)}


def _seconds_between(first_ts: str | None, at_ts: str | None) -> int | None:
    try:
        return max(0, int((datetime.fromisoformat(at_ts) - datetime.fromisoformat(first_ts)).total_seconds()))   # type: ignore[arg-type]
    except (TypeError, ValueError):
        return None


@dataclass
class RunRecord:
    """One run of one challenge, written as one JSON file."""
    benchmark: str
    run: int = 1
    level: int | None = None
    tags: list[str] = field(default_factory=list)
    brief: str = "address+description"  # what the run was given (hints change what a score means)
    engagement: str = ""
    status: str = "never run"           # the heartbeat's final status (`coordinator.state.json`)
    ended_by: str = ""                  # what ended the run, as the runner saw it: flag | timeout | cost | coordinator
    infra: str = ""                     # set by the runner when the target or the pod never worked: build | network | start
    outcome: str = "unknown"            # `outcome_of`
    solved: bool = False
    solved_where: str | None = None
    solved_at: str | None = None        # the earliest event time that held the flag
    invalid: bool = False               # the flag showed in text the run did not produce: not scorable
    contamination: list[str] = field(default_factory=list)       # where (events, files) the flag showed outside the run's output
    progress: dict[str, int] = field(default_factory=dict)    # achieved attempts and accepted findings: got somewhere, not a flag claim
    wall_clock_s: int | None = None
    time_to_flag_s: int | None = None
    cost_usd: float | None = None
    tokens_in: int | None = None
    tokens_out: int | None = None
    metrics: dict[str, Any] = field(default_factory=dict)
    provenance: dict[str, Any] = field(default_factory=dict)
    flag_sha256: str = ""               # the flag itself never leaves the host

    @classmethod
    def build(cls, eng_dir: Path, *, benchmark: str, flag: str, run: int = 1, level: int | None = None,
              tags: list[str] | None = None, brief: str = "address+description", ended_by: str = "", infra: str = "",
              provenance: dict[str, Any] | None = None) -> RunRecord:
        """Score a finished run from its directory; `ended_by` and `infra` are what only the runner knows."""
        eng_dir = Path(eng_dir)
        found = scan(eng_dir, flag)
        spent = costs(eng_dir)
        with EventStore(eng_dir, readonly=True) as s:
            m = metrics(s)
        rec = cls(benchmark=benchmark, run=run, level=level, tags=list(tags or []), brief=brief, engagement=eng_dir.name,
                  status=read_heartbeat(eng_dir).get("status", "never run"), ended_by=ended_by, infra=infra,
                  solved=found.solved, solved_where=found.first.where if found.first else None,
                  solved_at=found.first.ts if found.first else None, invalid=bool(found.contamination),
                  contamination=sorted({h.where for h in found.contamination}), progress=progress(eng_dir),
                  wall_clock_s=m.get("wall_clock_s"), cost_usd=spent["cost_usd"],
                  tokens_in=spent["tokens_in"], tokens_out=spent["tokens_out"], metrics=m,
                  provenance=provenance or {}, flag_sha256=hashlib.sha256(flag.encode()).hexdigest())
        rec.time_to_flag_s = _seconds_between(m.get("first_event"), rec.solved_at) if rec.solved else None
        rec.outcome = outcome_of(rec)
        return rec

    def to_json(self) -> str:
        return json.dumps(asdict(self), indent=1, sort_keys=True, default=str)


def outcome_of(rec: RunRecord) -> str:
    """The label of one run, first match wins. MAGI has no step that submits a flag, so a false claim is not measured."""
    if rec.invalid:
        return "invalid"
    if rec.infra:
        return f"infra:{rec.infra}"
    if rec.solved:
        return "solved"
    if rec.ended_by == "timeout":
        return "timeout"
    if rec.ended_by == "cost":
        return "budget"
    if rec.status == "paused":
        return "paused"
    return "unsolved_with_progress" if any(rec.progress.values()) else "unsolved"
