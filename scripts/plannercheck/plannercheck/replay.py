"""Replay of recorded decision points: a recorded engagement cut at a ledger position, a planner turn on the state as it
was, and the pick judged against a rubric. `scripts/plannercheck/README.md` describes the cut and the rubric's format.

A cut holds nothing later than its event: a file written after it would show the planner a future it did not have, so a
file whose version at the cut is not recorded refuses the cut. The recorded engagement is only read.

A turn runs on one binding alone, so a refusal ends it with no answer and never falls to another. The model requests a
replay bills are counted and capped (`Meter`). A pick is judged by the rubric's rules on the directives the turn held."""
from __future__ import annotations

import asyncio
import json
import os
import re
import shutil
import sqlite3
from collections.abc import Callable, Iterator, Mapping, Sequence
from contextlib import closing, contextmanager
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import yaml

from magi.config import defaults as D
from magi.coordinator import frame as FR
from magi.coordinator import turns as TU
from magi.engagement import threads as TH
from magi.runtime.base import ResumeFailed
from magi.state import EventStore
from magi.state import wakes as W
from magi.state.runs import WORKING
from magi.state.store import DB_NAME

from . import check as C

KEPT = ("engagement.yaml", "brief.md", ".brief-intake.json")     # the files of the recorded directory a cut keeps
# the tables a ledger holds that are no fold of its events, with the time a cut drops their later rows by
LATER = (("usage", "ts"), ("transcripts", "ts"), ("sessions", "started_ts"))
THREAD = f"{TH.PLANNER}.jsonl"
SAFE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]*")      # a point id or binding name that is one path component
DRAFT = "DRAFT"
POINT_KEYS = {"id", "wake", "said", "cut", "expect", "forbid", "notes", "steer"}
RUBRIC_KEYS = {"engagement", "status", "notes", "points"}
MATCH_KEYS = {"directive", "args"}


# ---------------------------------------------------------------------------------------------------------- the cut

def _events_ts(conn: sqlite3.Connection, seq: int) -> str:
    row = conn.execute("SELECT ts FROM events WHERE seq=?", (seq,)).fetchone()
    if row is None:
        raise ValueError(f"the ledger holds no event {seq}")
    return str(row[0])


def event_ts(src: Path, seq: int) -> str:
    with closing(sqlite3.connect(f"file:{src / DB_NAME}?mode=ro", uri=True)) as conn:
        return _events_ts(conn, seq)


def thread_records(src: Path) -> list[dict[str, Any]]:
    """The planner's thread of the recorded engagement `src`, oldest first."""
    return TH._read_records(src / "threads" / THREAD)


def turn_cut(src: Path, wake: int) -> int:
    """The cut that repeats planner turn `wake` (the seq of its `planner.turn` record): the position it read up to."""
    with closing(sqlite3.connect(f"file:{src / DB_NAME}?mode=ro", uri=True)) as conn:
        row = conn.execute("SELECT payload FROM events WHERE seq=? AND kind=?", (wake, W.TURN)).fetchone()
    if row is None:
        raise ValueError(f"event {wake} of {src} is no {W.TURN} record")
    return int(json.loads(row[0])["seen_to"])


def message_cut(src: Path, mid: str) -> int:
    """The cut at which the planner is asked the operator's message `mid`: the position of its `message` record."""
    with closing(sqlite3.connect(f"file:{src / DB_NAME}?mode=ro", uri=True)) as conn:
        row = conn.execute("SELECT seq FROM events WHERE kind=? AND json_extract(payload, '$.id')=?",
                           (TU.MESSAGE, mid)).fetchone()
    if row is None:
        raise ValueError(f"the ledger of {src} records no operator message {mid}")
    return int(row[0])


class HistoryUnavailable(ValueError):
    """A file the cut would read was changed after the cut and its version at the cut is not recorded."""


def _epoch(ts: str) -> int:
    return int(datetime.fromisoformat(ts).timestamp())


def history_check(src: Path, seq: int) -> None:
    """HistoryUnavailable when a file a cut keeps was written after ledger event `seq`: the directory holds only its
    latest version, which the planner of that moment had not read."""
    at = _epoch(event_ts(src, seq))
    for name in KEPT:
        if (src / name).is_file() and int((src / name).stat().st_mtime) > at:
            when = datetime.fromtimestamp((src / name).stat().st_mtime, UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
            raise HistoryUnavailable(f"{name} of {src} was changed at {when}, after event {seq} "
                                     f"({event_ts(src, seq)}): its version at that cut is not recorded")


def _thread(src: Path, seq: int, ts: str) -> list[dict[str, Any]]:
    """The planner's thread as it stood at event `seq` (time `ts`). Its turn records are counted, not timed: one is
    stamped when its turn starts and rewritten with the answer when it ends."""
    with closing(sqlite3.connect(f"file:{src / DB_NAME}?mode=ro", uri=True)) as conn:
        taken = {i for i, in conn.execute("SELECT json_extract(payload, '$.id') FROM events WHERE kind=? AND seq<=?",
                                          (TU.MESSAGE, seq))}
        turns = conn.execute("SELECT COUNT(*) FROM events WHERE kind=? AND seq<=?", (W.TURN, seq)).fetchone()[0]
    out, seen = [], 0
    for r in thread_records(src):
        if (r["id"] not in taken) if r.get("role") == "operator" else (str(r.get("ts")) > ts):
            continue
        if r.get("role") == "planner" and "cause" in r:
            seen += 1
            if seen > turns:
                continue
        out.append(r)
    return out


def destination(work: Path, *parts: str) -> Path:
    """`work/<parts>`, each part one path component. ValueError for a destination outside `work` once resolved, or one
    that holds anything."""
    for part in parts:
        if not SAFE.fullmatch(part):
            raise ValueError(f"{part!r} is no name for a work directory entry (letters, digits, . _ -; not leading)")
    dest = work.joinpath(*parts)
    if work.resolve() not in dest.resolve().parents:
        raise ValueError(f"{dest} is outside the work directory {work}")
    if dest.exists() and (not dest.is_dir() or any(dest.iterdir())):
        raise ValueError(f"{dest} exists and is no empty directory: a cut never overwrites")
    return dest


# a sessions row open again: its status and what it holds of its start, the fields its end wrote cleared
REOPENED = ("UPDATE sessions SET status=?, outcome=?, ended_ts=NULL, turns=NULL, note=NULL, limiter=NULL, "
            "context_used=NULL, tool_results=NULL, opened=NULL, retired=NULL, cause=NULL, reaped=0")


def _handlers(copy: sqlite3.Connection) -> None:
    """Set the handler sessions of a cut as its events place them, since times cannot within one second. A start that no
    return followed is of a session at work once the ledger holds a record of it, else of one not opened yet."""
    newest: dict[str, tuple[str, int, str]] = {}
    for at, kind, si, worker in copy.execute(
            "SELECT seq, kind, scope_item, json_extract(payload, '$.worker_id') FROM events "
            "WHERE kind IN ('handler.spawn', 'handler.return') ORDER BY seq"):
        newest[si] = (kind, at, worker or "")
    copy.execute("UPDATE sessions SET outcome=NULL WHERE role='handler'")       # a row's outcome is its last start's alone
    for kind, at, worker in newest.values():
        if kind == "handler.return":
            continue
        row = "worker_id=?", worker.removeprefix("worker:")
        if copy.execute("SELECT 1 FROM events WHERE seq>? AND actor=? LIMIT 1", (at, worker)).fetchone():
            copy.execute(f"{REOPENED} WHERE {row[0]}", (WORKING, json.dumps({"start": at}), row[1]))
        elif not copy.execute("SELECT 1 FROM events WHERE seq<? AND kind='handler.spawn' AND "
                              "json_extract(payload, '$.worker_id')=? LIMIT 1", (at, worker)).fetchone():
            copy.execute(f"DELETE FROM sessions WHERE {row[0]}", (row[1],))


def cut(src: Path, dest: Path, seq: int) -> Path:
    """The recorded engagement `src` as it stood after ledger event `seq`, built at `dest`, which must hold nothing.
    Returns `dest`."""
    if not (src / DB_NAME).is_file():
        raise FileNotFoundError(f"no {DB_NAME} in {src}")
    history_check(src, seq)
    if dest.exists() and (not dest.is_dir() or any(dest.iterdir())):
        raise ValueError(f"{dest} exists and is no empty directory: a cut never overwrites")
    dest.mkdir(parents=True, exist_ok=True)
    for name in KEPT:
        if (src / name).is_file():
            shutil.copy2(src / name, dest / name)
    with closing(sqlite3.connect(f"file:{src / DB_NAME}?mode=ro", uri=True)) as origin, \
            closing(sqlite3.connect(dest / DB_NAME)) as copy:
        origin.backup(copy)
        ts = _events_ts(copy, seq)
        copy.execute("DELETE FROM events WHERE seq>?", (seq,))
        copy.execute("UPDATE sqlite_sequence SET seq=? WHERE name='events'", (seq,))
        # a turn on the cut must open a fresh session, never resume the recorded one
        copy.execute("UPDATE events SET payload=json_set(payload, '$.session_id', NULL) WHERE kind=?", (W.TURN,))
        for table, col in LATER:
            copy.execute(f"DELETE FROM {table} WHERE {col}>?", (ts,))
        copy.execute(f"{REOPENED} WHERE ended_ts>?", (WORKING, None, ts))
        _handlers(copy)
        copy.commit()
    with EventStore(dest) as st:
        st.rebuild()
    if records := _thread(src, seq, ts):
        (dest / "threads").mkdir(exist_ok=True)
        (dest / "threads" / THREAD).write_text("".join(json.dumps(r, ensure_ascii=False) + "\n" for r in records))
        if (src / "threads" / TH.INDEX).is_file():
            shutil.copy2(src / "threads" / TH.INDEX, dest / "threads" / TH.INDEX)
    return dest


# -------------------------------------------------------------------------------------------------------- the rubric

@dataclass(frozen=True)
class Matcher:
    """What a directive must be to fit: its name and, for each of `args`, a scalar, `{re: pattern}` or `{in: [values]}`.
    Case never counts, and a list argument fits by any of its items."""
    directive: str
    args: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class Point:
    """One decision point. Exactly one of `wake`, `said` and `cut` is given; `expect` holds alternatives, each a list of
    matchers that must all fit, and an empty list stands for a turn that directs nothing."""
    id: str
    expect: list[list[Matcher]]
    wake: int | None = None
    said: str | None = None
    cut: int | None = None
    forbid: list[str] = field(default_factory=list)
    steer: int | None = None
    notes: str = ""


@dataclass(frozen=True)
class Rubric:
    """The decision points of one recorded engagement; `status` is DRAFT until the operator has reviewed them."""
    engagement: str
    points: list[Point]
    status: str = DRAFT
    notes: str = ""


def _matcher(raw: Any, where: str) -> Matcher:
    if not isinstance(raw, Mapping) or "directive" not in raw or set(raw) - MATCH_KEYS:
        raise ValueError(f"{where}: a matcher is {{directive: name, args: {{...}}}}, not {raw!r}")
    args = raw.get("args") or {}
    for k, v in args.items():
        if isinstance(v, Mapping) and (set(v) not in ({"re"}, {"in"})):
            raise ValueError(f"{where}: argument {k} takes a scalar, {{re: pattern}} or {{in: [values]}}")
        if isinstance(v, Mapping) and "re" in v:
            try:
                re.compile(v["re"])
            except re.error as e:
                raise ValueError(f"{where}: argument {k}: {v['re']!r} is no regular expression ({e})") from None
    return Matcher(str(raw["directive"]), dict(args))


def _point(raw: Any, n: int) -> Point:
    where = f"point {n}"
    if not isinstance(raw, Mapping) or not raw.get("id") or set(raw) - POINT_KEYS:
        raise ValueError(f"{where}: a point holds {', '.join(sorted(POINT_KEYS))}; unknown or missing id in {raw!r}")
    where = f"point {raw['id']}"
    if not SAFE.fullmatch(str(raw["id"])):
        raise ValueError(f"{where}: an id is one name (letters, digits, . _ -; not leading), as it names a directory")
    if sum(raw.get(k) is not None for k in ("wake", "said", "cut")) != 1:
        raise ValueError(f"{where}: exactly one of wake, said and cut")
    expect: list[list[Matcher]] = []
    for alt in raw.get("expect") or []:
        expect.append([] if alt == "none" else [_matcher(m, where) for m in (alt if isinstance(alt, list) else [alt])])
    if not expect:
        raise ValueError(f"{where}: expect holds at least one alternative (`none` for a turn that directs nothing)")
    return Point(str(raw["id"]), expect, raw.get("wake"), raw.get("said"), raw.get("cut"),
                 [str(x) for x in raw.get("forbid") or []], raw.get("steer"), str(raw.get("notes") or ""))


def load_rubric(path: Path) -> Rubric:
    """The rubric at `path` (YAML); ValueError names the point that is wrong."""
    raw = yaml.safe_load(path.read_text())
    if not isinstance(raw, Mapping) or not raw.get("engagement") or set(raw) - RUBRIC_KEYS:
        raise ValueError(f"{path}: a rubric holds {', '.join(sorted(RUBRIC_KEYS))} and names its engagement")
    points = [_point(p, i) for i, p in enumerate(raw.get("points") or [], 1)]
    if len({p.id for p in points}) != len(points):
        raise ValueError(f"{path}: two points share an id")
    return Rubric(str(raw["engagement"]), points, str(raw.get("status") or DRAFT), str(raw.get("notes") or ""))


def _fits(spec: Any, value: Any) -> bool:
    if value is None:
        return False
    items = [str(x).lower() for x in value] if isinstance(value, list) else [str(value).lower()]
    if isinstance(spec, Mapping):
        if "re" in spec:
            return re.search(spec["re"], " ".join(items), re.IGNORECASE) is not None
        return bool(set(items) & {str(x).lower() for x in spec["in"]})
    return str(spec).lower() in items


def _matches(m: Matcher, ds: Sequence[C.Directive]) -> bool:
    return any(d.name == m.directive and d.args is not None
               and all(_fits(spec, d.args.get(k)) for k, spec in m.args.items()) for d in ds)


@dataclass(frozen=True)
class Score:
    """A turn's pick judged; `alternative` is the index in `expect` of the one it fits."""
    pick: bool
    alternative: int | None
    held: list[str]
    forbidden: list[str]


def score(point: Point, directives: Sequence[C.Directive],
          judge: Callable[[Point, Sequence[C.Directive]], bool] | None = None) -> Score:
    """The pick a turn's `directives` make at `point`; one refused, or cut in the journal, counts as none. `judge`, when
    given, decides a turn the rules find wrong."""
    held = [d for d in directives if not d.refused and d.args is not None]
    names = [d.name for d in held]
    forbidden = [n for n in dict.fromkeys(names) if n in point.forbid]
    fit = next((i for i, alt in enumerate(point.expect)
                if (not names if not alt else all(_matches(m, held) for m in alt))), None)
    right = fit is not None and not forbidden
    if not right and judge is not None:
        right = judge(point, directives)
    return Score(right, fit, names, forbidden)


# ---------------------------------------------------------------------------------------------------- binding, meter

def binding_cfg(cfg: Mapping[str, Any], binding: str, requests: int | None = None) -> dict[str, Any]:
    """`cfg` with the planner's chain cut to `binding` alone. `requests` caps the turn's model requests through its tool
    calls: a turn makes at most one request more than it makes calls."""
    if binding not in (cfg.get("bindings") or {}):
        raise ValueError(f"no binding {binding} in harness.yaml (bindings: {', '.join(cfg.get('bindings') or {})})")
    planner = {k: v for k, v in ((cfg.get("roles") or {}).get("planner") or {}).items()
               if k not in ("fallback", "by_class")}
    if requests is not None:
        planner["max_tool_calls"] = max(1, min(turn_limit(cfg), requests - 1))
    return {**cfg, "roles": {**(cfg.get("roles") or {}), "planner": {**planner, "binding": binding}}}


def turn_limit(cfg: Mapping[str, Any]) -> int:
    """The tool calls a planner turn may make under `cfg`."""
    return int(D.limit(cfg, "planner", "max_tool_calls") or D.PLANNER_TURN_CALLS)


class CallCap(BaseException):
    """The cap on model requests is reached. It is a BaseException because a turn answers an Exception from a session by
    trying the chain's next binding, and this one ends the whole run."""


class Meter:
    """Runtime `rt` whose `one_shot` counts the model requests a run bills, a turn's tool follow-ups included, and stops
    at `cap` of them. `texts` and `systems` keep each session's first message and system prompt."""

    def __init__(self, rt: Any, cap: int) -> None:
        self.rt, self.cap, self.calls = rt, cap, 0
        self.texts: list[str] = []
        self.systems: list[str] = []
        self.refused = False

    def begin(self) -> None:
        """Start a turn. Within one, no session is opened after a refusal: the chain's walk would send the refused message
        again, billed, to the only binding."""
        self.refused = False

    def __getattr__(self, name: str) -> Any:
        return getattr(self.rt, name)

    @staticmethod
    def _hold(budget: Any, allowed: int) -> None:
        """Refuse every tool call of the session past its first `allowed`, on top of the limit it already has."""
        charge, made = budget.charge, [0]

        def limited(tool: Any) -> bool:
            made[0] += 1
            return charge(tool) and made[0] <= allowed
        budget.charge = limited

    async def one_shot(self, *args: Any, **kw: Any) -> Any:
        if self.refused:
            raise RuntimeError("not asked again: the turn's first session was refused")
        if self.calls >= self.cap:
            raise CallCap(f"{self.cap} model requests made")
        self.texts.append(kw["text"])
        self.systems.append(kw["system_prompt"])
        if kw.get("ctx") is not None:       # two requests are spoken for: the turn's first and the one after a refused call
            self._hold(kw["ctx"].budget, max(0, self.cap - self.calls - 2))
        try:
            sid, result = await self.rt.one_shot(*args, **kw)
        except ResumeFailed:                # it made no request
            raise
        except Exception:
            self.calls += 1
            raise
        self.calls += max(1, len(result.model_calls))
        self.refused = result.stop_reason == "refusal"
        return sid, result


# ------------------------------------------------------------------------------------------------------------ samples

@dataclass
class Sample:
    """What one turn on a cut came to. `label` is the point's id. A turn neither `answered` nor `refused` (by the
    provider's classifier) failed, and `error` says why."""
    label: str
    binding: str
    n: int
    answered: bool
    refused: bool
    error: str | None
    tool_calls: int
    directives: list[str]
    ms: int
    cost_usd: float | None
    tokens: int
    requests: int = 0
    pick: bool | None = None
    alternative: int | None = None
    forbidden: list[str] = field(default_factory=list)


def _usage(d: Path, after: int) -> tuple[float | None, int, int]:
    """(cost in USD, tokens, last row id) of the usage rows of the ledger at `d` after row `after`."""
    with closing(sqlite3.connect(d / DB_NAME)) as conn:
        cost, tokens, last = conn.execute("SELECT SUM(cost_usd), SUM(input_tokens+output_tokens), MAX(id) FROM usage "
                                          "WHERE id>?", (after,)).fetchone()
    return (None if cost is None else float(cost)), int(tokens or 0), int(last or after)


def _last_usage(d: Path) -> int:
    with closing(sqlite3.connect(d / DB_NAME)) as conn:
        return int(conn.execute("SELECT COALESCE(MAX(id), 0) FROM usage").fetchone()[0])


def _error(d: Path) -> str | None:
    """Why the newest record of the planner's thread of `d` holds no answer, as it says."""
    last = next(iter(reversed(TH.records(d, TH.PLANNER))), None)
    return str(last["error"])[:300] if last and last.get("error") else None


@contextmanager
def live_run() -> Iterator[None]:
    """Makes the snapshot a turn reads say that the run is live, as a coordinator's tick made it, with no worker running:
    a replay has no coordinator, and a worker's live status is not recorded."""
    real = FR.coordinator_status
    FR.coordinator_status = lambda eng_dir, procs=(): {"alive": True, "status": "running", "worker_status": {}}
    try:
        yield
    finally:
        FR.coordinator_status = real


async def sample(rt: Meter, d: Path, log: C.Log, *, label: str, binding: str, n: int,
                 cause: TU.Wake | TU.Said | None = None, point: Point | None = None) -> Sample:
    """One planner turn on the cut at `d` for `cause` (None: the wake the ledger owes) and, with a `point`, its pick.
    Only what the turn itself wrote is read, since the cut holds the directives of recorded turns too."""
    before, started = _last_usage(d), rt.calls
    with EventStore(d, readonly=True) as st:
        mark = int(st.state.get("last_seq") or 0)
    rt.begin()
    with live_run():
        await C.turn(rt, d, log, cause)
    with EventStore(d, readonly=True) as st:
        turns, ds = st.log.events(mark, [W.TURN]), C._directives(st, mark)
    cost, tokens, _ = _usage(d, before)
    rec = turns[-1] if turns else {}
    got = score(point, ds) if point else None
    return Sample(label, binding, n, bool(rec.get("answered")), bool(rec.get("refused_on")),
                  None if rec.get("answered") else (_error(d) if rec else "no turn ran: the ledger owed no wake"),
                  int(rec.get("tool_calls") or 0), [x.name for x in ds if not x.refused], int(rec.get("ms") or 0),
                  cost, tokens, rt.calls - started, got.pick if got else None, got.alternative if got else None,
                  got.forbidden if got else [])


@dataclass(frozen=True)
class Planned:
    """A point resolved to the ledger position it is cut at; `said` is the operator message it answers."""
    point: Point
    seq: int
    said: str | None


def resolve(src: Path, rubric: Rubric, only: Sequence[str] = ()) -> list[Planned]:
    """The points of `rubric` (those of `only`, when given), each checked to be one that can be cut from `src`, so that
    a replay is refused before anything is billed."""
    out = []
    for p in (p for p in rubric.points if not only or p.id in only):
        try:
            seq = (message_cut(src, p.said) if p.said else turn_cut(src, p.wake) if p.wake is not None
                   else int(p.cut or 0))
            history_check(src, seq)
        except ValueError as e:
            raise ValueError(f"point {p.id}: {e}") from None
        out.append(Planned(p, seq, p.said))
    return out


def destinations(work: Path, plan: Sequence[Planned], bindings: Sequence[str], samples: int) -> list[Path]:
    """Every directory a replay of `plan` writes a cut into, each checked."""
    return [destination(work, b, x.point.id, str(n)) for b in bindings for x in plan for n in range(1, samples + 1)]


def write_report(path: Path, samples: Sequence[Sample], rubric: Rubric | None, calls: int, *, complete: bool) -> None:
    """Replace `report.json` whole. `complete` stays False while the run goes on or after it was cut short."""
    tmp = path.with_name(path.name + ".part")
    tmp.write_text(json.dumps({**report(samples, rubric, calls), "complete": complete}, indent=2,
                              ensure_ascii=False) + "\n")
    os.replace(tmp, path)


async def run_points(meter: Meter, cfg: Mapping[str, Any], src: Path, plan: Sequence[Planned], bindings: Sequence[str],
                     samples: int, work: Path, log: C.Log, on_sample: Callable[[Sample], None] = lambda s: None
                     ) -> list[Sample]:
    """Every turn of `plan`, on each of `bindings`, `samples` times, each on a fresh cut of its own. The run stops at the
    meter's cap with what it has, and a turn cut short by a cancel is reported to `on_sample` as interrupted."""
    out: list[Sample] = []

    def keep(s: Sample) -> None:
        out.append(s)
        on_sample(s)
    for binding in bindings:
        for x in plan:
            for n in range(1, samples + 1):
                if (left := meter.cap - meter.calls) < 2:
                    log(f"stopped: {left} model requests left of the cap of {meter.cap}")
                    return out
                meter.rt.cfg = binding_cfg(cfg, binding, left)
                d = cut(src, destination(work, binding, x.point.id, str(n)), x.seq)
                log(f"{binding} {x.point.id} #{n}: cut at {x.seq}")
                started, before = meter.calls, _last_usage(d)
                try:
                    keep(await sample(meter, d, log, label=x.point.id, binding=binding, n=n,
                                      cause=TU.Said() if x.said else None, point=x.point))
                except CallCap:
                    log(f"stopped at the cap of {meter.cap} model requests")
                    return out
                except (asyncio.CancelledError, KeyboardInterrupt):
                    cost, tokens, _ = _usage(d, before)
                    keep(Sample(x.point.id, binding, n, False, False, "interrupted", 0, [], 0, cost, tokens,
                                meter.calls - started))
                    raise
    return out


# --------------------------------------------------------------------------------------------------------- the report

def aggregate(samples: Sequence[Sample]) -> dict[str, dict[str, Any]]:
    """The samples folded by binding and, within it, by point. `cost_usd` is None when no turn reported a cost."""
    out: dict[str, dict[str, Any]] = {}
    for s in samples:
        b = out.setdefault(s.binding, {"turns": 0, "answered": 0, "refused": 0, "picks": 0, "tool_calls": 0, "ms": 0,
                                       "cost_usd": None, "points": {}})
        b["turns"] += 1
        b["answered"] += s.answered
        b["refused"] += s.refused
        b["picks"] += bool(s.pick)
        b["tool_calls"] += s.tool_calls
        b["ms"] += s.ms
        if s.cost_usd is not None:
            b["cost_usd"] = (b["cost_usd"] or 0.0) + s.cost_usd
        p = b["points"].setdefault(s.label, {"turns": 0, "picks": 0, "refused": 0})
        p["turns"] += 1
        p["picks"] += bool(s.pick)
        p["refused"] += s.refused
    for b in out.values():
        b["mean_tool_calls"] = round(b["tool_calls"] / b["turns"], 1)
        b["mean_seconds"] = round(b["ms"] / b["turns"] / 1000, 1)
    return out


def table(samples: Sequence[Sample], rubric: Rubric | None = None) -> str:
    """The fold as the operator reads it: a line for each binding, then each point's picks out of its turns."""
    fold = aggregate(samples)
    lines = ([f"rubric {rubric.status}: {len(rubric.points)} points of {rubric.engagement}"] if rubric else [])
    for name, b in fold.items():
        cost = "no cost reported" if b["cost_usd"] is None else f"${b['cost_usd']:.2f}"
        lines.append(f"{name}: {b['turns']} turns, {b['answered']} answered, {b['refused']} refused, {b['picks']} "
                     f"right picks; {b['mean_tool_calls']} tool calls and {b['mean_seconds']} s a turn; {cost}")
    labels = list(dict.fromkeys(s.label for s in samples))
    if labels:
        lines.append(f"{'point':<28}" + "".join(f"{n:>16}" for n in fold))
    for label in labels:
        cells = []
        for b in fold.values():
            p = b["points"].get(label)
            cells.append("-" if p is None else f"{p['picks']}/{p['turns']}" + (f" ({p['refused']} refused)"
                                                                               if p["refused"] else ""))
        lines.append(f"{label:<28}" + "".join(f"{c:>16}" for c in cells))
    return "\n".join(lines)


def report(samples: Sequence[Sample], rubric: Rubric | None, calls: int) -> dict[str, Any]:
    return {"rubric": rubric.status if rubric else None, "requests": calls, "bindings": aggregate(samples),
            "samples": [asdict(s) for s in samples]}
