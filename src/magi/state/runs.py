"""The run tables of `magi.db`, beside the event log: what the harness measured of its own work.

`sessions` holds one row per worker session, `usage` the tokens and cost of each model call (or of a whole
turn), and `transcripts` the index of the exec service's calls, with the proof markers the harness issued.

They are no events: no fold reads them, and a replay or a rebuild leaves them as they are.
docs/architecture/ledger.md ("The run tables") tells what each is for."""
from __future__ import annotations

import json
import secrets
import sqlite3
import threading
import time
from collections.abc import Callable, Collection, Iterator, Mapping, Sequence
from contextlib import AbstractContextManager, contextmanager
from typing import NamedTuple

from magi.clock import utc_stamp

from . import internal_names as IN
from .models import HELPER_ROLES
from .wakes import SAID, usage_worker

# The two session statuses no ending maps to: the one open status, and that of a session cut off (cancelled,
# or found open at a coordinator restart). Archived ledgers hold them, so neither value ever changes.
WORKING = "working"
INTERRUPTED = "interrupted"
SUMMARY_MAX = 200           # the characters of a call's summary the transcripts table keeps (`exec.service`)
EVIDENCE_WRITE = "evidence_write"   # the transcript tool of a job's evidence write: `summary` is the job id
MARKER_ISSUED = "proof_marker"      # the transcript tool of a proof marker the harness issued: `summary` is the marker
MARKER_PREFIX = "mk"                # an issued marker: MARKER_PREFIX-<MARKER_HEX random hex digits>
MARKER_HEX = 10
JOB_DIR = "job_dir"                 # the transcript tool of the directory a job started in, where not the workspace: `summary`
CRACK_ENDED = "crack_ended"         # the transcript tool of how a job that cracks hashes ended: `summary` says it
CRACK_STOPPED = 137                 # its `exit_code` where the harness stopped the job; 0 where all guesses were tried, else 1
MODEL_CALL = "request"      # the `tokens_scope` of a usage row that is one model call; any other row is a turn's total

# One row per worker. On a resume a column set as it comes is this upsert's own, so an earlier part's failure
# never rides on a later row; a COALESCE, or a column not named (`opened`), keeps what was written.
_UPSERT_SESSION_SQL = (
    "INSERT INTO sessions(worker_id, role, binding, session_id, status, scope_item, started_ts, ended_ts, "
    "context_used, context_size, turns, note, limiter, review_kinds, fixed_prompt, retired, cause, booking, outcome) "
    "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?) "
    "ON CONFLICT(worker_id) DO "
    "UPDATE SET session_id=COALESCE(excluded.session_id, sessions.session_id), status=excluded.status, "
    # `excluded.started_ts` is the time of this upsert
    f"ended_ts=CASE WHEN excluded.status = '{WORKING}' THEN NULL ELSE excluded.started_ts END, "
    "context_used=COALESCE(excluded.context_used, sessions.context_used), "
    "context_size=COALESCE(excluded.context_size, sessions.context_size), "
    f"turns=CASE WHEN excluded.status = '{WORKING}' THEN NULL ELSE COALESCE(excluded.turns, sessions.turns) END, "
    "note=excluded.note, "
    "limiter=excluded.limiter, "
    "cause=excluded.cause, "
    "outcome=excluded.outcome, "
    "fixed_prompt=COALESCE(excluded.fixed_prompt, sessions.fixed_prompt), "
    # a resumed session keeps its worker id and may leave pod work again
    "retired=excluded.retired, reaped=0, "
    # the first upsert's that names them: the system prompt a session started with stands through its resumes
    "review_kinds=COALESCE(sessions.review_kinds, excluded.review_kinds)"
)

_HELPER_ROLES_SQL = ",".join(f"'{r}'" for r in HELPER_ROLES)

# The token sums of the usage views: `input_tokens` is everything sent, `fresh_input_tokens` the part that is neither a
# cache read nor a cache write.
_TOKEN_SUMS_SQL = ("SUM(input_tokens) AS input_tokens, "
                   "SUM(MAX(input_tokens - cache_read_tokens - cache_write_tokens, 0)) AS fresh_input_tokens, "
                   "SUM(cache_read_tokens) AS cache_read_tokens, SUM(cache_write_tokens) AS cache_write_tokens, "
                   "SUM(output_tokens) AS output_tokens, SUM(thought_tokens) AS thought_tokens")


class Spend(NamedTuple):
    """An engagement's spend in USD against its ceiling, which only the run's own part (`spent`) counts
    towards."""
    spent: float
    console: float              # of the turns that answer the operator
    ceiling: float | None       # 0: none; None: unknown
    no_cost_calls: int          # the calls recorded without a cost figure
    equiv: float                # of both parts, what a subscription's calls cost by the API's prices


class Job(NamedTuple):
    """A job of the index: its command, when it started and by when it had ended, seconds since the epoch (`end` None:
    nobody saw it end), the worker that started it, and the directory it started in ("": the workspace)."""
    id: str
    command: str
    start: float
    end: float | None
    worker: str
    cwd: str


class CrackEnd(NamedTuple):
    """How a job that cracks hashes ended: the row of its session, what came of it in words, whether it went through all its
    guesses, and whether the harness stopped it."""
    row: str | None
    said: str
    whole: bool
    stopped: bool


# How a usage figure was obtained, and the mark the CLI puts before it.
EQUIVALENT = "equivalent"    # what a subscription's calls cost by the API's prices
LIST = "list"                # the binding's list price (`price:` in harness.yaml)
INVOICED = "invoiced"        # the driver's own figure on an API key
COST_MARKS = {EQUIVALENT: "≈", LIST: "~", INVOICED: ""}


def cost_basis(row: dict) -> str | None:
    """How the cost of a `usage_by_binding`/`usage_summary` row was obtained; None when it has no cost figure."""
    if row.get("cost_usd") is None:
        return None
    if (row.get("cost_equivalent") or 0) > 0:
        return EQUIVALENT
    return LIST if row.get("cost_list") else INVOICED


def left_by(writes: list[dict], sha: str) -> str | None:
    """The job that left content `sha` in a pod file, by its `writes` (oldest first): the first of the last
    run of job ends that recorded it, for a job's end can list again a file written just before its start."""
    first = None
    for r in reversed(writes):
        if r["tool"] == EVIDENCE_WRITE and r["digest"] == sha:
            first = r
        elif first is not None:
            break
    return None if first is None else str(first["summary"])


def tool_results(session: dict) -> dict | None:
    """What a sessions row counts of its session's tool calls: `calls` that returned a result, `errored` ones,
    and `refused` per tool. None when no part of the session wrote a count."""
    raw = session.get("tool_results")
    return json.loads(raw) if raw else None


def review_kinds(session: dict) -> frozenset[str] | None:
    """The kinds of assignment (`runtime.prompt.REVIEW_KINDS`) a reviewer's system prompt was built for as its
    session started. None for a row that names none."""
    raw = session.get("review_kinds")
    return None if raw is None else frozenset(raw.split())


def opened(session: dict) -> list[tuple[str, str | None]] | None:
    """The skill material a session was last recorded to hold, as (skill, reference; None for the skill's
    spine). None for a row with no record of it, which is not the empty list of a session that held none."""
    raw = session.get("opened")
    return None if raw is None else [(str(s), None if r is None else str(r)) for s, r in json.loads(raw)]


class Runs:
    """The run tables of one ledger. A write runs on the store's connection under the store's lock; a read on
    the connection `reading` yields, so inside a pinned read it is of that version of the ledger."""

    def __init__(self, conn: sqlite3.Connection, lock: threading.RLock, writable: Callable[[], None],
                 reading: Callable[[], AbstractContextManager[sqlite3.Connection]]):
        self._conn = conn
        self._lock = lock
        self._writable = writable
        self._read = reading
        self._listed = ""               # the columns of the sessions table a listing reads (`sessions`), once read

    @contextmanager
    def _write(self) -> Iterator[None]:
        """The block of a write, under the lock. `writable` is asked before it, so a refused write raises
        without waiting for a read, and again under it, for the store's close may have begun meanwhile."""
        self._writable()
        with self._lock:
            self._writable()
            yield

    # ---------------------------------------------------------------- transcripts (the exec service's calls)

    def record_transcript(self, *, ts: float, worker_id: str, tool: str, summary: str, path: str,
                          exit_code: int | None, duration_ms: int, digest: str | None = None,
                          command: str | None = None, started_ns: int | None = None) -> None:
        """Index one exec-service call; its output stays in the pod. `digest`: the sha256 of what it wrote, or
        of an ended job's `.out` and `.err`. `command`: a job's, whole. `started_ns`: by the pod's clock."""
        iso = utc_stamp(ts)
        with self._write():
            self._conn.execute("INSERT INTO transcripts(ts, worker_id, tool, summary, path, exit_code, duration_ms, "
                              "digest, command, started_ns) VALUES (?,?,?,?,?,?,?,?,?,?)",
                              (iso, worker_id, tool, summary, path, exit_code, duration_ms, digest, command,
                               started_ns))

    def issue_marker(self, worker_id: str, slug: str = "") -> str:
        """A new proof marker, indexed with the worker that took it: a random string unlike any issued before,
        that holds no internal name (`slug`: the engagement's)."""
        while True:
            marker = f"{MARKER_PREFIX}-{secrets.token_hex(MARKER_HEX // 2)}"
            if not IN.find(marker, slug) and not self.marker_issued(marker):
                break
        self.record_transcript(ts=time.time(), worker_id=worker_id, tool=MARKER_ISSUED, summary=marker, path="",
                               exit_code=None, duration_ms=0)
        return marker

    def marker_issued(self, marker: str) -> bool:
        """Whether the harness issued `marker` in this engagement (`issue_marker`)."""
        with self._read() as conn:
            return conn.execute("SELECT 1 FROM transcripts WHERE tool=? AND summary=? LIMIT 1",
                                (MARKER_ISSUED, marker)).fetchone() is not None

    @staticmethod
    def _where(worker_id: str | None, markers: bool) -> tuple[str, tuple]:
        """The WHERE clause of the index rows of `worker_id` (every worker's when None), those that are no call of its (an
        issued marker, a job's directory) among them only with `markers`, and its arguments."""
        conds: list[str] = []
        args: list[str] = []
        if worker_id:
            conds.append("worker_id=?")
            args.append(worker_id)
        if not markers:
            conds.append("tool NOT IN (?, ?)")
            args += [MARKER_ISSUED, JOB_DIR]
        return (f" WHERE {' AND '.join(conds)}" if conds else ""), tuple(args)

    def _page(self, worker_id: str | None, limit: int, offset: int, newest_first: bool, markers: bool) -> list[dict]:
        where, args = self._where(worker_id, markers)
        with self._read() as conn:
            rows = conn.execute("SELECT ts, worker_id, tool, summary, path, exit_code, duration_ms FROM transcripts"
                                + where + " ORDER BY id DESC LIMIT ? OFFSET ?", args + (limit, offset)).fetchall()
        out = [dict(r) for r in rows]
        return out if newest_first else out[::-1]

    def transcripts(self, *, worker_id: str | None = None, limit: int = 100, offset: int = 0, newest_first: bool = False) -> list[dict]:
        """Every row of the index, the issued proof markers included: the newest `limit` after skipping `offset` newer
        ones; chronological unless `newest_first`."""
        return self._page(worker_id, limit, offset, newest_first, markers=True)

    def calls(self, *, worker_id: str | None = None, limit: int = 100, offset: int = 0, newest_first: bool = False) -> list[dict]:
        """The exec service's calls as the operator's listings show them: the rows of `transcripts` but those that
        are none (`_where`)."""
        return self._page(worker_id, limit, offset, newest_first, markers=False)

    def calls_count(self, *, worker_id: str | None = None) -> int:
        """How many rows `calls` lists."""
        where, args = self._where(worker_id, False)
        with self._read() as conn:
            return int(conn.execute("SELECT COUNT(*) FROM transcripts" + where, args).fetchone()[0])

    def last_call(self, tools: Collection[str]) -> int:
        """The number of the newest call of one of `tools`, 0 for none."""
        with self._read() as conn:
            r = conn.execute(f"SELECT id FROM transcripts WHERE tool IN ({','.join('?' * len(tools))}) "
                             "ORDER BY id DESC LIMIT 1", tuple(tools)).fetchone()
        return 0 if r is None else int(r[0])

    def indexed(self, tool: str, path: str, *, by: str | None = None) -> bool:
        """Whether a call of `tool` at pod `path` (a job's directory entry, for a job) is indexed, under
        worker `by` when given."""
        where, args = ("", (tool, path)) if by is None else (" AND worker_id=?", (tool, path, by))
        with self._read() as conn:
            return conn.execute(f"SELECT 1 FROM transcripts WHERE tool=? AND path=?{where} LIMIT 1",
                                args).fetchone() is not None

    def digest_of(self, path: str) -> str | None:
        """What the first `job_wait` that saw the job at pod `path` ended recorded: `<out sha256> <err
        sha256>`, `-` for a file it could not read. None when no wait did; no other call's digest counts."""
        with self._read() as conn:
            r = conn.execute("SELECT digest FROM transcripts WHERE path=? AND digest IS NOT NULL AND "
                             "tool='job_wait' ORDER BY id LIMIT 1", (path,)).fetchone()
        return None if r is None else str(r[0])

    def ended_id(self, path: str) -> int | None:
        """The transcript id of the wait `digest_of` reads, None when no wait saw the job end. Transcript ids
        order the calls of an engagement."""
        with self._read() as conn:
            r = conn.execute("SELECT id FROM transcripts WHERE path=? AND digest IS NOT NULL AND tool='job_wait' "
                             "ORDER BY id LIMIT 1", (path,)).fetchone()
        return None if r is None else int(r[0])

    def writes_of(self, path: str) -> list[dict]:
        """The indexed writes of pod file `path`, oldest first: an `evidence_write` for each job (`summary`)
        whose end found it modified since the job's start, a `write_file` for each time a worker wrote it."""
        with self._read() as conn:
            rows = conn.execute("SELECT id, tool, summary, digest FROM transcripts WHERE path=? AND tool IN "
                                "('evidence_write', 'write_file') ORDER BY id", (path,)).fetchall()
        return [dict(r) for r in rows]

    def hand_written(self, sha: str) -> bool:
        """Whether a `write_file` of this engagement wrote content whose sha256 is `sha`, at whatever path: such content
        is a worker's own writing wherever a job moves or copies it, never a command's output."""
        with self._read() as conn:
            return conn.execute("SELECT 1 FROM transcripts WHERE tool='write_file' AND digest=? LIMIT 1",
                                (sha,)).fetchone() is not None

    def first_id(self, tool: str, path: str) -> int | None:
        """The transcript id of the first indexed call of `tool` at pod `path` (None: none): transcript ids order the
        calls of an engagement."""
        with self._read() as conn:
            r = conn.execute("SELECT id FROM transcripts WHERE tool=? AND path=? ORDER BY id LIMIT 1", (tool, path)).fetchone()
        return None if r is None else int(r[0])

    def last_opened(self, *paths: str) -> str | None:
        """The one of `paths` that the last indexed `session_open` of any of them gave, None when none was
        opened."""
        with self._read() as conn:
            r = conn.execute(f"SELECT path FROM transcripts WHERE tool='session_open' AND path IN ({', '.join('?' * len(paths))}) "
                             "ORDER BY id DESC LIMIT 1", paths).fetchone()
        return None if r is None else r[0]

    def started_of(self, path: str) -> int | None:
        """When the harness started the job at pod `path`, in nanoseconds since the epoch by the pod's clock.
        None where the index holds no such instant: the job is then taken to have written nothing."""
        with self._read() as conn:
            r = conn.execute("SELECT started_ns FROM transcripts WHERE tool='job_start' AND path=? ORDER BY id "
                             "LIMIT 1", (path,)).fetchone()
        return None if r is None or r[0] is None else int(r[0])

    def command_of(self, job_id: str) -> str | None:
        """The whole command job `job_id` was started with, as the index holds it; None for a job this engagement never
        started or whose command it does not hold."""
        tail = f"/{job_id}"
        with self._read() as conn:
            r = conn.execute("SELECT command FROM transcripts WHERE tool='job_start' AND "
                             "substr(path, -?) = ? ORDER BY id LIMIT 1", (len(tail), tail)).fetchone()
        return None if r is None else r[0]

    def jobs(self) -> list[Job]:
        """Every job started in the pod, oldest first, without those run apart, which have no network. A job
        ends the second after a wait first saw it ended, or a kill or reap ended it (stamps are whole)."""
        with self._read() as conn:
            rows = conn.execute(
                "SELECT s.path, s.worker_id, COALESCE(s.command, s.summary) AS command, "
                "COALESCE(s.started_ns / 1e9, CAST(strftime('%s', s.ts) AS REAL)) AS start, e.ended "
                "FROM transcripts s LEFT JOIN (SELECT path, MIN(CAST(strftime('%s', ts) AS REAL)) + 1 AS ended "
                "FROM transcripts WHERE tool IN ('job_wait', 'job_kill', 'reap') AND (exit_code IS NOT NULL OR "
                "digest IS NOT NULL) GROUP BY path) e ON e.path = s.path WHERE s.tool='job_start' AND s.path NOT LIKE '/workspace/taken/%' ORDER BY s.id").fetchall()
            dirs = {r["path"]: r["summary"] for r in conn.execute("SELECT path, summary FROM transcripts WHERE tool=?", (JOB_DIR,))}
        return [Job(r["path"].rpartition("/")[2], r["command"], r["start"], r["ended"], r["worker_id"], dirs.get(r["path"], ""))
                for r in rows]

    def cracks(self) -> dict[str, CrackEnd]:
        """Each job that cracked hashes and whose end is on record (`CRACK_ENDED`), by its id, oldest first."""
        with self._read() as conn:
            rows = conn.execute("SELECT t.path, t.summary, t.exit_code, s.scope_item FROM transcripts t LEFT JOIN sessions s "
                                "ON s.worker_id = t.worker_id WHERE t.tool=? ORDER BY t.id", (CRACK_ENDED,)).fetchall()
        return {r["path"].rpartition("/")[2]: CrackEnd(r["scope_item"], r["summary"], r["exit_code"] == 0,
                                                       r["exit_code"] == CRACK_STOPPED) for r in rows}

    # ---------------------------------------------------------------- usage (tokens and cost per model call)

    def record_usage(self, *, worker_id: str, role: str, binding: str, input_tokens: int, output_tokens: int,
                     cache_read_tokens: int = 0, cache_write_tokens: int = 0, thought_tokens: int = 0,
                     cost_usd: float | None = None, context_used: int | None = None, context_size: int | None = None,
                     tokens_scope: str | None = None, cost_source: str | None = None, session_id: str | None = None,
                     served_model: str | None = None) -> None:
        with self._write():
            self._conn.execute("INSERT INTO usage(ts, worker_id, role, binding, input_tokens, output_tokens, cost_usd, "
                              "context_used, context_size, tokens_scope, cost_source, session_id, served_model, "
                              "cache_read_tokens, cache_write_tokens, thought_tokens) "
                              "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                              (utc_stamp(), worker_id, role, binding, input_tokens, output_tokens, cost_usd, context_used,
                               context_size, tokens_scope, cost_source, session_id, served_model,
                               cache_read_tokens, cache_write_tokens, thought_tokens))

    def usage_summary(self) -> list[dict]:
        """Per (binding, role): calls (usage rows: model calls, or a whole turn whose driver reported none of its
        calls), tokens (sent, fresh, cache read, cache write, output, thought), cost, and how the cost was obtained."""
        with self._read() as conn:
            return [dict(r) for r in conn.execute(
                f"SELECT binding, role, COUNT(*) AS calls, {_TOKEN_SUMS_SQL}, "
                "SUM(cost_usd) AS cost_usd, "
                "SUM(CASE WHEN cost_source='reported' THEN 1 ELSE 0 END) AS cost_reported, "
                "SUM(CASE WHEN cost_source='list' THEN 1 ELSE 0 END) AS cost_list, "
                "SUM(CASE WHEN cost_source='equivalent' THEN cost_usd ELSE 0 END) AS cost_equivalent, "
                "COUNT(DISTINCT worker_id) AS workers "
                "FROM usage GROUP BY binding, role ORDER BY binding, role").fetchall()]

    def usage_by_binding(self) -> list[dict]:
        with self._read() as conn:
            return [dict(r) for r in conn.execute(
                f"SELECT binding, COUNT(*) AS calls, COUNT(DISTINCT worker_id) AS workers, {_TOKEN_SUMS_SQL}, "
                "SUM(cost_usd) AS cost_usd, COUNT(*) - COUNT(cost_usd) AS no_cost_calls, "
                "SUM(CASE WHEN cost_source='list' THEN 1 ELSE 0 END) AS cost_list, "
                "SUM(CASE WHEN cost_source='equivalent' THEN cost_usd ELSE 0 END) AS cost_equivalent "
                "FROM usage GROUP BY binding ORDER BY binding").fetchall()]

    def usage_rows(self) -> list[dict]:
        """Every usage row, oldest first, with its session's `review_kinds` and measured `fixed_prompt`. `tokens_scope`
        is MODEL_CALL for one model call; any other row is a turn's total."""
        with self._read() as conn:
            return [dict(r) for r in conn.execute(
                "SELECT u.ts, u.role, u.binding, u.worker_id, u.session_id, u.tokens_scope, u.input_tokens, "
                "u.cache_read_tokens, u.output_tokens, u.context_size, u.cost_usd, s.review_kinds, s.fixed_prompt "
                "FROM usage u LEFT JOIN sessions s ON s.worker_id = u.worker_id ORDER BY u.id").fetchall()]

    def served_models(self) -> dict[str, list[str]]:
        """Per binding, the models its calls report having been served by (sorted, none when no call reports one)."""
        with self._read() as conn:
            rows = conn.execute("SELECT DISTINCT binding, served_model FROM usage WHERE served_model IS NOT NULL "
                                "AND served_model<>'' ORDER BY binding, served_model").fetchall()
        out: dict[str, list[str]] = {}
        for r in rows:
            out.setdefault(r["binding"], []).append(r["served_model"])
        return out

    def served_by(self, worker_ids: Collection[str]) -> list[str]:
        """The models the calls of workers `worker_ids` report having been served by, sorted (none reported: none)."""
        if not worker_ids:
            return []
        marks = ",".join("?" * len(worker_ids))
        with self._read() as conn:
            rows = conn.execute("SELECT DISTINCT served_model FROM usage WHERE served_model IS NOT NULL AND "
                                f"served_model<>'' AND worker_id IN ({marks}) ORDER BY served_model",
                                tuple(worker_ids)).fetchall()
        return [r["served_model"] for r in rows]

    def cost_usd(self, *, console: bool = False) -> float:
        """USD the usage rows record for the run, which the cost ceiling counts, or with `console` for the
        planner's turns that the operator's messages opened, which it leaves out."""
        with self._read() as conn:
            row = conn.execute(
                f"SELECT SUM(cost_usd) FROM usage WHERE worker_id {'=' if console else '<>'} ?",
                (usage_worker(SAID),)).fetchone()
        return round(float(row[0] or 0.0), 4)

    def spend(self, ceiling: float | None) -> Spend:
        """What the usage rows (`usage_by_binding`) spent, the run's part against `ceiling`."""
        rows = self.usage_by_binding()
        return Spend(self.cost_usd(), self.cost_usd(console=True), ceiling,
                     sum(r["no_cost_calls"] for r in rows),
                     sum(float(r.get("cost_equivalent") or 0) for r in rows))

    # ---------------------------------------------------------------- sessions (one row per worker)

    def upsert_session(self, *, worker_id: str, role: str, binding: str, session_id: str | None, status: str,
                       scope_item: str | None, context_used: int | None = None, context_size: int | None = None,
                       turns: int | None = None, note: str | None = None, limiter: str | None = None,
                       review_kinds: Collection[str] | None = None, fixed_prompt: int | None = None,
                       retired: bool = False, cause: str | None = None, booking: str | None = None,
                       outcome: str | None = None) -> None:
        """Write a worker's sessions row. `cause`: whose doing its ending was. `outcome`: its start or hosts
        while it runs (`runtime.ending.opening`), then what it came to. `booking` stays as first written."""
        with self._write():
            self._conn.execute(_UPSERT_SESSION_SQL,
                (worker_id, role, binding, session_id, status, scope_item, utc_stamp(),
                 None if status == WORKING else utc_stamp(), context_used, context_size, turns, note, limiter,
                 None if review_kinds is None else " ".join(sorted(review_kinds)), fixed_prompt, int(retired), cause,
                 booking, outcome))

    def retire(self, session_id: str, note: str) -> None:
        """Mark backend session `session_id` as never to be resumed again; `note` says why."""
        with self._write():
            self._conn.execute("UPDATE sessions SET retired=1, note=? WHERE session_id=?", (note, session_id))

    def set_fixed_prompt(self, worker_id: str, fixed_prompt: int) -> None:
        """Keep the fixed prompt, in tokens, that the session measured on its first model call. Nothing
        without the row."""
        with self._write():
            self._conn.execute("UPDATE sessions SET fixed_prompt=? WHERE worker_id=?", (int(fixed_prompt), worker_id))

    def close_open_sessions(self, status: str, note: str, limiter: str, cause: str) -> int:
        """Close every WORKING row, whose process is gone, e.g. at a coordinator restart. Returns how many
        were closed."""
        with self._write():
            return self._conn.execute(
                "UPDATE sessions SET status=?, ended_ts=?, note=?, limiter=?, cause=? WHERE status=?",
                (status, utc_stamp(), note, limiter, cause, WORKING)).rowcount

    def unreaped(self) -> list[dict]:
        """The sessions that may hold work in the pod, oldest first: every handler session no reap ended the
        pod work of (`mark_reaped`), and every helper session that works."""
        with self._read() as conn:
            return [dict(r) for r in conn.execute(
                "SELECT worker_id, role, status, scope_item, limiter FROM sessions WHERE (role='handler' AND "
                f"reaped=0) OR (status='{WORKING}' AND role IN ({_HELPER_ROLES_SQL})) ORDER BY started_ts")]

    def mark_reaped(self, worker_ids: Collection[str]) -> None:
        """A reap left nothing alive of the pod work of the sessions of `worker_ids`."""
        with self._write():
            self._conn.executemany("UPDATE sessions SET reaped=1 WHERE worker_id=?", [(w,) for w in worker_ids])

    def add_tool_results(self, worker_id: str, *, calls: int, errored: int, refused: Mapping[str, int]) -> None:
        """Add what one part of a session counted of its tool calls: a resumed session's row holds the sum of
        its parts. Nothing without the row."""
        with self._write():
            row = self._conn.execute("SELECT tool_results FROM sessions WHERE worker_id=?", (worker_id,)).fetchone()
            if row is None:
                return
            have = tool_results(dict(row)) or {"calls": 0, "errored": 0, "refused": {}}
            by_tool = {t: have["refused"].get(t, 0) + refused.get(t, 0) for t in sorted({*have["refused"], *refused})}
            total = {"calls": have["calls"] + calls, "errored": have["errored"] + errored, "refused": by_tool}
            self._conn.execute("UPDATE sessions SET tool_results=? WHERE worker_id=?", (json.dumps(total), worker_id))

    def set_opened(self, worker_id: str, opened: Sequence[tuple[str, str | None]]) -> None:
        """Keep the skill material a session holds, so that a resume holds what the parts before it did. One
        that holds none is recorded as an empty list, never left without a record. Nothing without the row."""
        with self._write():
            self._conn.execute("UPDATE sessions SET opened=? WHERE worker_id=?",
                               (json.dumps([list(m) for m in opened]), worker_id))

    def sessions(self) -> list[dict]:
        """Every sessions row, oldest first, without its long `outcome`, which `session_for_worker` gives."""
        with self._read() as conn:
            if not self._listed:
                self._listed = ", ".join(r[1] for r in conn.execute("PRAGMA table_info(sessions)") if r[1] != "outcome")
            rows = conn.execute(f"SELECT {self._listed} FROM sessions ORDER BY started_ts").fetchall()
        return [dict(r) for r in rows]

    def parts(self) -> list[dict]:
        """The `outcome` of each scout session given a part of a list or a range (its `hosts`), oldest
        first."""
        with self._read() as conn:
            return [json.loads(r["outcome"]) for r in conn.execute(
                "SELECT outcome FROM sessions WHERE role='scout' AND json_extract(outcome, '$.hosts') IS NOT NULL ORDER BY started_ts")]

    def part_of(self, worker_id: str) -> list[str]:
        """The hosts of the part session `worker_id` reads, [] for a session that reads none."""
        return json.loads((self.session_for_worker(worker_id) or {}).get("outcome") or "{}").get("hosts") or []

    def status_counts(self) -> dict[str, int]:
        """How many sessions ended (or run) with each status."""
        with self._read() as conn:
            return {r["status"]: r["n"] for r in conn.execute(
                "SELECT status, COUNT(*) AS n FROM sessions GROUP BY status").fetchall()}

    def session_for_worker(self, worker_id: str) -> dict | None:
        return self._latest("worker_id", worker_id)

    def session_for(self, session_id: str) -> dict | None:
        """The latest sessions row of this backend session: several workers' rows can share a resumed one, and
        the newest carries the current context gauge."""
        return self._latest("session_id", session_id)

    def _latest(self, column: str, value: str) -> dict | None:
        """The newest sessions row whose `column` is `value`."""
        with self._read() as conn:
            rows = conn.execute(f"SELECT * FROM sessions WHERE {column}=? ORDER BY started_ts DESC LIMIT 1",
                                (value,)).fetchall()
        return next((dict(r) for r in rows), None)

    def helper_count(self, scope_item: str | None = None, since_ts: str | None = None) -> int:
        """How many helper sessions were started for a target (None: for every target), optionally since a
        timestamp."""
        with self._read() as conn:
            q = f"SELECT COUNT(*) FROM sessions WHERE role IN ({_HELPER_ROLES_SQL})"
            args: tuple = ()
            if scope_item is not None:
                q += " AND scope_item=?"
                args += (scope_item,)
            if since_ts:
                q += " AND started_ts >= ?"
                args += (since_ts,)
            return int(conn.execute(q, args).fetchone()[0])

    def booked(self, booking: str) -> list[str]:
        """The worker ids of the sessions of helper booking `booking`, oldest first."""
        with self._read() as conn:
            return [r["worker_id"] for r in conn.execute(
                "SELECT worker_id FROM sessions WHERE booking=? ORDER BY started_ts, rowid", (booking,))]
