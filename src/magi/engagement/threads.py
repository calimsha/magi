"""The planner's thread, `threads/planner.jsonl`: one JSON record a line, oldest first, its times in `index.json`.

Every write holds `threads/.lock`. A line without its `\\n` is no record: readers skip it and the next append cuts it
off. Any other change replaces the file whole. The record of a turn that the operator's messages opened is held,
pending, in the side file `<tid>.live`, so that writing it leaves the thread's file alone. The write that ends it
appends it to that file, then removes the side file. If the writer dies in between, both hold the record, and the
thread's file counts.

A proposal runs at most once: only an `open` one can be claimed. One left `running` while nobody holds the approvals
lock has lost its approval (`sweep`). Where secrets are gated, the texts of `_TEXT_FIELDS`, `_TEXT_LISTS` and
`_PROPOSAL_TEXT` are redacted before they are written. A proposal's `line` and `args` and what a gate's posting covers
are not: whoever builds them keeps secrets out."""
from __future__ import annotations

import contextlib
import fcntl
import json
import os
import re
import secrets
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any, Literal

from magi.clock import utc_stamp
from magi.fileio import flock_within, private_dir, write_atomic, write_private
from magi.redaction import REDACTED_SECRET, redact_deep, redact_secret_text

from .intake import secret_gated
from .layout import THREADS_DIR

Role = Literal["operator", "command", "result", "planner", "gate", "change"]
ProposalState = Literal["open", "running", "approved", "dismissed", "refused"]
Stamp = tuple[int, ...]              # what `stamp` reads of a thread's two files

INDEX = "index.json"
LOCK = ".lock"
HELD = ".live"                       # the suffix of a thread's side file: the record held while it is written (`begin`)
LOCK_WAIT_S = 5.0                    # how long a write waits for the threads' lock, held by another for a write's time
APPROVALS = ".approvals"             # the approvals lock: held shared while a card's approval runs (`approving`)
CUT_SHORT = "its approval was cut short: whether its command ran is not known, check the ledger"
PLANNER = "planner"                  # the planner's thread: its id and file name
_ID = re.compile(r"[0-9a-f]{8}")     # a record's or a proposal's id (`new_id`)
_TEXT_FIELDS = ("text", "error", "note")                 # the record fields a secret-gated engagement redacts
_TEXT_LISTS = ("tools", "directives", "questions", "read")  # and the lists, at every depth
_PROPOSAL_TEXT = ("why", "result")
CHIP_MAX = 80                        # characters of a turn's tool chip
_BACK = 1 << 16                      # the bytes a read back from a thread file's end takes at a time (`_lf`)


class NotOpen(Exception):
    """The proposal is not open: nothing was claimed or dismissed."""


def new_id() -> str:
    return secrets.token_hex(4)


def valid_id(x: str | None) -> bool:
    """Whether `x` can name a thread, a message or a proposal. It is never a path."""
    return bool(x) and (x == PLANNER or _ID.fullmatch(str(x)) is not None)


@contextlib.contextmanager
def _locked(eng_dir: Path) -> Iterator[Path]:
    """The threads directory, its lock held for the block. Not re-entrant."""
    d = private_dir(Path(eng_dir) / THREADS_DIR)
    with flock_within(d / LOCK, fcntl.LOCK_EX, LOCK_WAIT_S):
        yield d


def _read_index(d: Path) -> dict[str, Any]:
    try:
        idx = json.loads((d / INDEX).read_text())
    except (OSError, ValueError):
        idx = {}
    if not isinstance(idx, dict) or not isinstance(idx.get("threads"), dict):
        idx = {"threads": {}}
    return idx


def _write_index(d: Path, idx: dict[str, Any]) -> None:
    write_atomic(d / INDEX, json.dumps(idx, ensure_ascii=False))


def _path(d: Path, tid: str) -> Path:
    return d / f"{tid}.jsonl"


def _side(d: Path, tid: str) -> Path:
    return d / f"{tid}{HELD}"


def _parsed(line: str) -> dict[str, Any] | None:
    """The record a line of a thread's file, or its side file, holds; None for a foreign one."""
    try:
        r = json.loads(line)
    except json.JSONDecodeError:
        return None
    return r if isinstance(r, dict) and valid_id(r.get("id")) else None


def _read_lines(path: Path) -> tuple[list[str], list[dict[str, Any]]]:
    """The line and the record of each whole line of a thread file, oldest first; a line that holds no record is
    skipped. Only `\\n` ends a line, since a record's text may hold any other separator."""
    try:
        lines = path.read_bytes().decode(errors="replace").split("\n")[:-1]
    except OSError:
        return [], []
    raws, out = [], []
    for ln in lines:
        if (r := _parsed(ln)) is not None:
            raws.append(ln)
            out.append(r)
    return raws, out


def _read_records(path: Path) -> list[dict[str, Any]]:
    return _read_lines(path)[1]


def _read_side(d: Path, tid: str) -> dict[str, Any] | None:
    """The record thread `tid`'s side file holds; None for no file or one that does not parse."""
    try:
        text = _side(d, tid).read_text(errors="replace")
    except OSError:
        return None
    return _parsed(text)


def _lf(fd: int, at: int) -> int:
    """The offset of the last `\\n` before offset `at` of the file open at `fd`, -1 when there is none."""
    while at > 0:
        step = min(_BACK, at)
        at -= step
        if (i := os.pread(fd, step, at).rfind(b"\n")) >= 0:
            return at + i
    return -1


def _mend(path: Path) -> None:
    """Cut thread file `path` back to its last whole line, the lock held: an append that stopped midway left a part of
    one."""
    try:
        fd = os.open(path, os.O_RDWR)
    except FileNotFoundError:
        return
    try:
        size = os.fstat(fd).st_size
        if (whole := _lf(fd, size) + 1) < size:
            os.ftruncate(fd, whole)
    finally:
        os.close(fd)


def _last(path: Path) -> dict[str, Any] | None:
    """The record on thread file `path`'s last whole line; None when it holds none or the file cannot be read."""
    try:
        fd = os.open(path, os.O_RDONLY)
        try:
            if (end := _lf(fd, os.fstat(fd).st_size)) < 0:
                return None
            start = _lf(fd, end) + 1
            line = os.pread(fd, end - start, start)
        finally:
            os.close(fd)
    except OSError:
        return None
    return _parsed(line.decode(errors="replace"))


def _text(rec: dict[str, Any]) -> str:
    return json.dumps(rec, ensure_ascii=False)


def _line(rec: dict[str, Any]) -> str:
    return _text(rec) + "\n"


def _redacted(rec: dict[str, Any], gated: bool) -> dict[str, Any]:
    """`rec` as it is stored: its texts redacted where secrets are `gated`."""
    if not gated:
        return rec
    out = {k: redact_secret_text(v) if k in _TEXT_FIELDS and isinstance(v, str) else v for k, v in rec.items()}
    for k in _TEXT_LISTS:
        if isinstance(rec.get(k), list):
            out[k] = redact_deep(rec[k])
    if isinstance(rec.get("proposals"), list):
        out["proposals"] = [_redacted_proposal(p, gated) for p in rec["proposals"]]
    return out


def _redacted_proposal(p: dict[str, Any], gated: bool) -> dict[str, Any]:
    if not gated:
        return p
    return {k: redact_secret_text(v) if k in _PROPOSAL_TEXT and isinstance(v, str) else v for k, v in p.items()}


def fit(eng_dir: Path, text: str, limit: int) -> str:
    """`text` on one line, cut to `limit`. Where secrets are gated, a text the redaction would change is REDACTED_SECRET
    alone, since a cut could keep a part of a secret that reads as none."""
    one = " ".join(text.split())
    if not secret_gated(eng_dir):
        return one[:limit]
    changed = redact_secret_text(text) != text or (one != text and redact_secret_text(one) != one)
    return REDACTED_SECRET if changed else one[:limit]


def _record(role: Role, text: str, **fields: Any) -> dict[str, Any]:
    return {"id": new_id(), "role": role, "ts": fields.pop("ts", None) or utc_stamp(), "text": text, **fields}


def get(eng_dir: Path, tid: str | None) -> dict[str, Any] | None:
    """The index entry of thread `tid`; None before its first write."""
    return _read_index(Path(eng_dir) / THREADS_DIR)["threads"].get(tid)


def read(eng_dir: Path, tid: str) -> tuple[list[dict[str, Any]], dict[str, Any] | None]:
    """The records of thread `tid`'s file, oldest first, and the one its side file holds, None for none."""
    if not valid_id(tid):
        return [], None
    d = Path(eng_dir) / THREADS_DIR
    held = _read_side(d, tid)            # before the file: a record ended between the two reads is then read once
    recs = _read_records(_path(d, tid))
    return recs, None if held is None or any(r["id"] == held["id"] for r in recs) else held


def records(eng_dir: Path, tid: str) -> list[dict[str, Any]]:
    """Thread `tid`'s records, oldest first, the one held last (`read`)."""
    recs, held = read(eng_dir, tid)
    return recs if held is None else [*recs, held]


def record(eng_dir: Path, tid: str, mid: str) -> dict[str, Any] | None:
    """Record `mid` of thread `tid`. A held one comes from the side file, unless the thread's file already ends with
    it."""
    if not valid_id(tid):
        return None
    d = Path(eng_dir) / THREADS_DIR
    if (held := _read_side(d, tid)) is not None and held["id"] == mid:
        last = _last(_path(d, tid))
        return last if last is not None and last["id"] == mid else held
    return next((r for r in _read_records(_path(d, tid)) if r["id"] == mid), None)


def _entered(d: Path, tid: str, recs: list[dict[str, Any]]) -> None:
    """Set thread `tid`'s index entry, made when missing, to the time of the last of `recs`."""
    idx = _read_index(d)
    entry = idx["threads"].setdefault(tid, {"id": tid, "created": recs[0]["ts"]})
    entry["updated"] = recs[-1]["ts"]
    _write_index(d, idx)


def _add(d: Path, tid: str, text: str) -> None:
    """Append `text`, whole lines, to thread `tid`'s file, the lock held. A side file whose record is the file's last is
    removed first: a later append would hide that it is left over."""
    path = _path(d, tid)
    _mend(path)
    if (held := _read_side(d, tid)) is not None and (last := _last(path)) is not None and last["id"] == held["id"]:
        _side(d, tid).unlink(missing_ok=True)
    write_private(path, text, append=True)


def _append(eng_dir: Path, recs: list[dict[str, Any]], admit: Callable[[], None] | None = None) -> list[dict[str, Any]]:
    gated = secret_gated(eng_dir)
    with _locked(eng_dir) as d:
        if admit is not None:
            admit()
        out = [_redacted(r, gated) for r in recs]
        _entered(d, PLANNER, out)                      # the entry first: the file never holds a record without it
        _add(d, PLANNER, "".join(_line(r) for r in out))
    return out


def post(eng_dir: Path, role: Role, text: str, *, admit: Callable[[], None] | None = None,
         **fields: Any) -> dict[str, Any]:
    """Append one record to the planner's thread and return it as stored. `admit` is called under the lock before
    anything is written: what it raises keeps the record out."""
    return _append(eng_dir, [_record(role, text, **fields)], admit)[0]


def begin(eng_dir: Path, role: Role, text: str, *, left: str, admit: Callable[[], None] | None = None,
          **fields: Any) -> dict[str, Any]:
    """Begin a pending record in the planner's side file and return it as stored; `admit` is `post`'s. A record still
    held there has lost its writer: it is first ended as an error with `left`."""
    gated = secret_gated(eng_dir)
    rec = _redacted(_record(role, text, state="pending", **fields), gated)
    with _locked(eng_dir) as d:
        if admit is not None:
            admit()
        if (gone := _read_side(d, PLANNER)) is not None:
            _changed(d, PLANNER, _ending(left, gone["id"], gated))
        _entered(d, PLANNER, [rec])
        write_atomic(_side(d, PLANNER), _text(rec))
    return rec


def stamp(eng_dir: Path, tid: str) -> Stamp | None:
    """What changes with every write of thread `tid`: inode, size and time of its file and its side file. None while
    there is neither."""
    d = Path(eng_dir) / THREADS_DIR
    out: list[int] = []
    for path in (_path(d, tid), _side(d, tid)):
        try:
            st = path.stat()
        except OSError:
            out += (0, 0, 0)
        else:
            out += (st.st_ino, st.st_size, st.st_mtime_ns)
    return tuple(out) if any(out) else None


def record_command(eng_dir: Path, line: str, result: str, *, ok: bool,
                   proposal: str | None = None) -> list[dict[str, Any]]:
    """Append a command the operator ran and its outcome as two adjacent records. `proposal`: the card he approved, as
    `{tid}:{mid}:{pid}`; None for a typed command."""
    cmd = _record("command", line, **({"proposal": proposal} if proposal else {}))
    return _append(eng_dir, [cmd, _record("result", result, ok=ok)])


def waiting(recs: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """The operator's messages among `recs` that no turn took, oldest first: the thread is their queue."""
    taken = {m for r in recs if r.get("role") == "planner" for m in r.get("said") or []}
    return [r for r in recs if r.get("role") == "operator" and r["id"] not in taken]


def _ending(why: str, mid: str | None, gated: bool) -> Callable[[list[dict[str, Any]]], Any]:
    """The change that ends each pending record (only `mid`, when given) as an error with `why`. A turn's record gives
    back the messages it took, which wait for the next turn."""
    def change(recs: list[dict[str, Any]]) -> list[dict[str, Any]] | None:
        out = []
        for i, r in enumerate(recs):
            if r.get("state") == "pending" and mid in (None, r["id"]):
                recs[i] = _redacted({**r, "state": "error", "error": why, **({"said": []} if r.get("said") else {})},
                                    gated)
                out.append(recs[i])
        return out or None
    return change


def _rewrite(eng_dir: Path, tid: str, change: Callable[[list[dict[str, Any]]], Any]) -> Any:
    """`_changed` under the lock; None for a `tid` that cannot name a thread."""
    if not valid_id(tid):
        return None
    with _locked(eng_dir) as d:
        return _changed(d, tid, change)


def _changed(d: Path, tid: str, change: Callable[[list[dict[str, Any]]], Any]) -> Any:
    """Apply `change` to thread `tid`'s records, the held one last, the lock held, and return its result. What it
    changed is written unless that is None."""
    raws, recs = _read_lines(_path(d, tid))
    held = _read_side(d, tid)
    if held is not None and any(r["id"] == held["id"] for r in recs):
        _side(d, tid).unlink(missing_ok=True)
        held = None
    was = "" if held is None else _text(held)
    every = recs if held is None else [*recs, held]
    out = change(every)
    if out is not None:
        if (texts := [_text(r) for r in every[:len(raws)]]) != raws:
            write_atomic(_path(d, tid), "".join(t + "\n" for t in texts))
        if held is not None and _text(every[-1]) != was:
            _keep(d, tid, every[-1])
    return out


def _keep(d: Path, tid: str, rec: dict[str, Any]) -> dict[str, Any]:
    """Write held record `rec` back, the lock held: to its side file while it is pending, else to the thread's file."""
    if rec.get("state") == "pending":
        write_atomic(_side(d, tid), _text(rec))
    else:
        _add(d, tid, _line(rec))
        _side(d, tid).unlink(missing_ok=True)
    return rec


def update(eng_dir: Path, tid: str, mid: str, *, if_pending: bool = False, **fields: Any) -> dict[str, Any] | None:
    """Set `fields` of message `mid`, never its proposals. With `if_pending`, a message that has ended stays as it
    ended. None when there is no such message or it was left as it was."""
    gated = secret_gated(eng_dir)
    fields.pop("proposals", None)

    def change(recs: list[dict[str, Any]]) -> dict[str, Any] | None:
        for i, r in enumerate(recs):
            if r["id"] == mid:
                if if_pending and r.get("state") != "pending":
                    return None
                recs[i] = _redacted({**r, **fields}, gated)
                return recs[i]
        return None
    if not valid_id(tid):
        return None
    with _locked(eng_dir) as d:
        if (held := _read_side(d, tid)) is not None and held["id"] == mid:
            return _keep(d, tid, _redacted({**held, **fields}, gated))
        return _changed(d, tid, change)


def interrupt(eng_dir: Path, tid: str, why: str, *, mid: str | None = None) -> list[dict[str, Any]]:
    """End every pending record of thread `tid` (only `mid`, when given) as an error with `why`, for a caller that knows
    its writer is gone. Returns the records it ended."""
    return _rewrite(eng_dir, tid, _ending(why, mid, secret_gated(eng_dir))) or []


def opened(proposal: dict[str, Any]) -> dict[str, Any]:
    """`proposal` as a card is first stored: a fresh id, `open`, no result."""
    return {**proposal, "id": new_id(), "state": "open", "result": None}


def add_proposal(eng_dir: Path, tid: str, mid: str, proposal: dict[str, Any], *, if_pending: bool = False,
                 admit: Callable[[list[dict[str, Any]]], None] | None = None) -> dict[str, Any] | None:
    """Add `proposal`, open, to message `mid`'s cards and return it as stored; None for no such message or, with
    `if_pending`, one that has ended. `admit` is given the records under the lock: what it raises keeps the card out."""
    gated = secret_gated(eng_dir)
    stored = _redacted_proposal(opened(proposal), gated)

    def change(recs: list[dict[str, Any]]) -> dict[str, Any] | None:
        for r in recs:
            if r["id"] == mid:
                if if_pending and r.get("state") != "pending":
                    return None
                if admit is not None:
                    admit(recs)
                r.setdefault("proposals", []).append(stored)
                return stored
        return None
    if not valid_id(tid):
        return None
    with _locked(eng_dir) as d:
        if (held := _read_side(d, tid)) is None or held["id"] != mid:
            return _changed(d, tid, change)
        if admit is not None:
            admit([*_read_records(_path(d, tid)), held])
        held.setdefault("proposals", []).append(stored)
        _keep(d, tid, held)
        return stored


def settle_posting(eng_dir: Path, seq: int, decided: str, *, choice: str | None = None,
                   answered: str | None = None) -> dict[str, Any] | None:
    """Mark the posting of the gate opened at ledger position `seq` as `decided`, by the option whose id is `choice` where
    the decision names one and with the operator's text `answered`, and dismiss its open cards, so that none stays open on
    a decided gate. None when no posting of `seq` is left unsettled."""
    text = redact_secret_text(answered) if answered and secret_gated(eng_dir) else answered

    def change(recs: list[dict[str, Any]]) -> dict[str, Any] | None:
        for r in recs:
            if r.get("role") == "gate" and r.get("seq") == seq and not r.get("decided"):
                r |= {"choice": choice, "answered": text}
                return _settled(r, decided)
        return None
    return _rewrite(eng_dir, PLANNER, change)


def _settled(posting: dict[str, Any], decided: str) -> dict[str, Any]:
    posting["decided"] = decided
    for p in posting.get("proposals") or []:
        if isinstance(p, dict) and p.get("state") == "open":
            p["state"], p["result"] = "dismissed", f"not run: the gate was {decided}"
    return posting


def find_proposal(recs: list[dict[str, Any]], pid: str) -> tuple[dict[str, Any], dict[str, Any]] | None:
    """Proposal `pid` among `recs`, as (its message, the proposal)."""
    for r in recs:
        for p in r.get("proposals") or []:
            if isinstance(p, dict) and p.get("id") == pid:
                return r, p
    return None


def unsettled(recs: list[dict[str, Any]], *slugs: str) -> list[dict[str, Any]]:
    """The cards of the registry commands `slugs` among `recs` that are open or running."""
    return [p for r in recs for p in r.get("proposals") or []
            if isinstance(p, dict) and p.get("slug") in slugs and p.get("state") in ("open", "running")]


def _move(eng_dir: Path, tid: str, pid: str, to: ProposalState) -> tuple[dict[str, Any], dict[str, Any]]:
    """Move proposal `pid` from `open` to `to`, else NotOpen. Of the cards of a gate's posting one runs at a time."""
    def change(recs: list[dict[str, Any]]) -> tuple[dict[str, Any], dict[str, Any]]:
        hit = find_proposal(recs, pid)
        if hit is None:
            raise NotOpen(f"no proposal {pid} in this thread")
        if hit[1].get("state") != "open":
            raise NotOpen(f"this proposal is {hit[1].get('state')}: it is no longer open")
        if to == "running" and hit[0].get("role") == "gate" and any(
                isinstance(q, dict) and q.get("state") == "running" for q in hit[0].get("proposals") or []):
            raise NotOpen("this gate is being decided by its other card")
        hit[1]["state"] = to
        return hit
    hit = _rewrite(eng_dir, tid, change)
    if hit is None:
        raise NotOpen(f"no thread {tid}")
    return hit


@contextlib.contextmanager
def approving(eng_dir: Path) -> Iterator[None]:
    """The approvals lock, held shared from before a card's `claim` until it is settled. It ends with the process, which
    is how `sweep` knows that an approval is gone."""
    with flock_within(private_dir(Path(eng_dir) / THREADS_DIR) / APPROVALS, fcntl.LOCK_SH, LOCK_WAIT_S):
        yield


def claim(eng_dir: Path, tid: str, pid: str) -> tuple[dict[str, Any], dict[str, Any]]:
    """Move proposal `pid` to `running` before its command runs, inside `approving`; returns (its message, the
    proposal). NotOpen when it is not open, so a replayed or concurrent approve runs nothing."""
    return _move(eng_dir, tid, pid, "running")


def sweep(eng_dir: Path, tid: str) -> list[dict[str, Any]]:
    """End each card left `running` by an approval that is gone as `refused` with CUT_SHORT, and return those cards. It
    does nothing while any approval of the engagement runs."""
    if not valid_id(tid) or stamp(eng_dir, tid) is None:
        return []

    def change(recs: list[dict[str, Any]]) -> list[dict[str, Any]] | None:
        cards = (p for r in recs for p in r.get("proposals") or [] if isinstance(p, dict))
        left = [p for p in cards if p.get("state") == "running"]
        for p in left:
            p["state"], p["result"] = "refused", CUT_SHORT
        return left or None
    with contextlib.ExitStack() as alone:
        try:
            alone.enter_context(flock_within(Path(eng_dir) / THREADS_DIR / APPROVALS, fcntl.LOCK_EX, 0))
        except TimeoutError:
            return []
        return _rewrite(eng_dir, tid, change) or []


def dismiss(eng_dir: Path, tid: str, pid: str) -> tuple[dict[str, Any], dict[str, Any]]:
    """Move proposal `pid` from `open` to `dismissed`, else NotOpen."""
    return _move(eng_dir, tid, pid, "dismissed")


def settle(eng_dir: Path, tid: str, pid: str, *, ok: bool, result: str, decided: str) -> dict[str, Any] | None:
    """Record a claimed proposal's outcome. `decided`: how the gate of its posting stands settled, which the same write
    puts on the posting; '' while the gate is pending, and for any other card."""
    gated = secret_gated(eng_dir)

    def change(recs: list[dict[str, Any]]) -> dict[str, Any] | None:
        hit = find_proposal(recs, pid)
        if hit is None or hit[1].get("state") != "running":
            return None
        hit[1].update(_redacted_proposal({"state": "approved" if ok else "refused", "result": result}, gated))
        if decided:
            _settled(hit[0], decided)
        return hit[1]
    return _rewrite(eng_dir, tid, change)
