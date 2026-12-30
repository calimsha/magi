"""The operator's live commands and requests: recorded in the ledger, admitted and receipted. This module decides what a
command is bound to (`command_event`) and how a request is admitted (`Commands.admit`). docs/architecture/operator.md
(Live commands) tells what each command does.

One step admits, run by whoever holds the coordinator's lock: the live run or, with none live, a process that takes the
lock for it (`admit_alone`). What only a run can do then waits for the next one: a named ask, a gate's decision, a stop.

coordinator.cmd carries nudges and no command (`SAID`, `FINISH`, `RECORDED`). Writers append under an exclusive flock,
and the coordinator clears the file under the same lock."""
from __future__ import annotations

import contextlib
import fcntl
import json
import os
from collections.abc import Callable, Iterator, Mapping, Sequence
from pathlib import Path
from typing import Any

from magi.engagement.layout import CMD_FILE, coordinator_status, live_run_id
from magi.state import EventStore, Refused
from magi.state import gates as GT
from magi.state import models as M
from magi.state import receipts as RC
from magi.state import requests as RQ
from magi.state.store import Grant, Head, Superseded
from magi.state.tracks import coverage_row, session_rows

from . import gate_kinds as GK
from . import live_commands as LV
from .lock import CoordinatorLock, CoordinatorLocked
from .reconcile import SCOUT, row_of

SAID = "said"                      # the nudge of an operator's message to the planner's thread
FINISH = "finish"                  # the nudge of the operator's finish, which the ledger records (`goals.finish`)
RECORDED = "recorded"              # the nudge of a command recorded in the ledger


def _submit_host(eng_dir: Path, cmd: dict[str, Any], store, si: str, rows: list[str]) -> str:
    """`submit` for a container: the command on each child row it applies to; refused when it applies to none."""
    done, refused = [], []
    for t in rows:
        try:
            done.append(submit(eng_dir, {**cmd, "target": t}, store))
        except Refused as e:
            refused.append((t, str(e)))
    if not done:
        raise Refused(f"{si}: {LV.on_no_row(si, refused)}")
    return f"{si} — {len(done)} of {len(rows)} row(s): " + "; ".join(done)


def submit(eng_dir: Path, cmd: dict[str, Any], store) -> str:
    """Give one live command and return its confirmation. Raises `Refused`, with nothing written, when it does not
    apply. A `steer!` on a row with no running session is recorded as a steer that waits there."""
    kind, target = str(cmd["cmd"]), str(cmd["target"])
    lc, si, st = LV.COMMANDS[kind], LV.scope_item(target), store.state
    if lc.fans_out and (rows := session_rows(st, si)) != [si]:
        return _submit_host(eng_dir, cmd, store, si, rows)
    co = coordinator_status(eng_dir)
    alive = co["alive"]
    live_running = list(co.get("running") or []) if alive else []
    known = [*live_running, *(co.get("workers") or [])] if alive else []
    running = target in known or si in live_running or "spawn" in cmd
    row = coverage_row(st, si)
    if why := lc.refusal(target, row, running, known):
        raise Refused(why)
    if lc.queued is not None and row is not None and not running:
        LV.record_steer(store, si, cmd["text"], **{k: cmd[k] for k in ("skill", "refs") if cmd.get(k)})
        return lc.queued(si)
    return append_command(eng_dir, cmd, store, co=co)


_ARGS = ("add",)


def command_event(store: EventStore, cmd: dict[str, Any], run: str | None) -> dict[str, Any]:
    """The `request` record of `cmd`. A command that a session takes is bound to its row's running session, and refused
    when there is none. Any other is bound to `run`, the run live now, or to the engagement when none is."""
    name = str(cmd["cmd"])
    if name == "stop":
        now = bool(cmd.get("now"))
        return RQ.request([{"kind": "run.stop", **({"now": True} if now else {})}], run=run,
                          word="/stop now" if now else "/stop")
    target = str(cmd["target"])
    word = f"/{name} {target}"
    if name == "cancel" and target.startswith(SCOUT):
        return RQ.request([GT.hold_gate(row_of(target) or target)], run=run, word=word)
    si = LV.scope_item(target)
    spawn = cmd.get("spawn")
    if spawn is None and name in LV.ON_SESSION and coverage_row(store.state, si) is not None and (
            spawn := RQ.running(store.log, si)) is None:
        raise Refused(f"{target} has no running session (the ledger records none on its row)")
    if name == "cancel":
        named = {"worker": target} if spawn is None else {"scope_item": si}
        return RQ.request([{"kind": "handler.end", **named, "how": "cancel", "reason": "cancelled by the operator"}],
                          run=run if spawn is None else None, spawn=spawn, word=word)
    if spawn is not None and (lc := LV.COMMANDS.get(name)) is not None and lc.asks is not None:
        return RQ.request([lc.asks(si, cmd)], spawn=int(spawn), word=word)
    ev = {"kind": "request", "cmd": name, "target": target, "word": word,
          **{k: cmd[k] for k in _ARGS if cmd.get(k) not in (None, "", [])}}
    if spawn is not None and name in LV.ON_SESSION:
        return ev | {"spawn": int(spawn)}
    if run:
        return ev | {"run": str(run)}
    return ev


def append_command(eng_dir: Path, cmd: dict[str, Any], store: EventStore | None = None, *,
                   co: dict[str, Any] | None = None) -> str:
    """Record `cmd` as the operator's and admit it. The confirmation names the record and what it is bound to, and
    predicts nothing of what the run makes of it."""
    if store is None:
        with EventStore(eng_dir) as own:
            return append_command(eng_dir, cmd, own, co=co)
    ev = command_event(store, cmd, live_run_id(eng_dir, coordinator_status(eng_dir) if co is None else co))
    [n] = store.apply_many([ev], actor="operator").positions
    admit(eng_dir, store)
    return f"recorded #{n}: {ev['word']}, bound to {_bound_to(ev, LV.scope_item(str(cmd.get('target') or '')))}"


def _bound_to(req: Mapping[str, Any], row: str) -> str:
    """What `request` record `req`, on row `row`, is bound to, in words: the binding field it holds."""
    if req.get("spawn") is not None:
        return f"the session of {row} begun at #{req['spawn']}"
    return f"run {req['run']}" if req.get("run") else "the engagement"


def request(store: EventStore, events: list[dict[str, Any]], *, word: str, on: int | None = None,
            spawn: int | None = None, actor: str = "operator") -> RQ.Row:
    """Record `actor`'s request for `events`, decided at position `on`, admit it, and return its row as the table then
    has it. Raises `Refused` when the record itself is refused."""
    [n] = store.apply_many([RQ.request(events, on, spawn=spawn, word=word)], actor=actor).positions
    admit(store.dir, store)
    row = store.projected(RQ.REQUESTS).get(n)
    assert row is not None
    return row


def admit(eng_dir: Path, store: EventStore) -> None:
    """Admit what was recorded, here when no run is live, and nudge the coordinator."""
    admit_alone(eng_dir, store)
    with contextlib.suppress(OSError):
        nudge(eng_dir, RECORDED)


def admit_alone(eng_dir: Path, store: EventStore) -> bool:
    """Admit the open requests under the coordinator's lock, taken for it. False, with nothing admitted, when another
    holds the lock."""
    lock = CoordinatorLock(eng_dir, runs=False)
    try:
        lock.acquire()
    except CoordinatorLocked:
        return False
    try:
        grant = store.grant()
        try:
            admit_held(eng_dir, store, lock.run, grant)
        finally:
            store.revoke()
    finally:
        lock.release()
    return True


def admit_held(eng_dir: Path, store: EventStore, run: str, grant: Grant) -> None:
    """The admit step by a holder of the coordinator's lock that is no run. `run` is the lock's, `grant` the
    holder's."""
    for _ in Commands(eng_dir, store, lambda _: None).admit(run, grant, None):
        pass


def nudge(eng_dir: Path, what: str) -> None:
    """Append nudge `what` to coordinator.cmd, which the coordinator reads at its next beat or pass."""
    with (Path(eng_dir) / CMD_FILE).open("a") as fh:
        fcntl.flock(fh, fcntl.LOCK_EX)
        try:
            fh.write(json.dumps({"cmd": what}) + "\n")
            fh.flush()
        finally:
            fcntl.flock(fh, fcntl.LOCK_UN)


def take_commands(eng_dir: Path) -> str:
    """Read and clear coordinator.cmd under its lock; '' when absent or empty."""
    try:
        fd = os.open(Path(eng_dir) / CMD_FILE, os.O_RDWR)
    except OSError:
        return ""
    with os.fdopen(fd, "r+") as fh:
        fcntl.flock(fh, fcntl.LOCK_EX)
        try:
            raw = fh.read()
            if raw:
                fh.truncate(0)
            return raw
        finally:
            fcntl.flock(fh, fcntl.LOCK_UN)


def _nudges(raw: str) -> set[str]:
    """The nudges in `raw`, the text of coordinator.cmd. A line that does not parse is skipped."""
    out: set[str] = set()
    for line in raw.splitlines():
        with contextlib.suppress(ValueError, AttributeError):
            out.add(str(json.loads(line).get("cmd")))
    return out


# what a named ask came to as its runner reports it (`loop.execute_live`): its outcome, the reason of one not applied
# and the sentence of a refusal
Ran = tuple[M.ActOutcome, M.ReceiptReason | None, str]
Execute = Callable[[dict[str, Any]], Ran]
Decide = Callable[[Mapping[str, Any], Mapping[str, Any]], "GK.Decision | None"]   # `gate_kinds.decision` of the run


class Commands:
    """The admission of the open requests, oldest first. The events of a request are its author's, and the write that
    applies them receipts it."""

    def __init__(self, eng_dir: Path, store: EventStore, log: Callable[[str], None]):
        self._eng_dir = eng_dir
        self._store = store
        self._log = log

    def poll(self, *, run: str, execute: Execute, decision: Decide | None = None, grant: Grant | None = None) -> None:
        """Clear the nudges, then admit every open request. A named ask is run by `execute` and receipted with what it
        came to."""
        raw = ""
        with contextlib.suppress(OSError):
            raw = take_commands(self._eng_dir)
        if FINISH in _nudges(raw):
            self._log("  operator: finish — the run closes out once its sessions in flight hand back")
        for r in self.admit(run, grant, decision):
            if r.events:
                for e in r.events:
                    if e["kind"] == "run.stop":
                        self._log("  operator: stop" + (" now" if e.get("now") else " (after in-flight turns)"))
                continue
            self.settle(r, *execute(self.asked(r)), grant=grant)

    def asked(self, r: RQ.Row) -> dict[str, Any]:
        """The named ask of request `r` as its record holds it, with the session it is bound to (`spawn`)."""
        [rec] = self._store.log.recorded_at([r.at])
        return {k: rec[k] for k in ("cmd", "target", *_ARGS) if rec.get(k) is not None} | (
            {"spawn": r.spawn} if r.spawn is not None else {})

    def admit(self, run: str, grant: Grant | None, decision: Decide | None) -> Iterator[RQ.Row]:
        """Admit the open requests. Yields those applied, but no gate's decision, and the named asks for the caller to
        run. With no run live (`decision` None) a gate's decision and a stop of no run stay recorded."""
        for r in RQ.waiting(self._store):
            stops = any(e["kind"] == "run.stop" for e in r.events)
            if not r.events:
                if self._stands(r, run):
                    yield r
                else:
                    self._admit(r, run, grant)
            # a request that opens the gate it decides is admitted as it comes, below
            elif (ev := RQ.decision(r)) is not None and all(e["kind"] != "gate.open" for e in r.events) \
                    and self._stands(r, run):
                if decision is not None:
                    gates = GT.of(self._store.state, ev["scope_item"], step=ev.get("next_step"), status="pending")
                    ds = [(g, decision(g, {**ev, "actor": r.actor})) for g in gates]
                    if all(d is not None for _, d in ds):        # else its effect outside the ledger is not done yet
                        self._admit(r, run, grant, [(g, d) for g, d in ds if d is not None])
            elif stops and decision is None and r.run is None:
                continue
            elif self._admit(r, run, grant):
                yield r

    def _stands(self, r: RQ.Row, run: str) -> bool:
        with self._store.pinned():
            return RQ.stands(Head(self._store.log, self._store.projected), r, run)

    def _admit(self, r: RQ.Row, run: str, grant: Grant | None,
               decided: Sequence[tuple[Mapping[str, Any], GK.Decision]] = ()) -> bool:
        """Apply request `r` and its receipt in one write, judged at the write head; whether it was applied. A decision
        whose effect the store refuses is written without it. `decided`: each gate it decides, with that write."""
        name = f"request #{r.at}{' ' + r.word if r.word else ''}"
        receipt = RC.receipt(r.at)

        def write() -> None:
            evs = [x for e in RQ.authored(r) for x in (
                [y for _, d in decided for y in d.events] if decided and e["kind"] == "gate.decide" else [e])]
            self._store.apply_many([*evs, receipt], grant=grant, basis=lambda head: RQ.stands(head, r, run))
        try:
            try:
                write()
            except Refused as e:
                if not any(d.effect for _, d in decided):
                    raise
                self._log(f"  {r.actor}: {name}: what its decision does was refused: {e}")
                decided = [(g, d.refused(g, e) if d.effect else d) for g, d in decided]
                write()
        except Superseded:
            ended = r.run is not None and r.run != run
            self._log(f"  {r.actor}: {name} lapsed: " + (f"its run {r.run} ended" if ended else "what it named moved"))
            self.settle(r, "lapsed", "run-ended" if ended else "superseded", grant=grant)
        except Refused as e:
            self._log(f"  {r.actor}: {name} refused: {e}")
            self.settle(r, "refused", "row-refuses", str(e), grant=grant)
        else:
            for _, d in decided:
                if d.after is not None:
                    d.after()
            return True
        return False

    def settle(self, r: RQ.Row, outcome: M.ActOutcome = "applied", reason: M.ReceiptReason | None = None,
               refusal: str = "", *, grant: Grant | None) -> None:
        """Receipt request `r` with what it came to. A receipt the ledger refuses, another writer having settled the
        request, is logged and changes nothing."""
        try:
            self._store.apply(RC.receipt(r.at, outcome, reason, of="request",
                                        refusal=refusal[:M.MEMORY_TEXT_MAX] if outcome == "refused" else None),
                              grant=grant)
        except Refused as e:
            self._log(f"  operator: receipt of #{r.at} not recorded: {e}")
