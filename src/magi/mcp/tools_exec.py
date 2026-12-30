"""The exec, job, session and file tools of the worker MCP, whose bodies are `ExecTools`. Their names, signatures and
docstrings are the worker's contract.

Decided elsewhere: what a text is checked as before the pod receives it (`linecheck` for lines and files, `panes` for
what a session holds across calls), where a cve session writes (`pocguard`), where a call runs (`place`) and what a
job's end records (`autoingest`). Each part of an exec_batch or read_files is checked, budgeted and journaled as a call
of its own (`WorkerContext.batch`)."""
from __future__ import annotations

import functools
import json
import time
from collections.abc import Callable, Collection
from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field

from magi.config import defaults as D
from magi.exec import side as SD
from magi.exec.extract.walk import walk
from magi.exec.service import ExecError, ExecResult, Listened
from magi.redaction import redact_command
from magi.state import listeners as L
from magi.state import pipeline_runs as RN

from . import census, cracks, panes, place
from .killguard import pipeline_run
from .linecheck import check_content, check_exec_line
from .pocguard import write_target
from .refusal import ToolRefused
from .registry import Bodies
from .results import with_note

JOB_STALLED_S = 300.0     # a running job whose output has not grown for this long is reported `stalled`
STALLED_HINT = ("The job has printed nothing since and waiting again will not change that: read what it printed, "
                "job_kill it and rerun what is left with a timeout on every request (rules/core.md §4).")
READ_LINES = 40           # the history lines session_read reads unless asked, and each read of a waiting session_send
PANE_POLL_S = 0.25        # a waiting session_send: seconds between two reads of the pane
PANE_SETTLE_S = 0.5       # a waiting session_send: how long a changed screen holds still before it has settled
BATCH_MAX = 10            # the commands of one exec_batch, the reads of one read_files
LABEL_MAX = 120           # the characters of the line over a part of an exec_batch or read_files result
WaitKind = Literal["job", "pane", "listener"]


class FileRange(BaseModel):
    """One read of a read_files call: read_file's arguments."""
    model_config = ConfigDict(extra="forbid")
    path: str = Field(description="the workspace file, as read_file takes it")
    offset: int = Field(1, description="the first line read, as read_file takes it")
    limit: int = Field(200, description="the lines read from there, as read_file takes it")


def _label(text: str) -> str:
    """`text`, a command or a path, as the line over its part of a batch result: credentials redacted, on one line, cut."""
    line = " ".join(redact_command(text).split())
    return line if len(line) <= LABEL_MAX else line[:LABEL_MAX - 1] + "…"


def pane_wait_refusal(tools: Collection[str]) -> str | None:
    """Why a session served `tools` may not wait on a pane, None when it may: the wait is a read of it. Asked before the
    wait queues, so a session that may not read the pane never holds its line."""
    if "session_read" in tools:
        return None
    return ("a wait on a pane is served only where session_read is, and this session reads no pane: wait on a job or "
            "a port")


def job_head(r: ExecResult, *, duration: bool) -> str:
    """The line an exec or job_wait result starts with; `duration`: with the seconds the call waited."""
    return (f"[job {r.job_id} {r.status}" + (f" exit={r.exit_code}" if r.exit_code is not None else "")
            + (f" {r.duration_s:.1f}s" if duration else "") + "]\n")


def job_clock(r: ExecResult, *, pipeline: bool = False) -> tuple[str, bool] | None:
    """(what is said of a running job's clock, whether it is stalled); None for any other job or a clock not read. A
    `pipeline`'s job is never stalled: its tools print what they find, not their progress."""
    if r.status != "running" or r.age_s is None or r.idle_s is None:
        return None
    if pipeline:
        return f"running, started {r.age_s:.0f}s ago, a pipeline: its tools print what they find, not their progress", False
    if r.idle_s >= JOB_STALLED_S:
        return f"stalled, started {r.age_s:.0f}s ago, no output for {r.idle_s:.0f}s", True
    return f"running, started {r.age_s:.0f}s ago, last output {r.idle_s:.0f}s ago", False


def settle(read: Callable[[], str], before: str | None, seconds: float,
           live: Callable[[], None]) -> tuple[str | None, bool]:
    """(the last screen read within `seconds`, whether it settled: it differs from `before`, or from the first one read
    where there is none, and held still for `PANE_SETTLE_S`). `live` raises for a stopped call."""
    end = time.monotonic() + seconds
    screen, since = before, 0.0
    while (left := end - time.monotonic()) > 0:
        live()
        time.sleep(min(PANE_POLL_S, left))
        now = read()
        if before is None:
            before = screen = now
        elif now != screen:
            screen, since = now, time.monotonic()
        elif screen != before and time.monotonic() - since >= PANE_SETTLE_S:
            return screen, True
    return screen, False


def new_lines(before: str | None, after: str) -> str:
    """The lines of screen `after` that screen `before` did not show, or all of it where none was kept or there is no
    `before`. The last line of `before` is the one the send typed onto, so it may differ."""
    if before is None:
        return after
    old, new = before.splitlines(), after.splitlines()
    for top in range(len(old)):
        kept = old[top:]
        n = 0
        while n < min(len(kept), len(new)) and kept[n] == new[n]:
            n += 1
        if n >= len(kept) - 1:
            return "\n".join(new[n:])
    return after


class ExecTools(Bodies):
    def exec(self, command: str, cwd: str = "/workspace", timeout_seconds: float | None = None,
             max_chars: int | None = None) -> str:
        """Run a shell command in the pod (rules/core.md §4: the soft limit, jobs), or apart from it when it names a path
        under taken/ (§3). `max_chars`: raise the result budget, capped."""
        line = walk(command)
        ex = place.of_line(self.ctx, line, cwd)
        note = check_exec_line(self.ctx, ex, line, cwd)
        wait, note2 = timeout_seconds, ""
        if self.ctx.turn_deadline is not None:           # the soft wait never outlasts the turn
            wait, note2 = self.ctx.clamp_wait(ex.soft_limit if timeout_seconds is None else timeout_seconds)
        r = ex.run(command, cwd=cwd, timeout=wait, worker_id=self.ctx.worker_id)
        body = (job_head(r, duration=True) + (note2 + "\n" if note2 and r.status == "running" else "")
                + place.text(self.ctx, ex, r))
        return with_note(place.head(self.ctx, ex, r.job_id) + (body if not note else note + "\n" + body), r.note)

    def exec_batch(self, commands: Annotated[list[str], Field(min_length=1, max_length=BATCH_MAX)],
                   cwd: str = "/workspace", timeout_seconds: float | None = None, max_chars: int | None = None) -> str:
        """Run several commands that do not depend on each other in one call, one after another, each exactly as exec
        runs it with this call's `cwd`, `timeout_seconds` and `max_chars`: its result follows a line `[i/n] <command>`
        (a password it names shown as `***`), in the order given. A command that is refused or fails reads its REFUSED:
        or ERROR: line and the rest still run; a call whose every command is refused is refused. The waits add up:
        start a long-running tool with job_start, and run a command that needs another's result or effect in a later
        call."""
        return self.ctx.batch("exec", [
            (_label(c), {"command": c, "cwd": cwd, "timeout_seconds": timeout_seconds, "max_chars": max_chars},
             functools.partial(self.exec, c, cwd, timeout_seconds)) for c in commands])

    def job_start(self, command: str, cwd: str = "/workspace", label: str = "") -> str:
        """Start a long-running command as a detached job, where exec would run it; returns the job id, on the last line."""
        line = walk(command)
        ex = place.of_line(self.ctx, line, cwd)
        note = check_exec_line(self.ctx, ex, line, cwd)
        jid = ex.job_start(command, cwd=cwd, worker_id=self.ctx.worker_id, label=label)
        return place.head(self.ctx, ex, jid) + (jid if not note else note + "\n" + jid)

    def job_wait(self, job_id: str, max_seconds: float = 60, max_chars: int | None = None) -> str:
        """Wait up to max_seconds for a job; returns status, exit code and bounded output (`max_chars`: raise the budget).
        A running job's result says when it started and how long its output has been silent: `stalled` once that is
        five minutes. Waiting on a pipeline this session started, while its output grows, is not idle polling."""
        return self._waited(job_id, max_seconds)

    def _waited(self, job_id: str, seconds: float, until: str | None = None) -> str:
        """The result of a wait on a job, by job_wait or wait_for; `until`: the pattern of a line that ends the wait."""
        wait, note = self.ctx.clamp_wait(seconds)
        ex = place.of_job(self.ctx, job_id)
        r = ex.job_wait(job_id, wait, worker_id=self.ctx.worker_id, until=until)
        head, out = job_head(r, duration=False), place.text(self.ctx, ex, r)
        self.ctx.budget.stall.read_back(job_id, head + out)      # the job's state and output, not the notes on the wait
        clock = job_clock(r, pipeline=self._pipeline(job_id))
        self.ctx.waiting_on = f"job {job_id} {clock[0]}" if clock else None
        if clock and not clock[1] and job_id in self.ctx.pipeline_jobs:
            self.ctx.budget.stall.progress()          # a pipeline's run is long and its output grows: waiting is its work
        if clock:
            head = f"[job {job_id} {clock[0]}]\n" + (STALLED_HINT + "\n" if clock[1] else "")
        if r.status == "done" and (stopped := cracks.stopped(self.ctx, job_id)):
            head += stopped + "\n"
        matched = "" if r.matched is None else f"[matched: {r.matched}]\n"
        return with_note(place.head(self.ctx, ex, job_id) + head + matched
                         + (note + "\n" if note and r.status == "running" else "") + out, r.note)

    def job_tail(self, job_id: str, lines: int = 30, max_chars: int | None = None) -> str:
        """Last lines of a job's output so far (`max_chars`: raise the budget, capped)."""
        ex = place.of_job(self.ctx, job_id)
        out = place.head(self.ctx, ex, job_id) + ex.job_tail(job_id, lines)
        self.ctx.budget.stall.read_back(job_id, out)
        if out and self.ctx.pipeline_jobs.get(job_id, out) != out:      # a pipeline's output grew since the last tail
            self.ctx.budget.stall.progress()
        if job_id in self.ctx.pipeline_jobs:
            self.ctx.pipeline_jobs[job_id] = out
        return out

    def job_kill(self, job_id: str) -> str:
        """Terminate a job's whole process group. A pipeline's is refused: hand back when it does not end."""
        if self._pipeline(job_id):                                   # as the kill guard refuses it (`killguard`)
            raise ToolRefused(pipeline_run(job_id))
        gone = place.of_job(self.ctx, job_id).job_kill(job_id, worker_id=self.ctx.worker_id)
        if gone:
            self.ctx.waiting_on = None
            if (rate := self.ctx.rate) is not None:
                rate.release(job_id)
        return "killed" if gone else "could not confirm the job is gone"

    def _pipeline(self, job_id: str) -> bool:
        """Whether job `job_id` is a pipeline's run, whichever session started it: the harness owns it."""
        return RN.job(self.st.state, job_id) is not None

    def job_list(self) -> str:
        """List jobs started in this pod, those that ran apart after the others."""
        return json.dumps(SD.in_both(self.ex, self.ctx.aside, lambda ex: [
            {**j, "apart": True} if ex is self.ctx.aside else j for j in ex.job_list()]), indent=1)

    def wait_for(self, kind: WaitKind, target: str, pattern: str = "", seconds: float = 60,
                 max_chars: int | None = None) -> str:
        """Wait for one thing instead of sleeping and polling: the call returns once it happens, or when `seconds`
        have passed. kind=job: job `target` ends, or a line it printed matches `pattern` when one is given; the result
        is job_wait's, the line matched after its head. kind=pane, served where session_read is: a line on session
        `target`'s screen matches `pattern`, a line shown before the wait began included; the result is that line.
        kind=listener: a connection is open to a socket of the pod's listening on port `target`, or, once a listener
        that closes as it accepts (nc without -k) has closed, one the pod holds on the address the wait saw it listen
        on; the result names its peer, or says why it can name none. `pattern` is an extended regular expression (grep
        -E), searched in complete lines; a listener's wait takes none (`max_chars`: raise the budget, capped)."""
        if kind == "job":
            return self._waited(target, seconds, pattern or None)
        if kind == "pane" and (why := pane_wait_refusal(self.ctx.tools)) is not None:
            raise ToolRefused(why)
        if (kind == "pane") != bool(pattern):
            raise ToolRefused("a pane's wait takes the pattern a line of its screen is to match, a listener's none")
        if kind == "listener" and not target.isdigit():
            raise ToolRefused(f"a listener's wait takes its port as the target, not {target!r}")
        wait, note = self.ctx.clamp_wait(seconds)
        self.ctx.waiting_on = None
        if kind == "pane":
            found, took = place.of_terminal(self.ctx, target).session_wait(target, pattern, wait)
            missed = f"no line matched in {took:.0f}s"
        else:
            peers, listened, took = self.ex.listener_wait(int(target), wait)
            found = "\n".join(peers) or None
            missed = self._unheard(int(target), listened, took)
        self.ctx.budget.stall.read_back(target, found or "")
        if found is None:
            return "\n".join(filter(None, (f"[{kind} {target}: {missed}]", note)))
        return f"[{kind} {target}: {'matched' if kind == 'pane' else 'connected'} after {took:.0f}s]\n{found}"

    def _unheard(self, port: int, listened: Listened, took: float) -> str:
        """What a listener's wait that saw no connection says of `port`. The wait sees only what is there while it
        looks, so a listener of the row's may have taken its connection and closed before it began."""
        if listened == "other":
            return ("cannot tell: what listens on the port is no process of this pod, so no connection to it is yours "
                    "to wait for")
        if listened == "pod":
            return f"no connection in {took:.0f}s"
        held = self.ctx.scope_item is not None and port in L.held(self.st.state, self.ctx.scope_item)
        return (f"no connection in {took:.0f}s, and nothing listens on the port"
                + (" now: it is a port you hold, so a listener of yours may have taken a connection and closed before "
                   "this wait began" if held else ""))

    def session_open(self, name: str, cwd: str = "/workspace") -> str:
        """Open (or reuse) a persistent terminal session in the pod — for interactive tools and shells. One whose `cwd`
        is under taken/ is apart from the pod (rules/core.md §3), where a target's code is started under a debugger."""
        ex = place.of_line(self.ctx, walk(""), cwd)
        return panes.session_open(self.ctx, ex, name, cwd) + (f"\n{place.APART_TERMINAL}" if ex is self.ctx.aside else "")

    def session_send(self, name: str, text: str, enter: bool = True, wait: int = 0) -> str:
        """Type text into a session (Enter appended unless enter=false). Read the result with session_read, or pass
        `wait` (seconds, capped): the result then ends with what the send brought to the screen once the screen has
        held still for half a second, or as it stands when the wait runs out.
        Text sent with enter=false joins the next send: the line is scope-checked whole when Enter completes it.
        Escape, cursor keys, Tab, other control keys and non-ASCII characters are typed as sent; a line edited with
        them is checked as the screen shows it when Enter completes it, so keep it shorter than the pane width (a
        longer one may be refused). Ctrl-U clears a typed line. Where a plain listener (`nc -l`) holds a remote shell,
        Ctrl-C ends the listener and the shell with it: put `timeout` before a slow command there. Send Ctrl-C or Ctrl-Z
        in a call of its own, never after an Enter in the same text."""
        ex = place.of_terminal(self.ctx, name)
        if wait <= 0:
            return panes.session_send(self.ctx, ex, name, text, enter)
        try:                                 # the screen the send's output is told apart from; the send goes on without
            before: str | None = ex.session_read(name, READ_LINES)
        except ExecError:
            before = None
        sent = panes.session_send(self.ctx, ex, name, text, enter)
        seconds, cut = self.ctx.clamp_wait(min(wait, D.SESSION_SEND_MAX_WAIT_S))      # what is left once it is sent
        if seconds <= 0:
            return "\n".join(filter(None, (sent, cut)))
        try:
            screen, settled = settle(lambda: ex.session_read(name, READ_LINES), before, seconds, self.ctx.live)
        except ExecError as e:
            return f"{sent}\n[no new output: the pane could not be read: {e}]"
        out = new_lines(before, screen or "")
        end = "the screen settled" if settled else f"the {seconds:.0f}s wait ran out, the screen may still change"
        whole = "" if before is not None else "; the screen before the send could not be read, so this is all of it"
        head = f"[{'output' if out else 'no new output'}: {end}{whole}]"
        return "\n".join(filter(None, (sent, "" if settled else cut, head, out)))

    def session_read(self, name: str, lines: int = READ_LINES, max_chars: int | None = None) -> str:
        """Read the last lines of a session's screen (`max_chars`: raise the budget, capped)."""
        self.ctx.waiting_on = None
        screen = place.of_terminal(self.ctx, name).session_read(name, lines)
        self.ctx.budget.stall.read_back(name, screen)
        return screen

    def session_close(self, name: str) -> str:
        """Close a session."""
        return panes.session_close(self.ctx, place.of_terminal(self.ctx, name), name)

    def read_file(self, path: str, offset: int = 1, limit: int = 200, max_chars: int | None = None) -> str:
        """Read lines [offset, offset+limit) of a workspace file, paged by whole lines to the budget; when the file
        has lines past the slice the result ends with a marker naming its total lines and the next offset
        (`max_chars`: raise the budget, capped)."""
        return self.ex.read_file(path, offset=offset, limit=limit)

    def read_files(self, files: Annotated[list[FileRange], Field(min_length=1, max_length=BATCH_MAX)],
                   max_chars: int | None = None) -> str:
        """Read several workspace files or slices of files in one call, each read and paged exactly as read_file reads
        its `path`, `offset` and `limit` with this call's `max_chars`: its text follows a line `[i/n] <path>`, in the
        order given. A read that is refused or fails reads its REFUSED: or ERROR: line and the rest are still read; a
        call whose every read is refused is refused."""
        return self.ctx.batch("read_file", [
            (_label(f.path if f.offset == 1 else f"{f.path} from line {f.offset}"),
             {"path": f.path, "offset": f.offset, "limit": f.limit, "max_chars": max_chars},
             functools.partial(self.read_file, f.path, f.offset, f.limit)) for f in files])

    def write_file(self, path: str, content: str) -> str:
        """Write a workspace file (creates directories). A script, or a config a tool reads by its name or place (a
        dotfile, under /etc/), is scope-checked: it may name only destinations a command could reach. A target list or
        a .yaml/.conf-style config is checked where a line feeds it to a tool; its write notes what it names."""
        path = write_target(self.ctx, path)
        note = check_content(self.ctx, path, content)
        p = self.ex.write_file(path, content, worker_id=self.ctx.worker_id)
        return p if not note else note + "\n" + p

    def edit_file(self, path: str, old: str, new: str) -> str:
        """Replace one exact occurrence of `old` with `new` in a workspace file (scope-checked like write_file).
        `old` is the file's text: a steer marker a read shows in round brackets has square brackets there."""
        path = write_target(self.ctx, path)
        notes: list[str] = []                            # what check_content says of the edited text
        p = self.ex.edit_file(path, old, new, worker_id=self.ctx.worker_id,
                              check=lambda text: notes.append(check_content(self.ctx, path, text)))
        return "\n".join([*filter(None, notes), p])

    def grep(self, pattern: str, path: str = "/workspace", max_lines: int = 200, max_chars: int | None = None) -> str:
        """Regex search in workspace files; results are whole matches to the budget
        (`max_chars`: raise the budget, capped)."""
        return self.ex.grep(pattern, path, max_lines=max_lines)

    def list_dir(self, path: str = "/workspace") -> str:
        """List a workspace directory."""
        return self.ex.list_dir(path)

    def gate_census(self, repo: str, path: str = "", offset: int = 1, limit: int = census.ROWS,
                    max_chars: int | None = None) -> str:
        """Count, in each entry-point file of the audited repository `repo` (your row's own), the authorization
        idioms of its stack and its write sinks: one line per file, `path | business module | surface |
        authorization idioms | write sinks`, the files that write with no idiom first. Before them, one line per sink
        class counted in any source file (deserialisation, file read on a non-literal path, URL fetch, command
        execution, template evaluation, XML parse) names its audit surface, its count, its file count and the files
        with the most. It only reads, and it counts text: a check in a comment or one that always passes still counts,
        so read a file before you trust its numbers. A file's business module is the one route prefix it declares for
        its routes (a class-level mapping, a blueprint's or router's prefix), else its directory in the repository;
        `surface` is that module's audit surface. `path`: census one directory of the repository. The project's own
        checks count once the map names them: record_map(components=[{"component": "<a component of the repository>",
        "facts": ["authz-idiom=<name>"]}]). `offset`, `limit`: page the lines (`max_chars`: raise the budget, capped)."""
        return census.served(self.ctx, self.ex, repo, path, offset, limit)
