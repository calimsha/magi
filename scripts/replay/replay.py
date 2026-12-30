"""Replay the frozen corpus's worker tool calls through the real worker MCP tools of one code root, over a fake pod.

    replay.py CODE_ROOT OUT.jsonl --corpus DIR --calls calls.jsonl [--config-from DIR] [--pane line|rows] [--label TEXT]

CODE_ROOT holds `src/`, the code under test. DIR is the frozen corpus (`freeze.py`), read only: each engagement a call
names is built in a work dir with a fresh ledger at CODE_ROOT's version, seeded from the corpus. OUT gets a `meta` line,
then one JSON line per call; `diff.py` compares two OUT files. The harness.default.yaml and content/ of `--config-from`
(default CODE_ROOT) configure the run: give two code roots the same directory and they differ in code alone. README.md
says what is replayed, what is skipped and what the fake pod is."""
from __future__ import annotations

import argparse
import asyncio
import copy
import functools
import hashlib
import json
import os
import posixpath
import re
import shutil
import sys
import tempfile
import time
import traceback
from pathlib import Path
from typing import Any, NamedTuple

HERE = Path(__file__).resolve().parent
SNIPPET = 200

# The tools replayed: those that check a scope, a destination or a content, and the session and display calls that carry
# the pane state those checks read.
REPLAYED = frozenset({"exec", "exec_batch", "job_start", "session_open", "session_send", "session_close", "write_file",
                      "edit_file", "gui_type", "gui_key", "gui_click", "gui_rdp", "gui_vnc", "advisory_fetch",
                      "poc_fetch", "verdict"})


class Batch(NamedTuple):
    """A batch tool as a replay splits it, by the batch's schema in `mcp/tools_exec.py`."""
    single: str                 # the tool each part is replayed as
    key: str                    # the argument that lists the parts
    name: str                   # the argument a part is in the single tool's call
    most: int                   # the parts one call lists at most
    shared: frozenset[str]      # the batch's other arguments, which every part takes


# Split into single calls, a batch gets a verdict from every code root, whether or not its registry declares the batch.
BATCHES = {"exec_batch": Batch("exec", "commands", "command", 10, frozenset({"cwd", "timeout_seconds", "max_chars"}))}
# The arguments a replayed call is made without, by tool: they change only what it returns, never what it is checked as.
# A `wait` reads the screen after the send, which the fake pod does not draw.
UNREPLAYED = {"session_send": frozenset({"wait"})}
# The argument that holds a call's shell text, by the tool it is replayed as.
LINES = {"exec": "command", "job_start": "command", "session_send": "text"}
_POD_READ = "no scope check; the result is pod state the fake pod does not have (files, jobs, screens)"
_DISPLAY = "no scope check, no pane state; needs the live display"
_LEDGER = "no scope check; needs the live ledger, coordinator or skills content"
SKIP_TOOLS = {
    **dict.fromkeys(("read_file", "read_files", "list_dir", "grep", "gate_census", "job_wait", "job_tail", "job_kill",
                     "job_list", "wait_for", "session_read", "exploit_search", "poc_unpack"), _POD_READ),
    **dict.fromkeys(("gui_screenshot", "gui_move", "gui_scroll", "gui_windows"), _DISPLAY),
    **dict.fromkeys(("handback", "record_map", "record_inventory", "record_cred", "record_finding", "record_attempt",
                     "record_deadend", "record_chainlink", "record_cleanup", "ingest_file", "gate_request",
                     "tool_request", "spawn_helper", "helper_wait", "listener_request", "write_deliverable",
                     "skill_list", "skill_load", "skill_ref", "skill_search"), _LEDGER),
}
_CUT = re.compile(r"\[\s*truncated[^\]]*\]|<\s*truncated\s*>|\(\s*truncated\s*\)|…\s*\[\+?\d+ (?:more )?(?:chars?|bytes|lines)"
                  r"[^\]]*\]|\[\.\.\.\s*\d+ (?:chars?|bytes|lines)[^\]]*\]|\[\d+ (?:chars?|bytes|lines) "
                  r"(?:omitted|truncated|cut)\]", re.IGNORECASE)
# The blocks a result may open with, in the order `mcp/worker.py` puts them: each one's opening marker and end line.
_STEER_BLOCKS = (("[planner steer]", "[end of planner steer]"), ("[review feedback]", "[end of review feedback]"),
                 ("[operator steer]", "[end of operator steer]"))
# The first line of a tool's own result after a steer block with no end line, as older archives hold it.
_AFTER_STEER = re.compile(r"\n(REFUSED: |ERROR: |\[job |\[http |sent\b|closed\b|recorded )")
# The address of a `tunN` interface in a tool result: `ip route get ... dev tun0 src A`, `ip -brief addr`
# (`tun0 UNKNOWN A/23`), `ip addr` (`inet A/23 ... scope global tun0`).
_TUN_ADDRESS = re.compile(r"\bdev tun\d+ src (?P<route>\d+(?:\.\d+){3})\b"
                          r"|^tun\d+\s+\S+\s+(?P<brief>\d+(?:\.\d+){3})/\d+"
                          r"|\binet (?P<inet>\d+(?:\.\d+){3})(?:/\d+)?[^\n]*\btun\d+\s*$", re.MULTILINE)

# The objective of a reviewer's assignment block in its first prompt: "Objective: Review the batch of finding drafts for
# <row>: <file>, <file> (note)" or "Objective: Deliverable review: <file> and <file>". A trailing remark is no file.
_OBJECTIVE = re.compile(r"^Assignment \(reviewer\)\.\n"
                        r"(?:(?:Scope item you own|Tools of your role not served on this row): [^\n]*\n)*"
                        r"Objective: (.*)$", re.MULTILINE)
_ASSIGNED = re.compile(r"(?:Review the batch of finding drafts for .+?: (?=\S+\.md(?:[,\s]|$))|Deliverable review: )")
_FIRST_FILE = re.compile(r"(\S+?\.md)(?=,|\s|$)")
_NEXT_FILE = re.compile(r"(?:,\s*|\s+and\s+)(\S+?\.md)(?=,|\s|$)")


def assigned_files(prompt: str) -> frozenset[str] | None:
    """The pod keys of the files a reviewer's first prompt assigns it. None when two assignment blocks name different
    files, as in a brief that quotes one: the prompt does not tell which is the session's own."""
    found = {_objective_files(obj.group(1)) for obj in _OBJECTIVE.finditer(prompt)}
    return None if len(found) > 1 else next(iter(found), frozenset())


def _objective_files(objective: str) -> frozenset[str]:
    from magi.state.fold.findings import pod_key

    head = _ASSIGNED.match(objective)
    if head is None:
        return frozenset()
    keys = []
    m = _FIRST_FILE.match(objective, head.end())
    while m is not None:
        keys.append(pod_key(m.group(1)))
        m = _NEXT_FILE.match(objective, m.end())
    return frozenset(k for k in keys if k)


def log(msg: str) -> None:
    print(msg, file=sys.stderr, flush=True)


def arg_problem(args) -> str | None:
    """Why archived arguments are not replayed; None when they are."""
    if args is None:
        return "args missing"
    if not isinstance(args, dict):
        return f"args not a dict ({type(args).__name__})"
    if not args:
        return "args empty"

    def cut(v) -> str | None:
        if isinstance(v, str):
            m = _CUT.search(v)
            return m.group(0)[:40] if m else None
        if isinstance(v, dict):
            return next((c for x in v.values() if (c := cut(x))), None)
        if isinstance(v, list):
            return next((c for x in v if (c := cut(x))), None)
        return None
    if (c := cut(args)) is not None:
        return f"args visibly cut ({c!r})"
    return None


def batch_refusal(batch: Batch, args: dict) -> str | None:
    """Why production's schema of `batch` refuses `args` before any part runs; None when they fit."""
    if unknown := sorted(args.keys() - batch.shared - {batch.key}):
        return f"unknown argument(s) {', '.join(unknown)}"
    items = args.get(batch.key)
    if not isinstance(items, list) or not all(isinstance(x, str) for x in items):
        return f"{batch.key}: a list of strings"
    if not 0 < len(items) <= batch.most:
        return f"{batch.key}: from 1 to {batch.most} of them, not {len(items)}"
    return None


def parts_of(c: dict) -> list[dict]:
    """The calls archived call `c` is replayed as: a batch's parts, numbered from 1, or the call itself. A batch its
    schema refuses is one call that runs nothing, with why in `refused`."""
    batch = BATCHES.get(c["tool"].removeprefix("mcp__magi__"))
    args = c["args"]
    if batch is None or arg_problem(args) is not None:
        return [c]
    if (why := batch_refusal(batch, args)) is not None:
        return [{**c, "replayed": batch.single, "refused": why}]
    rest = {k: v for k, v in args.items() if k != batch.key}
    return [{**c, "id": f"{c['id']}#{n}", "part": n, "replayed": batch.single, "args": {**rest, batch.name: x}}
            for n, x in enumerate(args[batch.key], 1)]


def verdict_of(text: str) -> str:
    return "REFUSED" if text.startswith("REFUSED:") else "ERROR" if text.startswith("ERROR:") else "ok"


def own_result(text: str) -> str | None:
    """The tool's own result in archived result `text`, past the steer blocks it opens with; None when one of them has no
    end line."""
    for head, end in _STEER_BLOCKS:
        if text.startswith(head):
            if (m := re.search(rf"^{re.escape(end)}$", text, re.MULTILINE)) is None:
                return None
            text = text[m.end():].lstrip("\n")
    return text


def recorded_verdict(text: str | None) -> str:
    """The class of an archived result, read past the steer blocks in front of it. `RUNNER` is a call the runner's own
    schema refused, which never reached the hub."""
    if text is None:
        return "none"
    if text.startswith(tuple(head for head, _ in _STEER_BLOCKS)):
        if (own := own_result(text)) is not None:
            return verdict_of(own)
        m = _AFTER_STEER.search(text)
        return verdict_of(m.group(1) + "x") if m else "ok"
    if text.startswith("Validation failed for tool"):
        return "RUNNER"
    return verdict_of(text)


def compact(v, limit: int = 2000):
    """`v` with each string cut to `limit` characters."""
    if isinstance(v, str):
        return v if len(v) <= limit else v[:limit] + f"…[+{len(v) - limit} chars]"
    if isinstance(v, dict):
        return {k: compact(x, limit) for k, x in v.items()}
    if isinstance(v, list):
        return [compact(x, limit) for x in v]
    return v


# A directory line of `ls -la --time-style=long-iso`, as `ExecService.list_dir` lists; group 1 is the name.
_LISTED_DIR = re.compile(r"^d[-rwxsStT]{9}[.+@]?\s+\d+\s+\S+\s+\S+\s+\d+\s+\d{4}-\d\d-\d\d \d\d:\d\d (.+)$",
                         re.MULTILINE)
# What an exec whose `cwd` the pod could not enter returns: the job's head line, exit 1, no output.
_NO_CWD = re.compile(r"\[job \S+ \w+ exit=1(?: [\d.]+s)?\]\s*")
_CWD_TOOLS = frozenset({"exec", "exec_batch", "job_start", "session_open"})


def recorded_dirs(calls: list[dict]) -> set[str]:
    """The absolute directories an engagement's archived calls show the pod held. Only a call that got its tool's own
    result counts, since a refused or failed one does not show that its path was there."""
    found: set[str] = set()

    def at(path) -> str | None:
        return posixpath.normpath(posixpath.join("/workspace", path)) if isinstance(path, str) and path else None

    for c in calls:
        tool, args, text = c["tool"].removeprefix("mcp__magi__"), c["args"], c["result"]
        if recorded_verdict(text) != "ok" or not isinstance(args, dict):
            continue
        if tool in _CWD_TOOLS and (cwd := at(args.get("cwd") or "/workspace")) and not (
                tool != "session_open" and _NO_CWD.fullmatch(own_result(text) or "")):
            found.add(cwd)
        elif tool == "list_dir" and (listed := at(args.get("path") or "/workspace")):
            found.add(listed)
            found.update(posixpath.join(listed, m.group(1)) for m in _LISTED_DIR.finditer(own_result(text) or "")
                         if m.group(1) not in (".", ".."))
        else:
            paths = ([f.get("path") for f in args.get("files") or [] if isinstance(f, dict)]
                     if tool == "read_files" else [args.get("path")] if tool in ("read_file", "write_file", "edit_file") else [])
            found.update(d for p in paths if (full := at(p)) and (d := posixpath.dirname(full)) != "/")
    return found


def pod_addresses(calls: list[dict]) -> set[str]:
    """The pod's own addresses as an engagement's tool results show them."""
    return {m.group(m.lastgroup) for c in calls for m in _TUN_ADDRESS.finditer(c["result"] or "") if m.lastgroup}


def bootstrap(code_root: Path, config_from: Path) -> None:
    """Set the environment and the import path; to be called before any magi import."""
    os.environ["DOCKER_HOST"] = "unix:///nonexistent.sock"
    os.environ["MAGI_CONTENT_DIR"] = str(config_from / "content")
    os.environ["MAGI_HARNESS_YAML"] = str(config_from / "harness.default.yaml")
    sys.dont_write_bytecode = True
    sys.path[:0] = [str(code_root / "src"), str(HERE)]


def guard_network() -> None:
    """Have every connection, name lookup and Docker client the code under test opens raise."""
    import socket

    def refuse(*a, **k):
        raise OSError("replay harness: no network")
    for name in ("connect", "connect_ex"):
        setattr(socket.socket, name, refuse)
    for name in ("getaddrinfo", "gethostbyname", "gethostbyname_ex", "create_connection"):
        setattr(socket, name, refuse)
    import docker

    def no_docker(*a, **k):
        raise RuntimeError("replay harness: Docker is never reached")
    docker.from_env = no_docker


# The verdicts the scope check gave the command lines of the call being replayed, in order (`watch_scope`).
SCOPE_VERDICTS: list[dict] = []


def watch_scope() -> None:
    """Have every verdict of `Assessment.verdict` noted in `SCOPE_VERDICTS`. All its undeclared destinations are kept,
    since the unknown-host policy may pass the first and refuse another."""
    from magi.exec import scope

    if not hasattr(scope.Assessment, "named"):         # a code root that tells no contact from a mention
        return
    verdict = scope.Assessment.verdict

    def noted(self, *args, **kwargs):
        v = verdict(self, *args, **kwargs)
        if v is not None:
            named = {tok for tok, _net in self.named[0]} | set(self.named[1])
            undeclared = [u.host for u in v.undeclared] or [v.host]
            SCOPE_VERDICTS.append({"refusable": [(u.host, u.reason, "mention" if u.host in named else "contact",
                                                  u.explicit) for u in (v, *v.undeclared)],
                                   "mentions_only": not v.explicit and all(h in named for h in undeclared)})
        return v
    scope.Assessment.verdict = noted     # type: ignore[method-assign]


# How often the code root's reader called `walk()` and built a `Line` during the call being replayed, the fake pod's own
# readings (`pod_…`) apart. Empty when nothing is watched.
WALKS: dict[str, int] = {}
_POD_READING = [0]        # >0 while the fake pod reads a line with the code root's reader


def watch_walks() -> None:
    """Have every `walk()` call of the code root and every `Line` it builds counted in `WALKS`. It must run after the
    code root's modules are imported: `walk` is replaced in each module that holds it by name."""
    try:
        from magi.exec.extract import walk as walked
    except ImportError:
        return
    import fakepod

    original, init = walked.walk, walked.Line.__init__

    def tally(name: str) -> None:
        WALKS[f"pod_{name}" if _POD_READING[0] else name] += 1

    @functools.wraps(original)
    def counted(*args, **kwargs):
        tally("walk")
        return original(*args, **kwargs)

    @functools.wraps(init)
    def built(self, *args, **kwargs):
        tally("lines")
        init(self, *args, **kwargs)

    def pod_reading(f):
        @functools.wraps(f)
        def read(*args, **kwargs):
            _POD_READING[0] += 1
            try:
                return f(*args, **kwargs)
            finally:
                _POD_READING[0] -= 1
        return read

    WALKS.update(walk=0, lines=0, pod_walk=0, pod_lines=0)
    walked.Line.__init__ = built                                   # type: ignore[method-assign]
    for name, module in list(sys.modules.items()):
        if name == "fakepod" or name == "magi" or name.startswith("magi."):
            for attr, value in list(vars(module).items()):
                if value is original:
                    setattr(module, attr, counted)
    fakepod.ReplayPod._ran = pod_reading(fakepod.ReplayPod._ran)  # type: ignore[method-assign]
    fakepod.remote_shell = pod_reading(fakepod.remote_shell)


def unread(tool: str, text: str) -> bool | None:
    """Whether shell text `text`, a line `tool` takes, contacts a destination it does not spell; variables set on earlier
    lines are not traced. None for a code root whose reader does not say."""
    from magi.exec.extract import assembly
    from magi.exec.extract.tables import Reader
    from magi.exec.extract.walk import walk

    if not hasattr(assembly, "Contact"):
        return None
    reader = Reader.SCRIPT if tool == "session_send" else Reader.EXEC
    return any(c.unread for c in assembly.found(walk(text), reader, {}, set()).contacts)


def refused_scope(noted: dict, text: str) -> dict | None:
    """What a record keeps of the verdict `noted` whose enforcement refused its call with `text`, for the destination
    that text names; None when it names none of the verdict's."""
    low = text.lower()
    hit = (next((r for r in noted["refusable"] if r[1] in text), None)
           or next((r for r in noted["refusable"] if r[0].lower() in low), None))
    return None if hit is None else {"tier": hit[2], "explicit": hit[3], "mentions_only": noted["mentions_only"]}


def source_hashes(src: Path) -> dict[str, str]:
    """{path below src: sha1 prefix} of every file of the code root but its bytecode."""
    return {str(p.relative_to(src)): hashlib.sha1(p.read_bytes()).hexdigest()[:12]
            for p in sorted(src.rglob("*")) if p.is_file() and "__pycache__" not in p.parts}


class EngagementEnv:
    """One engagement of the corpus: a fresh ledger seeded with its scope rules and gates in their final state, one fake
    pod that all its workers share, and a worker MCP for each transcript."""

    def __init__(self, name: str, corpus: Path, work: Path, cfg: dict, pane: str, addresses: set[str]) -> None:
        from fakepod import Effects, FakeGui, ReplayPod
        from freeze import ENGAGEMENT_FILE, POC_HASHES, load, seed

        from magi.engagement.loader import load_engagement, load_owner, load_work
        from magi.state import EventStore

        frozen = load(corpus / name)
        self.name, self.cfg = name, cfg
        self.sessions, self.prompts, self.assigned = frozen.sessions, frozen.prompts, frozen.assigned
        self.unassigned: list[str] = []            # the reviewer transcripts whose assignment the corpus does not give
        self.dir = work / name
        self.dir.mkdir(parents=True)
        shutil.copy2(frozen.dir / ENGAGEMENT_FILE, self.dir / ENGAGEMENT_FILE)
        if (frozen.dir / POC_HASHES).is_dir():
            shutil.copytree(frozen.dir / POC_HASHES, self.dir / POC_HASHES)
        eng = load_engagement(self.dir)                  # the rules that read the clock are never part of a replay
        self.eng = eng.model_copy(update={"roe": eng.roe.model_copy(
            update={"rate_limit_rps": None, "window": None, "blackout": []})})
        self.work, self.owner = load_work(self.eng.work), load_owner(self.eng.owner)
        self.store = EventStore(self.dir, create=True)
        self.left_out = seed(self.store, self.eng, frozen)
        self.effects = Effects()
        self.pod = ReplayPod(f"replay-{self.eng.slug}", self.effects, pane=pane, self_addresses=addresses)
        self.gui = FakeGui(self.effects)
        self.mcps: dict[str, Any] = {}

    def mcp(self, transcript: str, role: str, worker: str):
        if transcript in self.mcps:
            return self.mcps[transcript]
        from magi.mcp.budget import ToolBudget
        from magi.mcp.worker import build_worker_mcp, worker_context

        row = self.sessions.get(worker) or {}
        reviews = self.assignment(transcript) if role == "reviewer" else frozenset()

        ctx = worker_context(self.eng, self.work, self.owner, self.cfg, self.store, self.dir, worker_id=worker, role=role,
                             scope_item=row.get("scope_item"), container=self.pod.container_name,
                             skills=None,  # type: ignore[arg-type]  # no skill tool is replayed
                             client=None, reviews=reviews)
        ctx.exec = self.pod
        if ctx.scope is not None:
            ctx.scope.bind_pod(self.pod)
        ctx.gui = self.gui
        ctx.budget = ToolBudget(None, stall_window=0)    # no call cap and no stall verdict: every call reaches its tool
        self.mcps[transcript] = build_worker_mcp(ctx)
        return self.mcps[transcript]

    def assignment(self, transcript: str) -> frozenset[str]:
        """The files of the review a reviewer transcript was assigned, from its session's served record, else from its
        first prompt. A transcript whose files the corpus does not give has none and is named in the report."""
        if (recorded := self.assigned.get(transcript)) is not None:
            files: frozenset[str] | None = frozenset(recorded)
        else:
            prompt = self.prompts.get(transcript)
            files = assigned_files(prompt) if prompt else frozenset()
        if not files:
            self.unassigned.append(transcript)
            why = "two review assignments in its first prompt" if files is None else "no review assignment in the corpus"
            log(f"{self.name}: {transcript}: {why}; its verdict calls replay with none")
        return files or frozenset()

    def prepare(self, tool: str, args: dict) -> None:
        """Make the state the archived run had and the replay never saw made: an edited file holds the text it replaces,
        since the archived edit applied, and a reviewed file exists, empty."""
        if tool == "edit_file" and isinstance(args.get("path"), str) and isinstance(args.get("old"), str):
            old = args["old"]
            held = self.pod.held(args["path"])
            if held is None:
                self.pod.seed(args["path"], old)
            elif held.count(old) == 0 and old:
                self.pod.put(args["path"], held + ("" if not held or held.endswith("\n") else "\n") + old)
        elif tool == "verdict" and isinstance(args.get("file"), str):
            self.pod.seed(args["file"], "")

    def rules(self) -> dict[str, str]:
        return {r["host"]: r["action"] for r in self.store.state.get("scope_rules", [])}

    def close(self) -> None:
        self.store.close()


def text_of(result) -> str:
    from mcp.types import TextContent
    return "".join(b.text for b in result.content if isinstance(b, TextContent))


async def replay_engagement(env: EngagementEnv, calls: list[dict]) -> list[dict]:
    """The records of all calls of one engagement, made in time order across its workers: panes, files and the display
    carry from one worker to the next as on the real pod."""
    from fakepod import sha, unrowed
    from freeze import TRANSCRIPT

    from magi.exec.service import ExecError
    from magi.mcp.registry import TOOLS

    env.pod.know_dirs(recorded_dirs(calls))
    out = []
    served: dict[str, set[str]] = {}          # transcript -> the tools its session's app serves
    ordered = sorted(calls, key=lambda c: (c["ts"] or "", c["transcript"], c["index"]))
    for c in (part for call in ordered for part in parts_of(call)):
        tool = c["tool"].removeprefix("mcp__magi__")
        called = c.get("replayed", tool)                                    # the tool a batch's part is replayed as
        m = TRANSCRIPT.match(c["transcript"])
        role, worker = (m.group(1), f"{m.group(1)}-{m.group(2)}") if m else (c["transcript"].split("-")[0], None)
        rec = {"eng": c["eng"], "transcript": c["transcript"], "index": c["index"], "line": c["line"], "id": c["id"],
               "tool": tool, "role": role, "args": compact(c["args"]),
               "recorded": "none" if "part" in c else recorded_verdict(c["result"]),     # a batch's is not split
               "recorded_head": (c["result"] or "")[:SNIPPET], **({"part": c["part"]} if "part" in c else {})}
        reason = arg_problem(c["args"])
        if reason is None and tool not in REPLAYED:
            reason = SKIP_TOOLS.get(tool) or f"tool {tool} is not in the replay table"
        if reason is None and (worker is None or called not in TOOLS or role not in TOOLS[called].roles):
            reason = f"tool not served to role {role} (mcp/registry.py)"
        mcp = None
        if reason is None:
            assert worker is not None                                         # a call without one is skipped above
            mcp = env.mcp(c["transcript"], role, worker)
            if c["transcript"] not in served:
                served[c["transcript"]] = {t.name for t in await mcp.list_tools()}
            if called not in served[c["transcript"]]:                         # each code root answers by its own rule
                reason = f"tool not served to this {role} session on its row (mcp/registry.py)"
        if reason is not None or mcp is None:
            rec.update(verdict=f"SKIPPED {reason}", result="", result_len=0, result_sha="", effects=[])
            out.append(rec)
            continue
        if "refused" in c:                                                    # its schema refuses it: no part runs
            text = f"REFUSED: {tool} arguments do not fit its schema — {c['refused']}"
            rec.update(verdict="REFUSED", result=text[:SNIPPET], result_len=len(text), result_sha=sha(text), effects=[])
            out.append(rec)
            continue
        args = {k: v for k, v in c["args"].items() if k not in UNREPLAYED.get(called, ())}
        env.prepare(called, args)
        env.pod.found = recorded_verdict(c["result"]) == "ok"
        env.effects.take()
        env.pod.gaps.clear()
        rules0 = env.rules()
        trace = None
        SCOPE_VERDICTS.clear()
        for k in WALKS:
            WALKS[k] = 0
        try:
            text = text_of(await mcp.call_tool(called, copy.deepcopy(args)))
            verdict = verdict_of(text)
        except Exception as e:  # noqa: BLE001 - anything the tools did not turn into a text result
            verdict, text = f"HARNESS-ERROR {type(e).__name__}", f"{type(e).__name__}: {e}"
            trace = traceback.format_exc().splitlines()[-12:]
        if env.pod.gaps:
            verdict, text = "HARNESS-ERROR HarnessGap", "; ".join(env.pod.gaps)
        for host, action in sorted(env.rules().items() - rules0.items()):     # what the call added to the scope rules
            env.effects.add("scope.rule", f"{host} {action}")
        rec.update(verdict=verdict, result=text[:SNIPPET], result_len=len(text), result_sha=sha(text),
                   effects=env.effects.take())
        if WALKS:
            rec["walks"] = dict(WALKS)
        if called in LINES and isinstance(line := args.get(LINES[called]), str):
            named, words = unrowed(line)
            rec["commands"] = {"named": named, "unrowed": words}
            if verdict != "REFUSED" and (missed := unread(called, line)) is not None:
                rec["unread"] = missed
        if verdict == "REFUSED" and SCOPE_VERDICTS and (scope := refused_scope(SCOPE_VERDICTS[-1], text)) is not None:
            rec["scope"] = scope                                              # the token its enforcement refused
        name = args.get("name") if called.startswith("session_") else None
        if isinstance(name, str):
            try:
                ed = env.pod.panes.get(env.pod.session_of(name))
            except ExecError:                                                  # a name no pane carries
                ed = None
            if ed is not None and verdict == "REFUSED" and any(e[0] == "tmux.send" for e in rec["effects"]):
                ed.type("\x03")          # its Enter refused, the typed line is cleared as the refusal tells the worker
            rec["pane"] = None if ed is None else {"line": ed.line, "caret": ed.caret}
        if trace:
            rec["trace"] = trace
        out.append(rec)
    return out


def load_calls(path: Path) -> dict[str, list[dict]]:
    """The calls file by engagement; `index` is a call's position in its transcript."""
    by_eng: dict[str, list[dict]] = {}
    position: dict[tuple[str, str], int] = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        c = json.loads(line)
        key = (c["eng"], c["transcript"])
        c["index"] = position[key] = position.get(key, -1) + 1
        by_eng.setdefault(c["eng"], []).append(c)
    return by_eng


async def run(args, cfg: dict, by_eng: dict[str, list[dict]],
              work: Path) -> tuple[list[dict], list[str], dict[str, dict[str, int]]]:
    """(the records of every engagement, the reviewer transcripts replayed with no assignment, the gate events the
    seeding left out by engagement)."""
    records: list[dict] = []
    unassigned: list[str] = []
    left_out: dict[str, dict[str, int]] = {}
    for name in sorted(by_eng):
        calls = by_eng[name]
        t0 = time.perf_counter()
        env = EngagementEnv(name, args.corpus, work, cfg, args.pane, pod_addresses(calls))
        try:
            records += await replay_engagement(env, calls)
            unassigned += [f"{name}/{t}" for t in env.unassigned]
            if env.left_out:
                left_out[name] = env.left_out
        finally:
            env.close()
        log(f"{name}: {len(calls)} calls in {time.perf_counter() - t0:.1f}s")
    records.sort(key=lambda r: (r["eng"], r["transcript"], r["index"]))
    return records, unassigned, left_out


def parse_args() -> argparse.Namespace:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("code_root", type=Path)
    ap.add_argument("out", type=Path)
    ap.add_argument("--corpus", type=Path, required=True)
    ap.add_argument("--calls", type=Path, required=True)
    ap.add_argument("--config-from", type=Path,
                    help="harness.default.yaml and content/ of this directory (default CODE_ROOT)")
    ap.add_argument("--pane", choices=("line", "rows"), default="line", help="how session_line reads a pane (ReplayPod)")
    ap.add_argument("--label", help="how the report names this code root (default: its path)")
    return ap.parse_args()


def verdict_counts(records: list[dict]) -> dict[str, int]:
    """Calls by verdict; a SKIPPED or HARNESS-ERROR verdict counts under its first word."""
    counts: dict[str, int] = {}
    for r in records:
        v = r["verdict"]
        k = v.split(" ", 1)[0] if v.startswith(("SKIPPED", "HARNESS")) else v
        counts[k] = counts.get(k, 0) + 1
    return counts


def main() -> None:
    args = parse_args()
    if os.environ.get("PYTHONHASHSEED") != "0":                  # set iteration order is part of determinism
        os.environ["PYTHONHASHSEED"] = "0"
        os.execv(sys.executable, [sys.executable, *sys.argv])
    code_root = args.code_root.resolve()
    config_from = (args.config_from or code_root).resolve()
    bootstrap(code_root, config_from)
    guard_network()
    src = code_root / "src"
    before = source_hashes(src)                                  # the code the run imports (hashed again at its end)
    import yaml

    import magi

    if not Path(magi.__file__).resolve().is_relative_to(src):
        sys.exit(f"magi imported from {magi.__file__}, not from {src}")
    watch_scope()
    watch_walks()

    cfg = yaml.safe_load((config_from / "harness.default.yaml").read_text(encoding="utf-8"))
    by_eng = load_calls(args.calls)
    started = time.time()
    work = Path(tempfile.mkdtemp(prefix="replay-"))
    try:
        records, unassigned, left_out = asyncio.run(run(args, cfg, by_eng, work))
    finally:
        shutil.rmtree(work, ignore_errors=True)
    moved = source_hashes(src) != before
    if moved:
        log(f"WARNING: {src} changed while the replay ran; run it again")
    meta = {"label": args.label or str(code_root), "code_root": str(code_root), "magi": magi.__file__, "pane": args.pane,
            "python": sys.version.split()[0], "sources": before, "moved": moved, "unassigned": unassigned,
            "left_out": left_out}
    with args.out.open("w", encoding="utf-8") as f:
        f.write(json.dumps({"meta": meta}) + "\n")
        for r in records:
            f.write(json.dumps(r, ensure_ascii=False) + "\n")
    log(f"{len(records)} calls -> {args.out}: {verdict_counts(records)}  ({time.time() - started:.1f}s)")


if __name__ == "__main__":
    main()
