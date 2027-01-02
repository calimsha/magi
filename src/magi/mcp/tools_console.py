"""The console's read-only lookups, served to the planner's session: the engagement's ledger, its coordinator log and
the files under its directory. Nothing here reaches the pod, writes a file or records an event.

A file is reached only through `confined`: a path relative to the engagement directory, with no symlink on the way and
nothing under the secret stores (`SECRET_STORES`) or the stores of raw output (`RAW_STORES`). A read of `brief.md`
returns it with every provided secret as its reference and never the raw file. Any other file is read as it stands, a secret it holds
included."""
from __future__ import annotations

import json
import os
import stat
from datetime import UTC, datetime
from pathlib import Path, PurePosixPath
from typing import Annotated, Any

from pydantic import Field

from magi.engagement.intake import current_brief
from magi.engagement.layout import ARTIFACTS_DIR, BRIEF_FILE, GATEWAY_DIR, LOG_FILE, log_lines_backwards
from magi.engagement.loader import facet_places
from magi.exec.service import ExecError, FileSlice
from magi.state.views import viewed
from magi.state.views.planner import SectionName

from .refusal import ToolRefused
from .registry import Bodies

SECRET_STORES = ("creds", "vpn")
RAW_STORES = {ARTIFACTS_DIR: f"{ARTIFACTS_DIR}/ holds bulk tool output kept whole, which only a handler's or scout's artifact_query "
                             "reads (ADR-0033); the ledger holds what the rules selected of it",
              GATEWAY_DIR: f"{GATEWAY_DIR}/ holds what the pod sent and was answered, which only a worker's web_history reads"}
LOG_TAIL_BYTES = 1 << 20           # how far back coordinator_log reads (both generations)
LOG_KINDS = ("log", "status", "error", "text", "tool_call")
MAX_LIST = 400                     # entries a listing names
_EVENT_KEYS = ("seq", "ts", "kind", "actor", "scope_item")
Section = Annotated[SectionName | None, Field(description=(
    "with lens planner-chain or planner-brief: the one section printed, whole, a page at a time"))]
Offset = Annotated[int, Field(ge=0, description=(
    "the section's row the page starts at (0: its first), as the call a page or a count of a cut row ends with names it"))]


def _parts(rel: str) -> list[str]:
    """The components of `rel`, empty and `.` ones dropped, separators normalised."""
    return [x for x in PurePosixPath(str(rel or "").strip().replace("\\", "/")).parts if x not in ("", ".")]


def confined(eng_dir: Path, rel: str) -> Path:
    """`rel` as the lexical path below the resolved engagement directory. ToolRefused for a path that is not read here
    (module docstring), ExecError when it does not exist."""
    base = Path(eng_dir).resolve()
    raw = str(rel or "").strip().replace("\\", "/")
    if PurePosixPath(raw).is_absolute():
        raise ToolRefused(f"{rel}: name a path relative to the engagement directory (e.g. findings/F1.md)")
    parts = _parts(rel)
    if ".." in parts:
        raise ToolRefused(f"{rel}: `..` leaves the engagement directory")
    if parts and parts[0] in SECRET_STORES:
        raise ToolRefused(f"{rel}: {parts[0]}/ holds the operator's provided secrets, which no model reads (the ledger "
                          "names them by reference)")
    if parts and (raw_store := RAW_STORES.get(parts[0])):
        raise ToolRefused(f"{rel}: {raw_store}")
    path = base
    for x in parts:
        path = path / x
        try:
            st = os.lstat(path)
        except OSError:
            raise ExecError(f"{rel}: no such file or directory under the engagement directory") from None
        if stat.S_ISLNK(st.st_mode):
            raise ToolRefused(f"{rel}: {path.relative_to(base)} is a symlink: files are read under the engagement "
                              "directory only, never through a link")
    return path


def _open(path: Path, *, directory: bool) -> int:
    """`path` opened without following a link or blocking on a pipe. ExecError when it is no regular file (or
    directory), ToolRefused when what was opened lies elsewhere: a component was swapped after `confined` looked."""
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | (os.O_DIRECTORY if directory else 0)
    try:
        fd = os.open(path, flags)
    except OSError as e:
        raise ExecError(f"cannot open {path.name}: {e.strerror or e}") from None
    try:
        mode = os.fstat(fd).st_mode
        if not (stat.S_ISDIR(mode) if directory else stat.S_ISREG(mode)):
            raise ExecError(f"{path.name}: not a {'directory' if directory else 'regular file'}")
        try:
            real = os.readlink(f"/proc/self/fd/{fd}")
        except OSError:
            real = str(path)                            # no /proc: the component walk stands alone
        if real != str(path):
            raise ToolRefused(f"{path.name}: changed while it was opened (now {real}): not read")
    except BaseException:
        os.close(fd)
        raise
    return fd


def read_text(eng_dir: Path, rel: str, offset: int = 1, limit: int = 200) -> FileSlice:
    """Lines [offset, offset+limit) of a text file under the engagement directory. `brief.md` is `intake.current_brief`,
    every provided secret as its reference."""
    first, n = max(1, int(offset)), max(1, int(limit))
    if _parts(rel) == [BRIEF_FILE]:
        lines = current_brief(eng_dir).splitlines(keepends=True)
        return FileSlice("".join(lines[first - 1:first - 1 + n]), len(lines))
    path = confined(eng_dir, rel)
    with os.fdopen(_open(path, directory=False), "rb") as fh:
        if b"\0" in fh.read(8192):
            raise ExecError(f"{rel}: a binary file")
        fh.seek(0)
        lines: list[str] = []
        total = 0
        for total, raw in enumerate(fh, 1):
            if first <= total < first + n:
                lines.append(raw.decode("utf-8", "replace"))
    return FileSlice("".join(lines), total)


def listing(eng_dir: Path, rel: str) -> str:
    """One line per entry of a directory under the engagement directory. A link is marked and not followed, and a store
    that is not read here is named as such."""
    path = confined(eng_dir, rel)
    top = path == Path(eng_dir).resolve()
    fd = _open(path, directory=True)
    out = []
    try:
        entries = sorted(os.scandir(fd), key=lambda e: e.name)
        for e in entries[:MAX_LIST]:
            if e.is_symlink():
                out.append(f"{e.name} (a symlink: not followed)")
            elif e.is_dir(follow_symlinks=False):
                out.append(f"{e.name}/" + (" (provided secrets: not readable)" if top and e.name in SECRET_STORES else
                                           " (bulk tool output: not readable here)" if top and e.name in RAW_STORES
                                           else ""))
            else:
                out.append(f"{e.name}  {e.stat(follow_symlinks=False).st_size} bytes")
    finally:
        os.close(fd)
    if len(entries) > MAX_LIST:
        out.append(f"[{len(entries) - MAX_LIST} more entries]")
    return "\n".join(out) or "(empty directory)"


def log_tail(eng_dir: Path, n: int = 80, worker: str | None = None) -> list[str]:
    """The newest `n` coordinator.log records of LOG_KINDS (one worker's with `worker`), oldest first, looked for in the
    last LOG_TAIL_BYTES of both generations. A tool call's input is cut to 160 characters, any other text whole."""
    out: list[str] = []
    for ln in log_lines_backwards(Path(eng_dir) / LOG_FILE, LOG_TAIL_BYTES):
        try:
            d = json.loads(ln)
        except json.JSONDecodeError:
            continue
        kind = d.get("kind") if isinstance(d, dict) else None
        who = (d.get("worker") or "coordinator") if isinstance(d, dict) else ""
        if kind not in LOG_KINDS or (worker and who != worker):
            continue
        txt = str(d.get("text") or "")
        if kind == "tool_call":
            txt = f"⚙ {txt} {str(d.get('input') or '')[:160]}"
        out.append(f"{d.get('ts', '')} [{who}] {kind}: {txt}")
        if len(out) >= n:
            break
    return out[::-1]


def _event_line(e: dict[str, Any]) -> str:
    payload = {k: v for k, v in e.items() if k not in _EVENT_KEYS and v is not None}
    return (f"#{e.get('seq')} {e.get('ts')} {e.get('kind')} {e.get('actor')} {e.get('scope_item') or '-'}: "
            f"{json.dumps(payload, ensure_ascii=False, default=str)[:400]}")


def _engagement(ctx) -> Path:
    if ctx.eng_dir is None:
        raise ToolRefused("no engagement directory in this session")
    return ctx.eng_dir


class ConsoleTools(Bodies):
    def ledger_view(self, lens: str = "brief", target: str | None = None, section: Section = None,
                    offset: Offset = 0) -> str:
        """The ledger through one lens: brief (coverage, handlers, gates, findings, credentials, cleanup), next (what
        the coordinator does next), chain (the attack chain and target ranking), spawn-brief with `target` (one
        target's whole record: facets, attempts, gates, findings, dead ends, credentials, last hand-backs), surfaces
        with `target` a repository row (its room, its audit surfaces, the sink surfaces its scout's landing proposed and
        its business modules by surface slug with their counts, the lead classes and the preconditions no surface
        holds, each under the slug its surface takes), directory (each domain's objects with their flags and
        membership counts, each host's shares with each identity's access), access (each account's login answers by
        host, and the hosts it was not tried on), debrief, rehydrate, seed-summary, raw (the snapshot as JSON), or
        planner-chain and planner-brief (chain and brief in the planner's wording). The
        planner-chain lens lists the first rows of its sections footholds (what the run holds on each host, at which
        level and by which accounts, and what it lost and why), reach, environment, inventory (what awaits a
        promotion, the first to promote first), readings (what the scouts read of a list or a range) and findings (the
        leads after them), and each of them but environment ends with a count of the rows left that names the call reading on from there. With `section`,
        planner-chain or planner-brief prints that section alone, uncut, one page from row `offset`, ending with the
        call that reads the next page, or with the section's end."""
        store = self.ctx.store
        return viewed(store, lens, target, section, offset, places=facet_places(store), now=datetime.now(UTC))

    def ledger_events(self, target: str | None = None, kind: str | None = None, limit: int = 40) -> str:
        """The newest ledger events, oldest first, one line each (seq, time, kind, actor, target, payload): `kind`
        (an event kind: handler.return, gate.decide, finding.add, steer, hop, …) and `target` narrow them."""
        evs = self.ctx.store.log.newest((kind,) if kind else None, limit=max(1, min(int(limit), 200)),
                                        scope_item=target or None)
        return "\n".join(_event_line(e) for e in reversed(evs)) or "no event matches"

    def coordinator_log(self, lines: int = 80, worker: str | None = None) -> str:
        """The newest coordinator.log records, oldest first: log, status, error, text and tool-call lines of the
        coordinator and every worker (`worker`: one worker's, e.g. handler:10.0.0.5)."""
        return "\n".join(log_tail(_engagement(self.ctx), max(1, min(int(lines), 400)), worker)) or "no log line matches"

    def read_engagement_file(self, path: str, offset: int = 1, limit: int = 200, max_chars: int | None = None) -> str:
        """Read lines [offset, offset+limit) of a text file under the engagement directory (`path` relative to it:
        findings/F1.md, analysis.md, transcripts/<file>.jsonl, evidence/…), paged by whole lines to the budget; a
        result with lines past the slice ends with a marker naming the next offset (`max_chars`: raise the budget,
        capped)."""
        return read_text(_engagement(self.ctx), path, offset, limit)

    def list_engagement_files(self, path: str = "") -> str:
        """The entries of a directory under the engagement directory (`path` relative to it; empty: the engagement
        directory itself)."""
        return listing(_engagement(self.ctx), path)
