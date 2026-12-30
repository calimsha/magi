"""Tool-result shaping: what a worker reads of an over-long result, and the markers around what the harness adds to one.
Pure functions of the text and its budget. docs/architecture/worker-tools.md (The reply) tells what a result holds.

A cut text ends or breaks at a marker that says how to get at the rest. The markers of a steer and of review feedback
stand only where the harness put them: a text of any other origin reads with them in round brackets (`unmarked`).
`EVICTED` and `SKILL` are what stands for text the eviction took out of a session's context
(`runtime/context_budget.py`)."""
from __future__ import annotations

import posixpath
import re
from typing import Any, overload

from magi.exec.service import JOBS_DIR, Clip, FileSlice

from .refusal import ERROR, REFUSED
from .registry import Reread, Tool

# What a job result starts with (`place.head`, `tools_exec.job_head`): group 1 is where its files lie when it ran apart,
# group 2 the job id. The pi extension reads the pattern as JavaScript, so it uses only what both languages share.
JOB_HEAD = r"^(?:ran apart[^\n]*; output: (taken/)[^\n]*\n)?\[job (\S+)[^\n]*"
# The marker and the end line of each block the harness puts before a result: the operator's steers
# (`worker._steer_block`), the planner's, and a reviewer's verdicts on the row's work (rules/core.md §10).
STEER = "[operator steer] "
STEER_END = "[end of operator steer]"
PLANNER_STEER = "[planner steer] "
PLANNER_STEER_END = "[end of planner steer]"
FEEDBACK = "[review feedback] "
FEEDBACK_END = "[end of review feedback]"
# What opens a result that is the harness's own word to the worker, which no later call brings back: a steer, a
# review's feedback, a refusal, a failure. Such a result is never evicted.
HELD = (STEER, PLANNER_STEER, FEEDBACK, REFUSED, ERROR)

# Any marker or end line, anywhere, in any letter case and spacing, a line break included.
MARKER = re.compile(r"\[\s*(?:end\s+of\s+)?(?:(?:operator|planner)\s+steer|review\s+feedback)\s*\]", re.IGNORECASE)


def unmarked(text: str) -> str:
    """`text` with each marker and end line it holds (`MARKER`) in round brackets, its length kept, so that it can
    neither open nor close a block of the harness."""
    return MARKER.sub(lambda m: f"({m.group(0)[1:-1]})", text)


def planner_block(text: str) -> str:
    """The planner's steers, `text`, as a block a running session reads."""
    return f"{PLANNER_STEER}{unmarked(text.strip())}\n{PLANNER_STEER_END}"


def feedback_block(text: str) -> str:
    """A reviewer's verdicts on the row's work, `text`, as a block its running session reads."""
    return f"{FEEDBACK}{unmarked(text.strip())}\n{FEEDBACK_END}"


def _part(text: str, head: str, end_line: str) -> tuple[str, str]:
    """(the block `text` opens with at `head`, up to its `end_line`, "" when it opens with none; the rest of `text`).
    No text of a block holds an end line, so the block ends at the first."""
    end = text.find("\n" + end_line) if text.startswith(head) else -1
    if end < 0:
        return "", text
    cut = end + 1 + len(end_line)
    return text[:cut], text[cut:].lstrip("\n")


def planner_part(text: str) -> tuple[str, str]:
    """(the planner's block `text` opens with, "" when it opens with none; the rest of `text`)."""
    return _part(text, PLANNER_STEER, PLANNER_STEER_END)


def feedback_part(text: str) -> tuple[str, str]:
    """(the review feedback's block `text` opens with, "" when it opens with none; the rest of `text`)."""
    return _part(text, FEEDBACK, FEEDBACK_END)


_ANSI = re.compile(r"\x1b(?:\[[0-?]*[ -/]*[@-~]|\][^\x07\x1b]*(?:\x07|\x1b\\)|[@-Z\\-_])")


def strip_ansi(text: str) -> str:
    """Remove ANSI escape sequences (CSI/OSC/other) from tool output; the raw bytes stay in the job file."""
    return _ANSI.sub("", text)


@overload
def with_note(result: str, note: str) -> str: ...
@overload
def with_note(result: list[Any], note: str) -> list[Any]: ...
@overload
def with_note(result: Any, note: str) -> Any: ...
def with_note(result: Any, note: str) -> Any:
    """`note` appended to a tool result: a last line of a text result, a trailing text item otherwise."""
    if not note:
        return result
    if isinstance(result, str):
        return result + ("" if result.endswith("\n") else "\n") + note
    return [*result, note] if isinstance(result, list) else [result, note]


DEFAULT_HINT = "read a narrower slice"

_JOB_OUT = posixpath.dirname(JOBS_DIR) + "/{at}" + posixpath.basename(JOBS_DIR) + "/{job}.out"       # where a job's whole output is
_JOB_HINT = ("the full output is in " + _JOB_OUT + " — read slices with read_file(path, offset, limit), its last lines "
             "with job_tail(job_id, lines), or grep (narrowing, e.g. grep -n \"Caused by\\|Error\\|Exception\", is the "
             "cheap path)")

# What stands for a result the eviction took out of a session's context, by how it is read again (`registry.Reread`).
# The pi extension fills the braces: `{at}` is where the job's files lie, `{chars}` the length of the text replaced.
EVICTED: dict[Reread, str] = {
    "job": "{head} [output no longer in context ({chars} chars): read it from " + _JOB_OUT + " with "
           "read_file(path, offset, limit) or job_tail(job_id, lines)]",
    "call": "[result no longer in context ({chars} chars): call {tool} again with the same arguments to read it]",
}

# How the eviction (docker/runner-pi/evict.ts) finds a block of `skill_attachment` and what it puts in its place. `open`
# is JavaScript's (flags `gm`): group 1 the body's length, which bounds the block, not its text; group 2 the call.
_SKILL_CALL = r"skill_(?:load\('[^'\n]+'\)|ref\('[^'\n]+', '[^'\n]+'\))"
SKILL_CLOSE = "\n[end of skill material]"
UNAVAILABLE = "[harness] Skill attachment unavailable: "     # what opens the line in place of material that does not read
SKILL = {
    "open": r"^\[skill material (\d+) chars: (" + _SKILL_CALL + r")\]\n",
    "close": SKILL_CLOSE,
    "line": "[skill material no longer in context ({chars} chars): call {call} again to read it]",
}


def skill_attachment(call: str, text: str) -> str:
    """Skill material `text` as a block the eviction can replace by the tool call `call` that opens it (`SKILL`). The
    length in its opening line is in UTF-16 code units, JavaScript's `length`."""
    if not re.fullmatch(_SKILL_CALL, call):
        raise ValueError(f"not a skill call: {call!r}")
    body = unmarked(text)
    size = len(body.encode("utf-16-le", "surrogatepass")) // 2
    return f"[skill material {size} chars: {call}]\n{body}{SKILL_CLOSE}"


def clip_result(text: str, limit: int, hint: str = DEFAULT_HINT) -> str:
    """The head (about 2/3) and the tail of an over-long result, with a marker between them that says how much was
    dropped and how to get at it (`service.Clip`)."""
    return Clip(limit, limit * 2 // 3).text(text, hint)


PAGE_HINT = "or grep the file"


def _continue_marker(start: int, end: int, total: int, ask: str, hint: str = PAGE_HINT) -> str:
    """The line that says which lines these are and where the next page starts. `hint`: another way to read less."""
    return f"[lines {start}-{end} of {total}; continue with offset={end + 1}; {hint}{ask}]\n"


def page_result(text: str, offset: int, limit: int, ask: str = "", *, total_lines: int | None = None,
                hint: str = PAGE_HINT) -> str:
    """Whole lines of `text`, a slice from line `offset`, up to the budget; a line longer than the budget is cut. A
    marker follows whenever the file has more lines (`total_lines`), also where the slice, not the budget, ended it."""
    if limit <= 0:
        return text
    lines = text.splitlines(keepends=True)
    total = total_lines if total_lines is not None else offset + len(lines) - 1
    out: list[str] = []
    used = 0
    for i, ln in enumerate(lines):
        if used + len(ln) > limit and out:
            return "".join(out) + _continue_marker(offset, offset + len(out) - 1, total, ask, hint)
        if len(ln) > limit:
            extra = f"\n[line {offset + i} is {len(ln.rstrip())} chars (minified?): reformat it first (e.g. jq for " \
                    f"JSON, tidy for HTML, npx prettier into a new file), or grep -o with a bounded context{ask}]\n"
            return "".join(out) + ln[:limit - used] + extra
        out.append(ln)
        used += len(ln)
    end = offset + len(out) - 1
    if not out or end >= total:
        return text
    return text + ("" if text.endswith("\n") else "\n") + _continue_marker(offset, end, total, ask, hint)


def matches_result(text: str, limit: int, ask: str = "") -> str:
    """Whole matches up to the budget, then a marker with the number left out. A match longer than the budget is cut."""
    if limit <= 0 or len(text) <= limit:
        return text
    out: list[str] = []
    used = 0
    total = len(text.splitlines())
    for ln in text.splitlines(keepends=True):
        if used + len(ln) > limit and out:
            return "".join(out) + f"[{total - len(out)} more matches; narrow the pattern/path or raise max_lines{ask}]\n"
        if len(ln) > limit:
            return "".join(out) + ln[:limit - used] + f"\n[match truncated: narrow the pattern (-o) or the context{ask}]\n"
        out.append(ln)
        used += len(ln)
    return "".join(out)


# where a job's whole output is when the result's first line says so (`place.head`)
_NAMED_OUT = re.compile(r"[^\n]*; output: (taken/jobs/\S+)\.out\n")


def _job_hint(text: str) -> str:
    if named := _NAMED_OUT.match(text):
        return _JOB_HINT.replace(_JOB_OUT, f"{named[1]}.out")
    m = re.match(JOB_HEAD, text)
    return _JOB_HINT.format(at="", job=m.group(2) if m else "<id>")


_JOB_RUN = re.compile(r"^\[job \S+ (\S+(?: exit=-?\d+)?)(?: \d+(?:\.\d+)?s)?\]")


def same_run(text: str) -> str:
    """`text` without what tells two runs of one command apart in a job head (`tools_exec.job_head`): the job's id and
    its seconds. The status and the exit code stay."""
    return _JOB_RUN.sub(r"[job \1]", text, count=1)


def shape(tool: Tool, text: str, budget: int, ask: str, offset: int) -> str:
    """`tool`'s string result held to `budget` characters as its declared shaping says (`registry.Shaping`). `ask`, the
    way to ask for more, ends each marker."""
    match tool.shaping:
        case "whole":
            return text
        case "page":
            total = text.total_lines if isinstance(text, FileSlice) else None
            return page_result(text, offset, budget, ask, total_lines=total, hint=tool.hint or PAGE_HINT)
        case "matches":
            return matches_result(text, budget, ask)
        case "job_output":
            text = strip_ansi(text)           # the raw bytes stay in the job file
            return clip_result(text, budget, _job_hint(text) + ask)
        case "output":
            text = strip_ansi(text)
    return clip_result(text, budget, (tool.hint or DEFAULT_HINT) + ask)
