"""Where a worker's line runs: the pod, or its side container when the line names a path under the taken tree
(docs/architecture/pods.md, "The side container"). A line stays in the pod only where the rows of its commands prove that
each such path is only written or only copied from; a doubt runs apart. A job and a terminal are where they were started,
which the index of the engagement's calls holds.

What a line does not spell is not seen, such as a path in a variable set before it or in a file that a program reads."""
from __future__ import annotations

import posixpath
import re
from typing import TYPE_CHECKING

from magi.exec import service as S
from magi.exec import side as SD
from magi.exec.dockerapi import DOCKER_FAILURES
from magi.exec.extract.files import copied_sources, each_write
from magi.exec.extract.specs import rows
from magi.exec.extract.walk import Line, mention_tool, walk
from magi.exec.service import ExecError, ExecResult, ExecService

from .refusal import ToolRefused

if TYPE_CHECKING:
    from .calltext import CallText
    from .worker import WorkerContext

RAN = "ran apart (no network, no credentials)"
APART_TERMINAL = "it runs apart (no network, no credentials): only what lies under taken/ is there"
NO_DOWNLOAD = "[nothing downloads there: a download is a line of its own that only writes under taken/, rules/core.md §3]"
# `taken` as a whole component of a path, with the part of the path before it
_SPELLED = re.compile(r"(?:(?P<before>(?<![\w.$/~+%{}*?-])[\w.$/~+%{}*?-]*?/)|(?<![\w.$/~+%*?-]))"
                      r"taken(?:(?P<below>/)|(?![\w.$+%-]))")
_CLIMBS = re.compile(r"(?:(?:\.\.?/+)*|(?:.*/)?workspace/+(?:\./+)*)taken(?:/|$)")
_MAKES = frozenset({"mkdir"})      # it only writes its path, which its row does not say
_INSTALLERS = frozenset(n for r in rows() if any(v.under("installer") for v in r.variants) for n in r.names)
_FAN_OUT = frozenset(n for r in rows() if any(v.under("fan-out") for v in (r, *r.variants)) for n in r.names)
_MOVES = re.compile(r"(?:^|[\s;&|('\"`])(?:cd|chdir|pushd)\s")


def _under(before: str, at: str | None, moves: bool) -> bool:
    """Whether `<before>taken` may be the tree or lie in it, for a line that starts in `at` (None: nothing says) and, where
    `moves`, changes directory."""
    if "$" in before:
        return True
    path = re.sub("^/+", "/", before.lstrip("{") + "taken")
    if (path.startswith("/") or at is not None) \
            and f"{posixpath.normpath(posixpath.join(at or '/', path))}/".startswith(SD.TAKEN + "/"):
        return True
    return not path.startswith("/") and (moves or at is None) and _CLIMBS.match(path) is not None


def _spelled(text: str, at: str | None, moves: bool) -> int:
    """How many paths at or under the tree `text` spells. A bare `taken` with no slash is not counted: it is also a word."""
    return sum(1 for m in _SPELLED.finditer(text)
               if (m["before"] or m["below"]) and not (text[m.start() - 1:m.start()] == ":" and re.match("//[^/]", m[0]))
               and _under(m["before"] or "", at, moves))


def names_taken(line: Line, at: str | None) -> bool:
    """Whether `line`, which starts in directory `at` (None: nothing says), names a path under the taken tree for anything
    but to write it or to copy from it."""
    if "taken" not in re.sub(r"['\"\\]", "", text := line.text):
        return False
    moves = _MOVES.search(text) is not None
    commands = [c for held in line.texts if held.read is not None for c in held.read.commands]
    moved = [*(each_write(line) or ()), *(copied_sources(line) or ()),
             *(w for c in commands if c.name in _MAKES for w in c.argv[c.word + 1:])]
    proven = sum(_spelled(p, at, moves) for p in moved)
    bare = sum(w == "taken" for c in commands if c.name in _FAN_OUT or not mention_tool(c) for w in c.argv) if _under("", at, moves) else 0
    return bare > moved.count("taken") or max(_spelled(text, at, moves), sum(_spelled(w, at, moves) for c in commands for w in c.argv)) > proven


def _aside(ctx: WorkerContext) -> ExecService:
    """The side container's service. A line is refused where the container is not seen to be apart at this moment."""
    side = ctx.aside
    assert side is not None
    try:
        said = SD.state(side.client, ctx.slug)
    except DOCKER_FAILURES as e:
        raise ExecError(f"the side container could not be asked for: {str(e)[:200]}") from None
    if said != SD.APART:
        raise ToolRefused(f"{said}: a line that names taken/ runs there or nowhere. Read the tree with read_file and grep, and go on "
                          "with what needs none of its code; the operator mends it with `magi pod up`")
    return side


def _check_installers(ctx: WorkerContext, line: Line) -> None:
    """Refuse a line of the pod that has a package manager fetch from a host in scope, since that runs the target's package.
    A name in a variable set before the line is not read."""
    if ctx.aside is None or ctx.scope is None or not any(n in line.text for n in _INSTALLERS):
        return
    for i in (walk(line.text) if line.before else line).invocations():
        if i.classed("installer"):
            ips, hosts = ctx.scope.destinations(" ".join(w.text for w in i.command.words))
            if source := next((h for h in (*(tok for tok, _net in ips), *hosts) if ctx.scope.entry_for(h) is not None), None):
                raise ToolRefused(
                    f"{i.invocation.name} would run a package of {source}, a target, in the pod. Take two steps: download the archive, "
                    "curl --create-dirs -o taken/<host>/<archive> <its URL>, then install that file, which runs apart from the pod "
                    "(rules/core.md §3)")


def of_line(ctx: WorkerContext, line: Line, cwd: str) -> ExecService:
    """Where `line`, given with the directory `cwd`, runs. An empty line stands for a terminal opened there."""
    at = posixpath.normpath(posixpath.join(SD.WORKSPACE, cwd))
    if ctx.aside is None or not (f"{at}/".startswith(SD.TAKEN + "/") or names_taken(line, at)):
        _check_installers(ctx, line)
        return ctx.exec
    return _aside(ctx)


def of_job(ctx: WorkerContext, jid: str) -> ExecService:
    if ctx.aside is not None and ctx.store.runs.first_id("job_start", SD.as_pod_names(f"{S.JOBS_DIR}/{jid}")) is not None:
        return ctx.aside
    return ctx.exec


def of_terminal(ctx: WorkerContext, name: str) -> ExecService:
    log = f"{S.SESSION_LOG_DIR}/session-{name}.log"
    if ctx.aside is not None and ctx.store.runs.last_opened(log, apart := SD.as_pod_names(log)) == apart:
        return ctx.aside
    return ctx.exec


def check_typed(ctx: WorkerContext, text: CallText) -> None:
    """Refuse a typed line that has no place in the pod, since its terminal cannot move. One that another machine's shell
    reads passes."""
    if ctx.aside is None or text.shell.ex is ctx.aside:
        return
    try:
        _check_installers(ctx, text.whole)
        if names_taken(text.whole, None):
            raise ToolRefused("a line that names taken/ runs apart from the pod, and this terminal is the pod's: open one there, "
                              "session_open(name, cwd=\"taken/<host>\"), or give the line to exec")
    except ToolRefused:
        if not text.shell.elsewhere():                 # a question to the pod: asked only of a line that would be refused
            raise


def head(ctx: WorkerContext, ex: ExecService, jid: str) -> str:
    """The first line of the result of a job that ran apart, which says so; "" for one of the pod."""
    return f"{RAN}; output: taken/jobs/{jid}.out\n" if ctx.aside is not None and ex is ctx.aside else ""


def text(ctx: WorkerContext, ex: ExecService, r: ExecResult) -> str:
    """The output of `r`, which names the files of a job that ran apart by the paths the pod reads them at."""
    if not head(ctx, ex, r.job_id):
        return r.text()
    failed = f"\n{NO_DOWNLOAD}" if r.exit_code else ""
    return r.text().replace(f"{S.JOBS_DIR}/{r.job_id}", SD.as_pod_names(f"{S.JOBS_DIR}/{r.job_id}")) + failed
