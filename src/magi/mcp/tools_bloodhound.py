"""The BloodHound tools: `bloodhound_load` starts the pod's BloodHound CE instance and uploads a collection to it,
`bloodhound_query` reads it with Cypher (docs/architecture/worker-tools.md, Artifacts).

Both run one fixed program in the pod (`exec/programs/runs_bloodhound.py`), which speaks to the instance on 127.0.0.1 alone. A query
reaches it on standard input, never on a command line. It is checked before the pod is called (`refused_clause`), and
the instance is started with Cypher updates off as well.

Neither tool records an event, and the harness reads nothing of the instance on its own: a result goes to its session
alone, as CE gave it, a password an administrator left in a description included."""
from __future__ import annotations

import posixpath
import re
import time
from pathlib import Path

from magi.exec.programs import runs_bloodhound as P
from magi.exec.service import PY_RUN
from magi.ingest.artifacts import ENTRY_CHARS
from magi.ingest.artifacts import PAGE_SIZE as PAGE

from .refusal import ToolRefused
from .registry import Bodies

WORK = P.ROOT + "/work/magi"       # the instance's work directory in the pod: its state, configurations and logs
LOCK = "bloodhound-ce"             # the pod lock a start is taken under
CYPHER_MAX = 4000                  # the characters of a query
POLL_S = 3.0                       # seconds between two polls of a starting instance
BUSY_WAIT_MAX = 10.0               # seconds a call waits, once, on CE's API rate limit
STOP_STEP_S = 0.25                 # seconds between two checks of the call's stop while it waits on that limit
REFUSAL_SHOWN = 300                # the characters of CE's refusal a result shows
CLIENT = Path(P.__file__).read_text(encoding="utf-8")
UPLOADED = (".zip", ".json")

# What a query may not hold, outside its strings and comments: a procedure call, a CSV load, an updating or
# administration clause. A name after `.` or `:` (a property, a label) is not a clause.
_INERT = re.compile(r"'(?:[^'\\]|\\.)*'|\"(?:[^\"\\]|\\.)*\"|`[^`]*`|//[^\n]*|/\*.*?\*/", re.DOTALL)
_CLAUSE = re.compile(r"(?<![\w.$:])(CALL|LOAD\s+CSV|CREATE|MERGE|SET|DELETE|DETACH|REMOVE|FOREACH|DROP|ALTER|GRANT|"
                     r"DENY|REVOKE)(?!\w)", re.IGNORECASE)

_SAID = {
    P.NO_INSTANCE: f"this pod's image ships no BloodHound CE ({P.BINARY})",
    P.LOGIN: "the pod's BloodHound CE instance refused the tools' login: call bloodhound_load, which restarts it "
             "when it is down",
    P.DOWN: "no BloodHound CE instance answers in this pod: bloodhound_load starts it",
    P.TOO_LARGE: f"the answer is larger than {P.RESULT_MAX // (1024 * 1024)} MiB: narrow the query",
    P.BUSY: "BloodHound CE's API rate limit refused the call: call again in a few seconds",
    127: "the pod has no python3 to run the BloodHound client",
}


def refused_clause(cypher: str) -> str | None:
    """The clause that refuses `cypher` (`_CLAUSE`), upper-cased; None when it holds none outside its strings and
    comments."""
    m = _CLAUSE.search(_INERT.sub(" ", cypher))
    return None if m is None else " ".join(m.group(1).upper().split())


def upload_path(path: str) -> str:
    """`path` as a workspace-relative collection file; ToolRefused when it is absolute, climbs or is no .zip or .json."""
    p = path.strip()
    if not p or p.startswith("/") or ".." in p.split("/") or not p.lower().endswith(UPLOADED):
        raise ToolRefused(f"path {path!r}: a workspace-relative .zip or .json file, without `..`")
    return posixpath.normpath(p)


class BloodHoundTools(Bodies):
    def bloodhound_load(self, path: str = "") -> str:
        """Start this pod's BloodHound CE instance when it is down and report it: up or starting, the latest 10 upload
        jobs with their status, the object count of each kind. With `path` (a workspace-relative .zip or .json
        collection in CE's format, without `..`) it also uploads that file to the instance and names the upload job;
        CE then ingests it, and a later call with no `path` says when it is complete. The instance serves every
        session of the pod and lives as long as the pod; Neo4j takes about a minute to start, and a call that finds
        it still starting says to call again. Nothing is recorded: read the graph with bloodhound_query."""
        target = upload_path(path) if path.strip() else None
        with self.ex.pod_lock(LOCK):
            state = self._run("up").strip()
        if state != "up" and not self._came_up():
            return ("BloodHound CE is starting in the pod (Neo4j takes about a minute): call bloodhound_load again"
                    + (f"; {target} is not uploaded yet" if target else ""))
        said = [self._run("load", posixpath.join(self.ex.workspace, target))] if target else []
        return "\n".join([*said, self._run("status")]).strip()

    def bloodhound_query(self, cypher: str, page: int = 1) -> str:
        """Run one read-only Cypher query (at most 4000 characters) on this pod's BloodHound CE instance
        (bloodhound_load starts it and loads a collection). The result is one line per node (`<kind> <name>
        <objectid>`, `[tier0]` when CE marks it), per edge (`<source> -[<kind>]-> <target>`) and per literal, 50 a
        page under the total (`page` 2 is the next 50), nodes then edges sorted. A query holding CALL, LOAD CSV or an
        updating clause (CREATE, MERGE, SET, DELETE, REMOVE, ...) is refused before it is sent, an answer past 16 MiB
        is refused (narrow the query), and CE's own refusal is returned as the tool's. Nothing is recorded: after
        recording a credential, query that account's groups, its outbound control edges and its shortest paths to
        tier zero, and record what opens work with your record tools."""
        text = cypher.strip()
        if not text:
            raise ToolRefused("cypher is empty")
        if len(text) > CYPHER_MAX:
            raise ToolRefused(f"the query has {len(text)} characters; bloodhound_query takes {CYPHER_MAX}")
        if (clause := refused_clause(text)) is not None:
            raise ToolRefused(f"the query holds {clause}: bloodhound_query reads the graph and never calls a "
                              "procedure, loads a file or changes the graph")
        if page < 1:
            raise ToolRefused("page starts at 1")
        offset = (page - 1) * PAGE
        head, _, rows = self._run("query", str(offset), str(PAGE), str(ENTRY_CHARS),
                                  stdin=text.encode()).partition("\n")
        total = int(m.group(1)) if (m := re.fullmatch(r"rows (\d+)", head.strip())) else None
        if total is None:
            raise ToolRefused("the pod's BloodHound client answered in no shape the tool reads")
        lines = rows.splitlines()
        if not total:
            return "no match"
        if not lines:
            return f"page {page} is past the last: {total} row(s), {PAGE} a page"
        last = offset + len(lines)
        return "\n".join([f"rows {offset + 1}-{last} of {total}"
                          + (f" (more: page {page + 1})" if last < total else " (the last page)"), *lines])

    def _run(self, *args: str, stdin: bytes | None = None) -> str:
        """The program's standard output for verb `args`, run again once after the wait CE's rate limit asks
        (`_waited`). ToolRefused for any exit but 0."""
        code, out, err = self.ex.sh(PY_RUN, args=[CLIENT, WORK, *args], stdin=stdin)
        if code == P.BUSY:
            self._waited(out)
            code, out, err = self.ex.sh(PY_RUN, args=[CLIENT, WORK, *args], stdin=stdin)
            if code == P.BUSY:
                raise ToolRefused("BloodHound CE's API rate limit refused the call again after the wait it asked: "
                                  "call again in a few seconds")
        if code == 0:
            return out
        if code == P.REFUSED:
            said = out.strip()
            raise ToolRefused("BloodHound CE refused: " + (said[:REFUSAL_SHOWN] + "…" if len(said) > REFUSAL_SHOWN else said))
        if code in _SAID:
            raise ToolRefused(_SAID[code])
        raise ToolRefused(f"the pod's BloodHound client failed (exit {code}): "
                          f"{err.strip()[-REFUSAL_SHOWN:] or 'it said nothing'}")

    def _waited(self, said: str) -> None:
        """Sleep the seconds CE's rate limit asked (`said`, the program's output; 1 when it names none). ToolRefused,
        with nothing slept, when they pass `BUSY_WAIT_MAX` or the turn's room: a shorter wait would be refused again."""
        try:
            asked = max(int(said.strip()), 0)
        except ValueError:
            asked = 1
        wait, _note = self.ctx.clamp_wait(min(asked, BUSY_WAIT_MAX))
        if wait < asked:
            raise ToolRefused(f"BloodHound CE's API rate limit asks a wait of {asked} s, more than this call may wait: "
                              f"call again in {asked} s")
        end = time.monotonic() + wait
        while (left := end - time.monotonic()) > 0:
            self.ctx.live()
            time.sleep(min(STOP_STEP_S, left))
        self.ctx.live()

    def _came_up(self) -> bool:
        """Whether the API answers within the soft wait, clamped to the turn."""
        wait, _note = self.ctx.clamp_wait(self.ex.soft_limit)
        end = time.monotonic() + wait
        while True:
            self.ctx.live()
            code, _out, _err = self.ex.sh(PY_RUN, args=[CLIENT, WORK, "ping"])
            if code == 0:
                return True
            if code != P.DOWN:
                raise ToolRefused(_SAID.get(code, f"the pod's BloodHound client failed (exit {code})"))
            left = end - time.monotonic()
            if left <= 0:
                return False
            time.sleep(min(POLL_S, left))
