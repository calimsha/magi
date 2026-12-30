"""The web history as a worker reads it: what every session and pipeline of the engagement sent to the web, as the pod's
gateway recorded it (`exec/web_history.py`). It reads files of the host and contacts nothing.

A line on a host the session's scope check does not hold is dropped and counted. What a session is shown is what passed,
the cookie a request signed in with included."""
from __future__ import annotations

import json
import time

from magi.exec import gateway as G
from magi.exec import web_history as WH
from magi.exec.gateway_report import NO_JOB, clock_of, printable

from .refusal import ToolRefused
from .registry import Bodies

SHOWN = 4000             # the characters of an answer's body one call shows


def _size(n: int) -> str:
    return f"{n} B" if n < 1000 else f"{n / 1000:.1f} kB" if n < 1_000_000 else f"{n / 1_000_000:.1f} MB"


def standing(d, clock) -> str:
    """How much the history holds, in a line."""
    said = WH.standing(d)
    if said is None:
        return "lines only: pod.gateway_tls is not `all`, so HTTPS gives its host, address, sizes and times, and no contents are kept"
    lacks = (f", incomplete from {clock(said['first'])} to {clock(said['last'])}: {said['missed']} without their contents"
             if said["missed"] else "")
    return f"contents kept since {clock(said['since'])}{lacks}"


class HistoryTools(Bodies):
    def web_history(self, id: str = "", host: str = "", q: str = "", before: str = "") -> str:
        """Read what this engagement's pod already asked of the web, every session's and pipeline's requests, as its gateway
        recorded them. Look here before sending a request again: another job may have the answer.

        The newest 50 lines come first: id, time (UTC), method, address, status, type and size of the answer, and the job at
        work then (`one of` where several were). A query shows as `?` alone. HTTPS the gateway did not open shows its host,
        address and sizes.

        host: a name, which holds the names under it, or a network such as 10.0.0.0/24.
        q: words a line must all hold: `method=POST`, `status=500` (`status=5` for every 5xx), `job=<id>`, `verdict=would`
        (what the scope would refuse), any other a part of the path.
        before: the id the older lines come before.
        id: one line's id, for its contents: the request in the form `request` takes, then the answer's head and the first 4000
        characters of its body, or those from the line that holds `q` where it stands further on. To ask again, changed or not, give that form to `request`,
        which takes no header that signs in, or write the command yourself. A cookie or a token shown is an account's: a command
        names the file it is recorded under, and never holds the value. A finding's proof may cite the id (`kind: exchange`).

        A line on a host your scope does not hold is dropped and counted."""
        ctx = self.ctx
        if ctx.scope is None:
            raise ToolRefused("this engagement has no scope check: the history is read only for the hosts it holds in scope")
        ctx.live()
        if not G.recorded(self.st.dir):
            return "no gateway stands before this engagement's pod, so nothing recorded its requests: read the jobs' own output"
        clock = clock_of(time.time())
        if id.strip():
            return self._exchange(id.strip(), q, clock)
        try:
            page = WH.page(self.st, WH.Filter.read(q, host), holds=ctx.scope.reader(self.st).holds, before=before.strip())
        except WH.FilterError as e:
            raise ToolRefused(str(e)) from None
        lines = [standing(self.st.dir, clock), *(self._line(r, clock) for r in page.rows)]
        if not page.rows:
            lines.append("no line matches")
        if page.withheld:
            lines.append(f"{page.withheld} on hosts outside the scope withheld")
        if page.more:
            back = f"read back to {clock(page.back_to)}; " if page.back_to is not None else ""
            lines.append(f'{back}older: before="{page.more}"')
        return printable(lines)

    def _exchange(self, ident: str, find: str, clock) -> str:
        try:
            found = WH.opened(self.st, ident, self.ctx.scope.reader(self.st).holds)
        except WH.Unread as e:
            return str(e)
        row = WH.line_of(self.st, ident)
        said = [self._line(row, clock) if row else ident, json.dumps(WH.request_of(found), ensure_ascii=False)]
        if found.asked.lacks:
            said.append(f"[{found.asked.lacks}]")
        if found.answer is None:
            return "\n".join([*said, "-- no answer is kept"])
        answer = WH.shown(found.answer, size=SHOWN, find=find)
        return "\n".join([*said, f"-- answered by {clock(found.answer.t)}", answer.head, "", answer.body,
                          *([f"[{answer.note}]"] if answer.note else [])])

    @staticmethod
    def _line(row: WH.Row, clock) -> str:
        x = row.line
        what = "session, not opened" if x["how"] == "splice" else f"{x['status'] or 'no answer'} {x['type']}".rstrip()
        jobs = [f"{s.id}: {WH.command(s)}" for s in row.by]
        by = f"job {jobs[0]}" if len(jobs) == 1 else f"one of: {'; '.join(jobs)}" if jobs else NO_JOB
        return "  ".join(filter(None, (
            x["id"], clock(x["t"]), f"{x['method']} {WH.address(x)}".strip(), f"at {x['addr']}" if x["name"] else "",
            what, _size(x["got"]), "" if x["verdict"] == G.OPEN else f"{x['verdict']}: {x['reason']}", by)))
