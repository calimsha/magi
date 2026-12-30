"""The scout's tools that ask a target or a resolver: the call gives a request or a name as data (`exec/requests.py`)
and the harness sends it, as a job of the session's (docs/architecture/worker-tools.md, Requests).

Every request of a call is checked before the operator is asked (`tools_checks.ask`) and before the first is sent, so a
call with one refused request opens no `check` gate and sends nothing. Each request and each lookup takes one token of
the engagement's rate before the job starts (`_paced`), which sends the requests spaced."""
from __future__ import annotations

import json
import math
import re
import shlex
import time
from typing import Annotated, Literal

from pydantic import Field, TypeAdapter, ValidationError

from magi.addresses import address_key, network
from magi.exec import requests as RQ
from magi.exec.checks import KEPT, LEFT
from magi.exec.scope import Assessment, implicit
from magi.exec.service import ExecError
from magi.redaction import looks_like_secret
from magi.state.secret_gate import shown_cred

from . import accountguard
from .refusal import ToolRefused
from .registry import Bodies
from .results import with_note
from .tools_checks import ask
from .tools_exec import job_head

REQUESTS_MAX = 20
PACE_MAX_S = 60.0         # how long a call waits for the rate to hold its requests
_LIST = TypeAdapter(Annotated[list[RQ.Asked], Field(min_length=1, max_length=REQUESTS_MAX)])
_KEPT = re.compile(rf"(?:/workspace/)?({KEPT}/requests-[0-9a-f]{{12}}\.json)")
Record = Literal["A", "AAAA", "CAA", "CNAME", "MX", "NS", "PTR", "SOA", "SRV", "TXT"]


class RequestTools(Bodies):
    def request(self, requests: Annotated[list[RQ.Asked], Field(max_length=REQUESTS_MAX)] | None = None, kept: str = "",
                reason: str = "", max_chars: int | None = None) -> str:
        """Send HTTP requests to hosts of the scope, in order, and read the answers. The harness sends them from the pod as
        you give them: no redirect is followed, no certificate is checked and nothing is added but `Host`, the browser's name,
        `Accept`, the length and a body's `Content-Type` where you give none. An address or a host the rules of engagement or a standing order say not to call is not called, whatever this tool would send.

        GET, HEAD and OPTIONS with no body go at once, and so does a POST with no body or with `{}`, which tells whether an
        address that takes only POST is there. Send no such POST to an address whose name says it creates (`threads`,
        `sessions`, `messages`, `new`, `create`), deletes, sends or starts something: it may do so with nothing in it. Any
        other body waits for the operator, who reads the requests as they go out and your reason: only the scout of a picked
        host may ask, any other records the signal as a lead.

        Refused, and nobody is asked: PUT, PATCH, DELETE, an upload, a GraphQL mutation, a sign-in, a cookie, a token, a key
        or a recorded credential wherever it stands, and the common attack forms in an address, a header or a body. One
        request refused sends none of the call.

        requests: up to 20. To compare a name with its bare address, or one address behind a CDN with another, give `at`: the
        scope is asked of that address, and the name may be one it does not declare. Mark as `made_up` a request to an address
        that cannot exist, to tell a page from a host that answers everything alike.
        kept: in place of `requests`, the file a decision names: the requests the operator allowed, as he read them.
        reason: what the answer settles; needed where the operator is asked.

        The result has a line a request (method, address, status, size, who answered, and what the made-up address of that
        host answered), then the start of each answer with its certificate. Whole answers are under `evidence/requests/`,
        `<n>.http` with the request above it and `<n>.body` alone, and every request is a line of `evidence/requests.tsv`.
        Cite the job as a finding's proof. `parked: gate recorded` means nothing was sent: do what is left that needs no
        answer, then end your turn without a hand-back."""
        ctx = self.ctx
        ctx.check_roe()
        if ctx.scope is None:
            raise ToolRefused("this engagement has no scope check: a request goes to a host in scope and has none")
        if (requests is None) == (not kept):
            raise ToolRefused("give `requests`, or in their place `kept`, the file a decision names")
        given = self._kept(kept) if requests is None else requests
        rs = self._read(given)
        if not rs or sum(len(r.text) for r in rs) > RQ.LIST_CHARS:
            raise ToolRefused(f"a call sends one request at least, and {RQ.LIST_CHARS} characters of them at most")
        reach = accountguard.Reach([(f"{r.address}\n{r.text}", ()) for r in rs], [(n, [r.host]) for n, r in enumerate(rs)])
        if used := accountguard.used(self.st.state, reach):
            raise ToolRefused(f"not sent: a request names the recorded credential {shown_cred(used[0][0])[0]}, and a request "
                              "holds none. Nobody is asked for it")
        for place in dict.fromkeys(r.at or r.host for r in rs):
            self._reaches(place)
        for name in (names := [*dict.fromkeys(r.host for r in rs if r.at)]):
            ctx.check_destination(name, read_only=True)
        if any(r.asks for r in rs):
            digest = RQ.digest(rs)
            text = json.dumps([asked.model_dump(exclude_defaults=True) for asked in given], indent=1, ensure_ascii=False)
            waits = ask(self, f"the list of {len(rs)} request(s)", digest, list(dict.fromkeys(r.origin for r in rs)), reason,
                        f"{KEPT}/requests-{digest[:12]}.json", text,
                        {"requests": [r.text for r in rs], "to": [f"{n}: {r.goes_to}" for n, r in enumerate(rs, 1)]})
            if waits is not None:
                return waits
        limit = ctx.rate
        rate = min(ctx.pipeline_policy.rate("http_rps"), math.inf if limit is None else limit.rps)
        said = self._ran(len(rs), RQ.command(rs, workspace=self.ex.workspace, session=ctx.worker_id, rate=rate))
        return with_note(said, Assessment(ctx.scope, named=([], names)).note())

    def lookup(self, name: str, record: Record = "A", max_chars: int | None = None) -> str:
        """Ask the pod's resolver for the `record` of `name`, a name in scope as for a command; of an address, `PTR`. The
        answer is the resolver's, its status (`NOERROR`, `NXDOMAIN`) among it, and the job a proof as any is."""
        ctx = self.ctx
        ctx.check_roe()
        ctx.check_destination(name)
        if (address_key(name.strip()) is not None) != (record == "PTR"):
            raise ToolRefused("PTR is asked of an address, and every other record of a name")
        asked = shlex.join([*(("-x",) if record == "PTR" else ("-t", record, "-q")), name.strip().lower()])
        return self._ran(1, f"printf '# lookup: %s %s\\n' {record} {shlex.quote(name.strip())}\n"
                            f"dig -r +noall +comments +answer +authority +time=3 +tries=2 {asked}")

    def _kept(self, kept: str) -> list[RQ.Asked]:
        if (m := _KEPT.fullmatch(kept)) is None:
            raise ToolRefused(f"`kept` is the file a decision names, {KEPT}/requests-<digest>.json")
        try:
            return _LIST.validate_json(self.ex.read_bytes(f"{self.ex.workspace}/{m[1]}", limit=4 * RQ.LIST_CHARS))
        except (ExecError, ValidationError):
            raise ToolRefused(f"{m[1]} holds no list of requests that can be read: give them in `requests`") from None

    def _read(self, given: list[RQ.Asked]) -> list[RQ.Request]:
        """The requests of `given` as they go out. ToolRefused where one is never sent, with its address unless that
        looks like a secret."""
        def never(n: int, asked: RQ.Asked, why: str) -> ToolRefused:
            shown = "" if looks_like_secret(asked.address) else f" ({asked.method[:20]} {asked.address[:200]})"
            return ToolRefused(f"nothing was sent: request {n}{shown}: {why}. Nobody is asked for it, and the others may go without "
                               f"it. {LEFT}")
        rs, scan = list[RQ.Request](), self.ctx.pipeline_policy.scan
        for n, asked in enumerate(given, 1):
            try:
                rs.append(RQ.read(asked, scan.user_agent or "", scan.headers))
            except RQ.RequestError as e:
                raise never(n, asked, str(e)) from None
        asks = any(r.asks for r in rs)
        for n, (asked, r) in enumerate(zip(given, rs, strict=True), 1):
            if why := RQ.refusal(r, asks):
                raise never(n, asked, why)
        return rs

    def _reaches(self, place: str) -> None:
        """Refuse `place`, the host a request connects to or the address given in its place, unless a command may go there and the
        scope holds it, or it is an address `check_destination` passed because a name of the scope leads to it."""
        scope = self.ctx.scope
        self.ctx.check_destination(place)
        net = network(key := address_key(place) or "")
        if scope.holds(place) or net is not None and scope.classify(place) == "unknown" and not (
                implicit(key, net) or scope.is_self(key) or scope.nobodys(net)):
            return
        raise ToolRefused(f"{place} is no host of the scope, which a command may reach and a request may not: name one a scope "
                          "entry or an operator's allow covers")

    def _paced(self, n: int) -> None:
        """Take `n` tokens of the engagement's rate, waiting for them up to PACE_MAX_S; ToolRefused past it."""
        until = time.monotonic() + self.ctx.clamp_wait(PACE_MAX_S)[0]
        for k in range(n):
            while (rate := self.ctx.rate) is not None and (wait := rate.take()):
                if time.monotonic() + wait > until:
                    raise ToolRefused(f"rate limit: the engagement's {rate.rps:g} request(s)/s, less what the pipelines that run hold, "
                                      f"leaves room for {k} of these {n} now: nothing was sent. Send fewer at once, or later")
                time.sleep(min(wait, 1.0))
                self.ctx.live()

    def _ran(self, n: int, command: str) -> str:
        """The job of `command`, which sends `n` requests, and what it printed."""
        ctx = self.ctx
        self._paced(n)
        ctx.live()
        wait, note = ctx.clamp_wait(self.ex.soft_limit)
        r = self.ex.run(command, timeout=wait, worker_id=ctx.worker_id)
        return with_note(job_head(r, duration=True) + (f"{note}\n" if note and r.status == "running" else "") + r.text(), r.note)
