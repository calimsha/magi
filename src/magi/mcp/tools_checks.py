"""The scout's tool for a published check (docs/architecture/worker-tools.md, Published checks), and `ask`, the
operator's word on what a scout would send, a template's or a list of requests' (`tools_requests`).

The operator's word comes last, after the template and every host were checked, so a call that is refused asks him
nothing; an undeclared host opens the scope gate a command's would. What the job leaves is ingested as any job's of the
session and never marked as a pipeline run's: a scout chose the check, and no session's choice orders the list of hosts
(`state/scanned.py`)."""
from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import replace
from typing import Annotated

from pydantic import Field

from magi.exec import checks as CK
from magi.exec.pipelines import listed_pages
from magi.redaction import redact_secret_text
from magi.state import facets as FC
from magi.state import gate_ask as GA
from magi.state import gates as GT
from magi.state import picks as PK
from magi.state import rank as RK
from magi.state.secret_gate import shown_cred

from . import accountguard
from .refusal import ToolRefused
from .registry import Bodies
from .tools_pipelines import Start

HOSTS_MAX = 50           # the hosts of one check
ASKS_SHOWN = 5           # the requests of a template its start's result shows


class CheckTools(Bodies):
    def run_check(self, template: str, hosts: Annotated[list[str], Field(min_length=1, max_length=HOSTS_MAX)],
                  variables: dict[str, str] | None = None, reason: str = "") -> str:
        """Run one nuclei template on the hosts you name: the harness reads it, runs it as a background job and keeps the
        template with every request and answer. For a check its makers published; a request of your own goes to `request`. One
        that sends GET, HEAD or OPTIONS alone runs at once. One that sends a body waits for the operator, who sees its requests,
        its rule and your reason: only the scout of a picked host may ask, any other records the signal as a lead. One that
        signs in, guesses, uploads, sends PUT, PATCH, DELETE or a GraphQL mutation, holds a credential or a program, or cannot
        be read is refused and nobody is asked.

        template: its id, the name of its file without `.yaml` (`grep -rl 'tags:.*<product>' ~/nuclei-templates/http`).
        hosts: each by its whole address, `https://host[:port]`, in scope as for a command; no path. One where a firewall
        refused a name of the kind (`/.env`, `/.git/config`), or behind the same address or CDN, is asked for no other.
        variables: a value for each variable the template leaves to its caller, one word or number; most take none.
        reason: what the check settles and why no look that needs no answer does; needed where the operator is asked.

        `parked: gate recorded` means nothing was sent: do what is left that needs no answer, then end your turn without a
        hand-back. The decision reaches the scout that goes on with the lead. A yes stands for that text on those hosts, with
        other values in its variables; a changed text or another host asks again, and a no is not asked again.
        job_wait the job it returns before you hand back. A match is recorded as an observation on the host it is at, one
        outside the scope on the host that was asked. An end with exit 0 and no `ingested:` line is no match, but at an
        address its output names as `no answer:`, of which the check says nothing."""
        ctx, values = self.ctx, variables or {}
        ctx.check_roe()
        if ctx.scope is None:
            raise ToolRefused("this engagement has no scope check: a check runs on hosts in scope and has none")
        try:
            asked = dict(map(CK.origin, hosts))
            got = CK.read(self.ex, template)
            if (why := CK.refusal(template, got, values, ctx.pipeline_policy)) is not None:
                raise CK.CheckError(why)
        except CK.CheckError as e:
            raise ToolRefused(str(e)) from None
        given = accountguard.Reach([("\n".join([got.said, *values.values()]), ())], [(0, [*asked.values()])])
        if used := accountguard.used(self.st.state, given):
            raise ToolRefused(f"no check runs the template {template}: it names the recorded credential "
                              f"{shown_cred(used[0][0])[0]}, and a check holds none. Nobody is asked for it")
        for host in dict.fromkeys(asked.values()):
            ctx.check_destination(host)
            if not ctx.scope.holds(host):
                raise ToolRefused(f"{host} is no host of the scope, which a command may reach and a check may not: name one a "
                                  "scope entry or an operator's allow covers")
        pages = listed_pages()
        if asked_for := sorted(filter(got.asks_for, pages)):
            refused = RK.turned_away(self.st, pages)
            if away := {host: url for host in asked.values() if (url := refused(host))}:
                raise ToolRefused(f"the template {template} asks for {', '.join(asked_for[:ASKS_SHOWN])}, a name a firewall refuses on "
                                  f"{', '.join(f'{host} ({url})' for host, url in away.items())}: what it refuses says nothing of the "
                                  "file, and each more may close the host to everyone who asks from here. Nothing was sent: hand the "
                                  "host back as refused by a firewall and not seen, or name the others alone")
        if got.body and (waits := ask(self, f"the check {got.id}", got.digest, list(asked), reason, got.kept, got.text or "",
                                       CK.facts(got, values))) is not None:
            return waits
        with Start(ctx, f"check {got.id}") as job:
            policy = ctx.pipeline_policy if job.part is None else replace(ctx.pipeline_policy, part=job.part.rate)
            run = CK.planned(got, list(asked), values, policy, self.ex.workspace)
            jid = job.begin(run.files, run.command, f"check {got.id} on {len(asked)} host(s)")
        shown = "; ".join(got.asks[:ASKS_SHOWN]) + (f"; {len(got.asks) - ASKS_SHOWN} more" if len(got.asks) > ASKS_SHOWN else "")
        return (f"[check {got.id} on {', '.join(asked)}: job {jid}]\n"
                f"asks: {shown}\n"
                f"rate: {run.rate}/s, no redirect followed, no retry\n"
                f"kept: {run.kept} (the template, each request and answer under answers/)\n"
                f"Next: job_wait {jid}; its end records what matched.")


def ask(tool: Bodies, what: str, digest: str, origins: Sequence[str], reason: str, kept: str, text: str,
        facts: Mapping[str, str | list[str]]) -> str | None:
    """None where the operator allowed the text of `digest` on each of `origins`; else the reply of a call that waits
    for his `check` gate on the others, which shows him `facts` and names `kept`, the pod file `text` is written to."""
    ctx, st = tool.ctx, tool.st
    row = ctx.scope_item or ""
    if not ctx.settles or FC.picked(st.state, row) is None:
        raise ToolRefused(f"{what} waits for the operator, whom only the scout of a host he picked asks. Record the signal that "
                          "calls for it as a lead (record_lead)")
    checks = {o: GA.check_value(digest, o) for o in origins}
    word, pending = GT.recorded(st, lambda h: ({o: said.status for o, v in checks.items() if (said := GA.stands(h, GT.CHECK, v, row))},
                                               GT.of(st.state, row, kind=GT.CHECK, status="pending")))
    if no := [o for o, said in word.items() if said == "denied"]:
        raise ToolRefused(f"the operator refused {what} on {', '.join(no)}: it is not sent there and he is not asked again. Settle the "
                          "claim by another look, or record_deadend whose `unless` is the question only the client can answer (`of: client`)")
    if not (left := [o for o in checks if o not in word]):
        return None
    gate = next((g for g in pending if {checks[o] for o in left} <= {*g["facts"][GT.CHECK]}), None)
    if gate is None:
        if not (reason := " ".join(reason.split())):
            raise ToolRefused(f"the operator is asked before {what} is sent, and reads why: say in `reason` what it settles and why no "
                              "look that needs no answer does")
        gate = GA.gate(GT.CHECK, row, f"{what} (text {digest[:12]}) on {', '.join(left)}", **{
            GT.CHECK: [checks[o] for o in left], **facts, "kept": kept, "reason": redact_secret_text(reason),
            "lead": [f"{fid}: {(FC.goes_by(st.state, fid) or {}).get('title')}" for fid in PK.given(st.state, row)]})
        ctx.live()
        tool.ex.write_file(f"{tool.ex.workspace}/{kept}", text, worker_id=ctx.worker_id)
        st.apply(gate, actor=ctx.actor, stamp=ctx.stamp)
    return ctx.reply(ctx.awaited(gate), gate, f" Nothing was sent. The text he decides on is {kept}.")
