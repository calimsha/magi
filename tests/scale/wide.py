"""A made-up engagement as wide as a client's surface, to look at the web client with: 200 hosts in every band
of the list, leads in every standing, dead ends, findings, asks that wait, a long planner thread and a journal of
2,000 lines. Some texts carry markup, a long host name or no clause end.

Built, and served without Docker, a host agent or the operator's harness.yaml, on http://127.0.0.1:8799/app/ (token `wide`):

    mkdir -p /tmp/wide && scripts/sandbox.sh --rw /tmp/wide env PYTHONPATH=src:tests .venv/bin/python tests/scale/wide.py /tmp/wide
    DOCKER_HOST=unix:///nonexistent.sock MAGI_AGENT_URL=http://127.0.0.1:9 MAGI_RUN_CONTAINER=magi-qa-nonexistent-core \\
      MAGI_WEB_TOKEN=wide PYTHONPATH=src .venv/bin/magi web --root /tmp/wide/engagements --harness /tmp/wide/harness.yaml --port 8799

The client is the built one (`npm run build` in `src/magi/web/client`)."""
from __future__ import annotations

import shutil
import sys
from pathlib import Path

from fixtures.coordinator import tool_request
from fixtures.engyaml import amend_engagement, new_engagement
from fixtures.heartbeat import live_heartbeat, worker_status
from fixtures.ledger_seed import as_worker, chainlink, helper_session, proof_checked, seed

from magi.coordinator import gate_kinds as GK
from magi.coordinator import thread as PT
from magi.engagement import threads as TH
from magi.state import EventStore
from magi.state import gate_ask as GA
from magi.state import gates as GT
from magi.state import goal_records as GR
from magi.state import lifecycle as LC
from magi.state import picks as PK

SLUG, WILD, TARGET = "wide", "*.example.com", "portal.example.com"
HOSTS = 200
MARKUP = "<img src=x onerror=alert(1)> **bold** [a link](https://evil.example/)"
PAGES = ("the export page", "the password reset form", "the search field of the catalogue", "the upload of the support desk",
         "the health check behind the balancer", "the archive of the old shop")
DOUBTS = ("answers a request that carries no session, so whoever knows the address reads the records of every customer of the shop",
          "takes the number of an order from the address and never asks whose order it is — the numbers follow each other",
          "passes what is typed on to the database as it stands; a single quote changes the page and two put it back as it was",
          "names the release of the framework it runs on, and that release has a published flaw nobody has patched there")
SAW = "a 200 with 41 rows and no cookie sent, at the address the front page's script asks when it loads"
PROOF = {"kind": "exec_marker", "ref": "job-1", "marker": "row 41 of 41", "shows": "effect", "observed": "41 rows came back with no session"}
LOOKED = ("client",) * 12 + ("holds",) * 6 + ("clear",) * 8 + ("review", "back", "left", "left")      # how the scouts left theirs


def host(i: int) -> str:
    """The i-th host: every third under a name of fifty characters and more."""
    return f"h{i:03}-customer-portal-of-the-regional-branch-office.internal.example.com" if i % 3 == 0 else f"h{i:03}.example.com"


def _reply(i: int) -> tuple[list[dict], list[str]]:
    """The (facts, ports) a scan recorded of host `i`: the first four have a flaw seen."""
    url = f"https://{host(i)}"
    title = MARKUP if i == 5 else f"Page {i}"
    page = {"what": url, "value": f"status 200, title {title}, tech nginx", "method": "httpx"}
    if i < 4:
        return [page, {"what": f"nuclei:known-{i} {url}", "value": f"severity high, name known-{i}, class http/takeovers, tags takeover",
                       "method": "nuclei"}], ["443/tcp:https:nginx:1.2"]
    if i < 24:
        return [page, {"what": f"nuclei:dir-listing {url}/files/", "value": "severity info, name dir-listing, class http/misconfiguration, "
                       "tags listing", "method": "nuclei"}], ["443/tcp:https"]
    if i < 100:
        return [page], ["443/tcp:https"]
    if i < 150:
        return [{"what": url, "value": f"status {(403, 404, 500)[i % 3]}, title -", "method": "httpx"}], ["443/tcp:https"]
    return [], ["22/tcp:ssh:OpenSSH:9"] if i < 175 else []


def _claim(i: int) -> str:
    page = PAGES[i % len(PAGES)]
    return f"{MARKUP} is what {page} of {host(i)} shows to anyone who asks" if i == 0 else f"{page} of {host(i)} {DOUBTS[i % len(DOUBTS)]}"


def _named(i: int) -> dict[str, str]:
    """The short name of every fifth record."""
    return {"name": f"{PAGES[i % len(PAGES)].removeprefix('the ')}, open to anyone"} if i % 5 == 0 else {}


def _settled(s: EventStore, fid: str, how: str) -> None:
    """The scout of picked lead `fid` ran and left it `how`."""
    si = next(r["scope_item"] for r in s.state["coverage"] if r.get("track") == fid.lower())
    worker, draft = f"worker:{fid}", f"findings/{fid.lower()}.md"
    helper_session(s, "scout", si, fid)
    if how in ("client", "clear"):
        asks = {"unless": ["the client says the page is not meant to be public"], "severity": "medium"} if how == "client" else {}
        as_worker(s, {"kind": "deadend.add", "target": si, "deadend_kind": "structural", "facets": [fid], "failure_signature": "302 to /login",
                      "objective": f"Settle lead {fid} on {si.split('#')[0]} by looking: whether the page shows a record to anyone who asks",
                      "why": "every address of it asks for a login first", **asks}, worker)
    elif how != "left":
        as_worker(s, {"kind": "finding.add", "title": f"Customer records of {si.split('#')[0]} are read without a session", "draft": draft,
                      "severity": "medium" if how == "holds" else "low", "artifact": draft, "root_cause": "missing-authz",
                      "scope_item": si, "facet": fid, "proof": PROOF}, worker)
        proof_checked(s, draft, PROOF, grade="effect")
    s.runs.upsert_session(worker_id=fid, role="scout", binding="b", session_id="scout-sess", status="done", scope_item=si)
    s.apply({"kind": "coverage.close", "scope_item": si, "state": LC.DEFERRED if how == "left" else LC.COVERED,
             "verdict": "clean" if how == "clear" else "exhausted_transient"}, actor="coordinator")
    if how in ("holds", "back"):
        s.apply({"kind": "finding.review", "id": s.state["findings"][-1]["id"], "draft": draft, "verdict": "accept" if how == "holds" else "revise",
                 "note": "name the account that asked"})


def _leads(s: EventStore) -> list[str]:
    """60 leads: 8 nobody settled, 6 the target's, 46 picked. The rows of the two whose scouts run."""
    for i in range(54):
        s.apply({"kind": "lead.add", "scope_item": WILD, "host": host(i), "topic": "other", "claim": _claim(i), "saw": SAW, **_named(i)},
                actor="operator")
    for i in range(6):
        s.apply({"kind": "lead.add", "scope_item": TARGET, "topic": "other", "claim": f"{PAGES[i]} {DOUBTS[i % 4]}", "saw": SAW}, actor="operator")
    picked = [f"F-{n:03}" for n in range(9, 55)]
    for fid in picked:
        s.apply({"kind": "lead.pick", "lead": fid}, actor="operator")
    rows = {r["track"].upper(): r["scope_item"] for r in s.state["coverage"] if r.get("track")}
    for fid, how in zip(picked, LOOKED, strict=False):
        _settled(s, fid, how)
    rest = [rows[fid] for fid in picked[len(LOOKED):]]
    s.apply(GT.hold_gate(rest[0]), actor="operator")
    for si in rest[1:6]:
        s.apply(LC.by_operator(LC.defer_event(si, "the client asked us to leave it")), actor="operator")
    for si in rest[6:12]:
        s.apply({"kind": "facet.rule", "scope_item": si, "rule_out": [{"id": si.rpartition("#")[2].upper(), "reason": "the page is a demo"}]},
                actor="operator")
    return rest[12:14]


def _host_whole(s: EventStore) -> None:
    """A picked host with two leads, one that holds and one that waits, and one more thing its scout met there."""
    at, leads = host(70), []
    for claim, name in ((f"the export page of {at} {DOUBTS[0]}", "export page, open to anyone"), (f"the sign-in of {at} {DOUBTS[3]}", "release of the sign-in")):
        s.apply({"kind": "lead.add", "scope_item": WILD, "host": at, "topic": "other", "claim": claim, "name": name, "saw": SAW}, actor="operator")
        leads.append(s.state["findings"][-1]["id"])
    s.apply({"kind": "lead.pick", "lead": leads[0]}, actor="operator")
    si = f"{at}#{leads[0].lower()}"
    helper_session(s, "scout", si, "whole")
    for n, (title, facet) in enumerate(((f"The orders of {at} are read without a session", {"facet": leads[0]}),
                                        (f"The archive of {at} lists every file", {}))):
        draft = f"findings/whole-{n}.md"
        as_worker(s, {"kind": "finding.add", "title": title, "draft": draft, "severity": "medium", "artifact": draft, "root_cause": f"open-{n}",
                      "scope_item": si, "proof": PROOF, **facet}, "worker:whole")
        proof_checked(s, draft, PROOF, grade="effect")
    s.apply({"kind": "finding.review", "id": s.state["findings"][-2]["id"], "draft": "findings/whole-0.md", "verdict": "accept"})
    as_worker(s, {"kind": "deadend.add", "target": si, "deadend_kind": "structural", "facets": leads[1:], "failure_signature": "a login page",
                  "objective": "read the release behind the sign-in", "why": "only an account sees it", "unless": ["an account is given"],
                  "severity": "low", "waits": "depth"}, "worker:whole")
    s.runs.upsert_session(worker_id="whole", role="scout", binding="b", session_id="scout-sess", status="done", scope_item=si)
    s.apply({"kind": "coverage.close", "scope_item": si, "state": LC.COVERED, "verdict": "exhausted_transient"}, actor="coordinator")


def _findings(s: EventStore, d: Path) -> None:
    """The target's own findings beside those the leads became: the one critical has a write-up of four screens."""
    rated = (("critical", MARKUP), ("high", "Anyone resets the password of any account"), ("high", "The backup of the database is served"),
             ("low", "The server names its release"), ("low", "A cookie travels without Secure"), ("info", "The old host still answers"),
             ("info", "A comment names an inner host"))
    for n, (severity, title) in enumerate(rated):
        draft = f"findings/{TARGET}-{n}.md"
        s.apply({"kind": "finding.add", "title": title, "severity": severity, "draft": draft, "artifact": draft, "root_cause": f"cause-{n}",
                 "scope_item": TARGET})
        fid = s.state["findings"][-1]["id"]
        s.apply({"kind": "finding.review", "id": fid, "verdict": "accept"} if n != 4 else {"kind": "journal", "category": "run", "text": "waits"})
        (d / draft).parent.mkdir(exist_ok=True)
        steps = "".join(f"\n## Step {k}\n\n{DOUBTS[k % 4].capitalize()}.\n\n```\nGET /orders/{k} HTTP/1.1\nHost: {TARGET}\n```\n" for k in range(12))
        (d / draft).write_text(f"# {title}\n\n{SAW}\n\n| Field | Value |\n|---|---|\n| CVSS | 9.8 |\n{steps if n == 0 else ''}")


def _dead_ends(s: EventStore) -> None:
    """The target's beside those of the scouts: some one session's word, some settled."""
    for i in range(10):
        s.apply({"kind": "deadend.add", "objective": f"whether {PAGES[i % 6]} {DOUBTS[i % 4]}", "failure_signature": "403 to every try, whatever "
                 "the account", "target": TARGET, "deadend_kind": "structural" if i < 2 else "transient", "why": "nine tries over two sessions",
                 "generalizes": i == 3, **_named(i)}, actor="operator")
    s.apply({"kind": "deadend.lift", "id": f"DE-{len(s.state['dead_ends'])}", "lifted_by": "the pod had no route to it"}, actor="operator")


def _asks(s: EventStore) -> None:
    goals = [g for g in s.state["goals"] if g["id"] > "G-2"]
    answers = {g["id"]: {f"F-{n:03}": f"lead, on {host(n)}: {_claim(n)}"[:240] for n in range(1, 9)} for g in goals[:3]}
    s.apply(GK.inventory_gate(188, (), goals, answers, ["Found on the way (2 hosts): add them, or leave them out."],
                              PK.free(s.state),
                              [GR.Worth("F-002", "F-002", host(1), "Password reset form", "whether password=Hunter2Hunter2 still signs in")],
                              PK.of(s.state, PK.waits(s.log))))
    s.apply(tool_request(si=TARGET))
    s.apply(GT.hold_gate(TARGET), actor="operator")


def _posted(d: Path, g: dict, seq: int, cards: list[dict]) -> None:
    TH.post(d, "gate", g["next_step"], seq=seq, target=g["handler"], kind=g["kind"], ask=g.get("ask"), proposals=cards,
            options=g.get("options") if cards else None, covers=GA.shown(g) if cards else None,
            note=None if cards else "it reads as holding a secret: decide it in Needs you")


def _turn(d: Path, i: int, cause: str, **fields) -> dict:
    read = [f"#{100 + n} {cause}: {host(n)} {DOUBTS[n % 4]}" for n in range(i % 5)]
    named = [f"queue {host(n)}" for n in range(i % 3)] + ["shadow stage portal.example.com", "refused rank"][:i % 4]
    return TH.post(d, "planner", f"## What stands\n\n{DOUBTS[i % 4].capitalize()}. " + f"**{PAGES[i % 6]}** is next. " * (1 + i % 5),
                   state="done", cause=cause, binding="opus", asked=["opus"], tools=["ledger_view brief"], read=read, directives=named,
                   **fields)


def _thread(d: Path) -> None:
    """The planner's thread: messages, turns, commands, one step asked and decided five times, waiting asks and an
    open card."""
    for i in range(24):
        said = TH.post(d, "operator", f"What of {host(i)}?" if i else MARKUP)
        _turn(d, i, "said", said=[said["id"]], picture=i % 8 == 0)
    for i in range(27):
        TH.record_command(d, f"/lead settle F-{1 + i % 5:03}", "the lead is picked already", ok=False)
    with EventStore(d, readonly=True) as s:
        asks = [(g, seq, PT.cards(s, g, True)) for g, seq in s.projected(GT.HISTORY).openings(s.state)]
    held, at, cards = next(a for a in asks if a[2])
    for n in range(5):
        _posted(d, held, n, cards)
        TH.settle_posting(d, n, ("denied", "closed", "asked again")[n % 3])
        _turn(d, n, "gate", gates=[n])
    TH.post(d, "change", "Standing order O-1 recorded: nothing is sent at night", seq=5, change="order")
    TH.post(d, "change", "The planner rewrote its picture (#6)", seq=6, change="picture")
    for g, seq, shown in asks:
        _posted(d, g, seq, shown)
    _turn(d, 4, "gate", gates=[at])
    carded = _turn(d, 3, "handback")
    TH.add_proposal(d, TH.PLANNER, carded["id"], {"slug": "hold", "args": {"target": TARGET}, "level": "none", "why": SAW})
    TH.post(d, "operator", "And what is next?")


def build_wide(root: Path) -> Path:
    """The engagement at `root/client/wide`."""
    d = new_engagement(root / "client" / SLUG, SLUG, "client", mode="supervised")
    amend_engagement(d, admission="inventory", checklists=[], roe={"depth": "recon"},
                     scope={"in": [{"kind": "domain", "value": WILD}, {"kind": "host", "value": TARGET}]})
    with EventStore(d) as s:
        for kind, value in (("domain", WILD), ("host", TARGET)):
            s.apply({"kind": "scope.add", "section": "in", "entry_kind": kind, "value": value, "source": "engagement.yaml"})
        seed(s, WILD, TARGET)
        s.apply({"kind": "setting.set", "key": "roe.depth", "value": "recon"}, actor="operator")       # no target is made under it
        for n in range(1, 7):
            s.apply({"kind": "goal.set", "goal_kind": "result", "text": f"what question {n} of the client asks is answered with a record"},
                    actor="operator")
        for i in range(HOSTS):
            facts, ports = _reply(i)
            s.apply({"kind": "inventory.upsert", "asset": host(i), "cls": "in", "evidence": "a scope.in entry", "live": i < 175})
            if facts or ports:
                s.apply({"kind": "map.upsert_host", "host": host(i), "ports": ports, "facts": facts, "run": "ext-web"})
        running = _leads(s)
        _host_whole(s)
        _findings(s, d)
        _dead_ends(s)
        for g in ("G-1", "G-2"):
            s.apply({"kind": "goal.met", "id": g, "note": "read and handed over"}, actor="operator")
        first, second = (f["id"] for f in s.state["findings"] if f.get("severity") == "high")
        for a, b, via, fid in ((TARGET, "an account of the shop", "the reset form", first), ("an account of the shop", "the database", "its backup", second),
                               ("the database", "every customer's record", "a query", None)):
            chainlink(s, {"kind": "chainlink", "from": a, "to": b, "via": via, "status": "confirmed", **({"finding": fid} if fid else {})})
        _asks(s)
        s.apply_many([{"kind": "journal", "category": ("run", "operator")[i % 9 == 0], "text": f"line {i} of the journal: {DOUBTS[i % 4]}"}
                      for i in range(2000)])
    _thread(d)
    live_heartbeat(d, "paused", workers=[f"scout:{si}" for si in running], worker_status={f"scout:{si}": worker_status() for si in running},
                   pid=1, host="h")
    return d


if __name__ == "__main__":
    from fixtures.frozen import FROZEN_HARNESS
    from fixtures.writers import granted
    where = Path(sys.argv[1])
    with granted():
        print(build_wide(where / "engagements"))
    shutil.copy(FROZEN_HARNESS, where / "harness.yaml")
