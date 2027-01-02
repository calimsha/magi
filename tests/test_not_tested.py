"""What a run did not test (`state/not_tested.py`), as its three readers print it: the debrief lens, which the reporter's
digest is, the internal ledger document and the client's technical report."""
import re

import pytest
from fixtures.engyaml import edit_yaml, new_engagement
from fixtures.ledger_seed import (
    as_worker,
    attempt,
    deadend,
    each_line,
    finding_event,
    helper_session,
    lead_rows,
    mk,
    on_a_line,
    proof_checked,
    provided,
    ret,
    row,
    seed,
    spawn,
)
from fixtures.pipelines import known_table

from magi.engagement import deliverables as DL
from magi.engagement.profile import Audience
from magi.engagement.render import Selection, render
from magi.exec.pipelines import load_pipelines
from magi.state import EventStore
from magi.state import facets as FC
from magi.state import not_tested as NT
from magi.state import picks as PK
from magi.state import pipeline_runs as RN
from magi.state.views import spawn as SP
from magi.state.views import viewed

HOST, WORKER = "10.0.0.5", "worker:w1"
WEB = {"per": "port", "key": "443/tcp", "label": "443/tcp"}


def _host(path, *ports: str, type_: str = "lab") -> EventStore:
    """A ledger whose one host is worked by `WORKER`, its map entry holding `ports`."""
    s = mk(path, type_, "supervised" if type_ == "client" else "ctf")
    seed(s, HOST)
    s.apply({"kind": "map.upsert_host", "host": HOST, "scope_item": HOST, "ports": list(ports or ("443/tcp:https",))})
    spawn(s, HOST, worker_id=WORKER, binding="b", session_id="s1")
    return s


def _step(s, fact: str, *, phase: str = "recon", subject=None, shape: str = "names", si: str = HOST, **kw) -> str:
    """The step of fact `fact` opened on `si` as the scan opens one; its id."""
    s.apply({"kind": "facet.open", "scope_item": si, "declared": f"web-recon/{fact}",
             "subject": subject or {"per": "row", "key": "", "label": "the row"},
             "closes": {"fact": fact, "shape": shape, **kw}, "title": f"The {fact} step", "phase": phase, "do": "do it",
             "skill": "web-recon", "digest": "a" * 8}, actor="coordinator")
    return row(s, si)["facets"][-1]["id"]


def _answer(s, fid: str, value, si: str = HOST, worker: str = WORKER) -> str:
    """Facet `fid` answered `value` by the row's session `worker`; the evidence it names."""
    evidence = f"evidence/{fid.lower()}.txt"
    as_worker(s, {"kind": "facet.answer", "scope_item": si, "facet": fid, "value": value, "evidence": evidence}, worker)
    return evidence


def _sweep(s, value: str | None = None) -> tuple[str, str]:
    """The deeper look of the web port, answered `value` when given: its id and its evidence."""
    fid = _step(s, "silent-inputs", phase="sweep", subject=WEB, shape="one-of", values=["all", "partial", "blocked"])
    return fid, _answer(s, fid, value) if value else ""


def _lead(s, claim: str, site: str | None = None) -> str:
    as_worker(s, {"kind": "lead.add", "claim": claim, "saw": "a stack trace on a quote", **({"site": site} if site else {})},
              WORKER)
    return s.state["findings"][-1]["id"]


def _waits(s, si: str, worker: str, unless: str, **kw) -> None:
    """The dead end `worker` records on row `si`, closed until `unless`, naming a step the row holds."""
    held = _step(s, "read-back", phase="close-out", subject={"per": "goal", "key": "G-1", "label": "goal G-1"}, shape="text",
                 si=si)
    as_worker(s, deadend(si, unless=[unless], facets=[held], severity="high", **kw), worker)


def _debrief(s) -> list[str]:
    """The lines of the debrief's section, its title left out."""
    after = viewed(s, "debrief").split("\n-- Not tested --\n")[1]
    return re.split(r"\n\n-- |\nLISTENERS", after)[0].splitlines()


def _section(s, audience: Audience) -> str:
    """The section of the audience's report."""
    text = render(s, Selection(audience=audience))[-1].text
    return re.split(r"\n#{2,3} ", text.split("### Not tested\n")[1])[0]


def _under(lines: list[str], part: str) -> list[str]:
    """The lines of one part (`not_tested.PARTS`) of the one host's entry; none where it has no such part."""
    if (head := f"  {NT.PARTS[part]}:") not in lines:
        return []
    at = lines.index(head)
    return [x.strip() for x in lines[at + 1:next((n for n, x in enumerate(lines) if n > at and not x.startswith("    ")), None)]]


def _known(s) -> list[str]:
    """What the debrief says of the endpoints something other than a crawl names."""
    return [x for x in _under(_debrief(s), "runs") if "endpoint(s)" in x]


def _run(s, pipeline: str, row: str, status: str, **kw) -> None:
    s.apply({"kind": "pipeline.run", "scope_item": row, "pipeline": pipeline, "seed": f"{HOST}/32" if row == HOST else row,
             "status": status, **kw}, actor="coordinator")


def test_a_place_a_finding_or_a_lead_narrowed_the_work_to_is_named_with_what_came_of_it(tmp_path):
    s = _host(tmp_path)
    _sweep(s, "all")
    as_worker(s, finding_event(HOST, "read", "path-traversal", "high", fix_site="/download?file"), WORKER)
    s.apply({"kind": "finding.review", "id": "F-001", "verdict": "accept"})
    tried = _lead(s, "the login form takes a quote into its query", "/login?user")
    attempt(s, HOST, tried, "failed")
    open_ = _lead(s, "another account's order can be read by its number")
    left = NT.LEAD_SAID[PK.OPEN][1]
    assert each_line(_under(_debrief(s), "narrowed"), ("/download?file: ", NT.FINDING_SAID["accept"], f"[F-001; on {HOST}]"),
                     ("/login?user: ", left, "a quote into its query", "1 attempt(s)", f"[{tried}; on {HOST}]"),
                     (left, "another account's order", f"[{open_}; on {HOST}]"))


def test_a_lead_whose_row_no_session_took_reads_not_worked_until_one_does(tmp_path):
    s = _host(tmp_path)
    fid = _lead(s, "the login form takes a quote into its query", "/login?user")
    ret(s, HOST)
    (si,) = lead_rows(s, HOST, fid)
    said = "the login form takes a quote into its query"
    # until the leads of a host have rows of their own the host row owes this one
    s.apply({"kind": "coverage.set", "scope_item": HOST, "state": "untouched"})
    assert each_line(_under(_debrief(s), "narrowed"), ("/login?user: ", "not worked", said, f"[{fid}; on "))
    assert si.endswith(fid.lower())


def test_what_stayed_silent_is_named_where_no_deeper_look_was_in_force_or_one_stopped_short(tmp_path):
    bare = _host(tmp_path / "bare")
    assert len(_under(_debrief(bare), "silent")) == 1
    s = _host(tmp_path / "swept")
    fid, evidence = _sweep(s, "partial")
    attempt(s, HOST, fid, "advanced")
    assert each_line(_under(_debrief(s), "silent"), ("443/tcp: The silent-inputs step: ", "partial", "1 ", f"[{fid}; {evidence}]"))
    whole = _host(tmp_path / "whole")
    _, evidence = _sweep(whole, "all")
    attempt(whole, HOST, "a try of its own", "failed")
    _step(whole, "vhosts", subject=WEB)
    lines = _debrief(whole)
    assert _under(lines, "silent") == []
    assert [x for x in lines if "443/tcp: The silent-inputs step" in x and x.endswith(f"all [{evidence}]")]


def test_a_step_of_a_later_phase_left_or_done_in_part_is_no_silence(tmp_path):
    """What an account or a shell gave to try is said not done as such, in both readers' words; the silence of the inputs is
    the deeper look's alone."""
    s = _host(tmp_path, type_="client")
    _sweep(s, "all")
    tried = _step(s, "reuse-tried", phase="post-exploitation")
    rights = _step(s, "sudo-suid", phase="privilege-escalation", shape="one-of", values=["all", "partial"])
    evidence = _answer(s, rights, "partial")
    lines = _debrief(s)
    undone = f"The reuse-tried step: {NT.STEP_SAID[FC.OPEN]}"
    assert each_line(_under(lines, "later"), (undone, f"[{tried}]"), ("The sudo-suid step: ", "partial", f"[{rights}; {evidence}]"))
    assert _under(lines, "silent") == _under(lines, "recon") == []
    client = _section(s, "client")
    assert f"| {NT.PARTS['later']} | {undone} |" in client and NT.PARTS["silent"] not in client


def test_the_stages_that_named_the_deeper_look_and_left_nothing_are_counted(tmp_path):
    s = _host(tmp_path)
    fid, _ = _sweep(s)
    ret(s, HOST, ending="handback")
    spawn(s, HOST, worker_id="worker:w2", stage="unwritten", facets=[fid])
    ret(s, HOST, ending="handback")
    assert each_line(_under(_debrief(s), "silent"), ("443/tcp: The silent-inputs step: ", NT.STEP_SAID[FC.OPEN], "1 stage(s)", f"[{fid}]"))


def test_the_limits_of_the_recon_name_each_step_left_and_each_port_nothing_asked(tmp_path):
    s = _host(tmp_path, "443/tcp:https", "21/tcp:ftp:vsftpd:3.0.3", "445/tcp:microsoft-ds", "5432/tcp:postgresql", "6379/tcp:redis")
    _sweep(s, "all")
    hosts = _step(s, "vhosts", subject=WEB)
    zone = _step(s, "dns-zone", shape="one-of", values=["transferred", "refused"])
    as_worker(s, {"kind": "facet.waive", "scope_item": HOST, "facet": zone, "why": "absent", "reason": "no DNS there"}, WORKER)
    scan = _step(s, "tcp-scan", shape="one-of", values=["all", "partial"])
    evidence = _answer(s, scan, "partial")
    ports = {p: _step(s, "service-access", phase="foothold", subject={"per": "port", "key": f"{p}/tcp", "label": f"{p}/tcp"})
             for p in (21, 445, 5432, 6379)}
    _answer(s, ports[21], [])
    _answer(s, ports[445], ["a share listed to nobody"])
    _answer(s, ports[5432], [])
    lead = _lead(s, "the database takes its default account", "5432/tcp")
    undone = NT.STEP_SAID[FC.OPEN]
    limits = _under(_debrief(s), "recon")
    assert each_line(limits, ("443/tcp: The vhosts step: ", undone, f"[{hosts}]"),
                     ("The dns-zone step: ", NT.STEP_SAID[FC.WAITING], "no DNS there", f"[{zone}]"),
                     ("The tcp-scan step: ", "partial", f"[{scan}; {evidence}]"),
                     ("6379/tcp: The service-access step: ", undone, f"[{ports[6379]}]"), ("21/tcp: ", "ftp vsftpd 3.0.3"))
    # a lead a finding of another id proves still stands for its port, and its place is told by that finding alone
    proof = {"kind": "evidence_file", "ref": "evidence/db.txt", "marker": "postgres=# select 1"}
    as_worker(s, found := finding_event(HOST, "db", "default-account", fix_site="postgres:login", proof=proof), WORKER)
    proof_checked(s, found["draft"], proof)
    attempt(s, HOST, lead, "achieved", finding="F-002")
    assert _under(_debrief(s), "recon") == limits
    assert each_line(_under(_debrief(s), "narrowed"), ("postgres:login: ", NT.FINDING_SAID["pending"], f"[F-002; on {HOST}]"))


def test_the_accounts_the_host_was_worked_as_are_named(tmp_path):
    s = _host(tmp_path)
    worked = "  Worked as "
    assert len([x for x in _debrief(s) if x.startswith(worked) and "alice" not in x]) == 1
    provided(s, "alice")
    ref = "evidence/provided/alice.password"
    _step(s, "reuse-tried", phase="post-exploitation", subject={"per": "account", "key": ref, "label": "alice"})
    assert [x for x in _debrief(s) if x.startswith(worked)] == [f"{worked}alice [{ref}]"]
    kept = "loot/web01-Qx7Zp2Lm9Vt4Kd8s"                       # a file's name that reads as a secret: its step holds a digest
    s.apply({"kind": "cred.set", "cred": kept, "type": "token", "username": "bob", "found_on": HOST})
    _step(s, "reach", phase="post-exploitation", subject={"per": "account", "key": f"corp.test/{FC.subject_key(kept, kept)}", "label": "corp.test\\bob, corp.test\\cy"})
    token = "loot/api.key"                                     # a key that names no account is told so, never by its file
    s.apply({"kind": "cred.set", "cred": token, "type": "api-key", "found_on": HOST})
    _step(s, "own", phase="post-exploitation", subject={"per": "account", "key": token, "label": token})
    assert [x for x in _debrief(s) if x.startswith(worked)] == [
        f"{worked}alice [{ref}]; corp.test\\bob, corp.test\\cy [{kept}]; an account with no name recorded [{token}]"]


def test_a_route_that_waits_for_a_condition_is_parked_with_the_ways_to_it_whichever_row_holds_it(tmp_path):
    s = _host(tmp_path)
    fid = _lead(s, "the export signs with a guessable key", "/export?sig")
    ret(s, HOST)
    (si,) = lead_rows(s, HOST, fid)
    other = "worker:w2"
    spawn(s, si, worker_id=other, binding="b", session_id="s2")
    _waits(s, si, other, "the signing key is read", kind="transient", objective="forge the export's signature",
           failure_signature="the key is not known")
    as_worker(s, deadend(si), other)
    about = {"per": "deadend", "key": "DE-1", "label": "DE-1"}
    ways = _step(s, "condition-ways", phase="foothold", subject=about, si=si)
    evidence = _answer(s, ways, ["the backup share holds the key"], si, other)
    assert each_line(_under(_debrief(s), "parked"),
                     ("forge the export's signature: the key is not known", "(1) the signing key is read",
                      "The condition-ways step: the backup share holds the key", f"[DE-1; on {si}; {evidence}]"),
                     ("sqli on /login: waf 403", f"[DE-2; on {si}]"))
    regions = _step(s, "untested-regions", phase="foothold", subject={**about, "key": "DE-2", "label": "DE-2"}, si=si)
    _answer(s, regions, [], si, other)
    assert not any("DE-2; on" in x for x in _under(_debrief(s), "parked"))        # its tries left no region out


def test_a_lead_has_one_line_that_says_how_it_ended_and_tells_its_dead_end(tmp_path):
    """A lead tried to an end, waiting, left open or ruled out untried reads apart; its dead end is told on its line alone,
    unless the operator's reopening set it aside and the lead does not wait by it."""
    s = _host(tmp_path, type_="client")
    sites: list[str] = ["/spent", "/closed", "/waits", "/open", "/moot", "/bare", "/again", "/shut"]
    leads = {site: _lead(s, f"the claim of {site[1:]}", site) for site in sites}
    ret(s, HOST)
    rows = dict(zip(sites, lead_rows(s, HOST, *leads.values()), strict=True))
    for n, site in enumerate(("/spent", "/closed", "/waits", "/bare")):
        spawn(s, rows[site], worker_id=(worker := f"worker:l{n}"), binding="b", session_id=f"l{n}")
        said = {"objective": f"try {site[1:]}", "failure_signature": f"{site[1:]} answered 403"}
        if site != "/closed":
            attempt(s, rows[site], leads[site], "failed", actor=worker, exhausted=True)
        if site == "/spent":                            # its row's dead end names no lead
            as_worker(s, deadend(rows[site], **said), worker)
            step = _step(s, "untested-regions", phase="foothold", subject={"per": "deadend", "key": "DE-1", "label": "DE-1"},
                         si=rows[site])
            _answer(s, step, ["the body of F-001"], rows[site], worker)
        elif site != "/bare":
            as_worker(s, deadend(rows[site], "structural" if site == "/closed" else "transient", facets=[leads[site]], **said,
                                 **({"unless": ["the key is read"], "severity": "high"} if site == "/waits" else {})), worker)
        ret(s, rows[site])
    s.apply({"kind": "facet.rule", "scope_item": rows["/moot"],
             "rule_out": [{"id": leads["/moot"], "reason": "the form is a demo"}]}, actor="operator")
    spawn(s, rows["/again"], worker_id="worker:l4", binding="b", session_id="l4")
    for said, reopened in (("first", "/again"), ("second", "/waits")):
        as_worker(s, deadend(rows["/again"], facets=[leads["/again"]], objective=f"try {said}",
                             failure_signature=f"{said} answered 403"), "worker:l4")
        s.apply({"kind": "facet.rule", "scope_item": rows[reopened],
                 "reopen": [{"id": leads[reopened], "reason": "a new account"}]}, actor="operator")
    ret(s, rows["/again"])
    spawn(s, rows["/shut"], worker_id="worker:l5", binding="b", session_id="l5")
    attempt(s, rows["/shut"], leads["/shut"], "failed", actor="worker:l5", exhausted=True)
    as_worker(s, deadend(rows["/shut"], objective="try shut", failure_signature="shut is out of scope"), "worker:l5")
    s.apply({"kind": "deadend.condition", "deadend": "DE-6", "unless": "its host is in scope", "facet": leads["/shut"],
             "awaits": {"kind": "scope", "host": "shut.example.com"}, "severity": "high"}, actor="planner")
    ret(s, rows["/shut"])
    lines = _debrief(s)

    def refs(site: str, *more: str) -> str:
        return f"[{'; '.join((leads[site], f'on {rows[site]}', *more))}]"
    clear, waits = NT.LEAD_SAID[PK.CLEAR][1], NT.LEAD_SAID[PK.DORMANT][1]
    assert each_line(_under(lines, "tried"),
                     (f"/spent: {clear}", "the claim of spent; try spent: spent answered 403", "The untested-regions step: the body of F-001",
                      "1 attempt(s)", refs("/spent", "DE-1", "evidence/ft-1.txt")),
                     (f"/closed: {clear}", "the claim of closed; try closed: closed answered 403", refs("/closed", "DE-2")),
                     (f"/bare: {clear}", "the claim of bare", "1 attempt(s)", refs("/bare")),
                     (f"/again: {clear}", "the claim of again; try second: second answered 403", refs("/again", "DE-5")))
    assert each_line(_under(lines, "narrowed"),
                     (f"/waits: {waits}", "the claim of waits; try waits: waits answered 403", "(1) the key is read", "1 attempt(s)",
                      refs("/waits", "DE-3")),
                     ("/open: ", "not worked", "the claim of open", refs("/open")),
                     (f"/shut: {waits}", "the claim of shut; try shut: shut is out of scope", "(1) its host is in scope", "1 attempt(s)",
                      refs("/shut", "DE-6")))
    assert each_line(_under(lines, "parked"), ("/moot: ", "ruled out", "the claim of moot; the form is a demo", refs("/moot")),
                     ("try first: first answered 403", f"[DE-4; on {rows['/again']}]"))
    client = _section(s, "client")
    assert [client.count(f"{x} answered 403") for x in ("spent", "closed", "waits", "first", "second")] == [1] * 5
    assert on_a_line(client, f"| {NT.PARTS['tried']} | {clear} | /spent | the claim of spent; try spent: spent answered 403; ")
    assert "F-001" not in client


def _table(s, pipeline: str, counts: dict[str, int]) -> str:
    """A run of `pipeline` on the host's web port that ended well and left a table whose `state` column counts `counts`; its path."""
    path, digest = f"/workspace/recon/{pipeline}/table.tsv", "d" * 64
    s.apply({"kind": "artifact.recorded", "hash": digest, "artifact_kind": "table", "size": 90, "count": sum(counts.values()),
             "counts": counts, "name": path, "source": "job j2", "covers": [HOST],
             "rules": 1}, actor="coordinator")
    _run(s, pipeline, HOST, "started", subject="443/tcp", job="j2")
    _run(s, pipeline, HOST, "ended", subject="443/tcp", job="j2", exit=0, table=digest, path=path)
    return path


def test_the_same_line_of_two_accounts_is_one_row_of_the_clients_with_how_many_times(tmp_path):
    s = _host(tmp_path)
    refs = [f"evidence/provided/{who}.password" for who in ("alice", "bob")]
    for n, ref in enumerate(refs):
        provided(s, ref.split("/")[-1].split(".")[0])
        _probed(s, "443/tcp", f"j{n}", pipeline="app-react-as", code=1, cred=ref)
    _run(s, "ext-tls", HOST, "started", job="j9")
    _run(s, "ext-tls", HOST, "ended", job="j9", exit=1)
    said, tls = (f"{load_pipelines()[p].words} {NT.RUN_SAID['ended']}" for p in ("app-react-as", "ext-tls"))
    client, internal = _section(s, "client"), _section(s, "internal")
    assert "| Part | What | Where | Detail | Times |" in client
    assert client.count(said) == 1 and f"| {said} | 443/tcp | - | 2 |" in client
    assert f"| {tls} | - | - | 1 |" in client
    assert internal.count(said) == 2 and all(ref in internal for ref in refs) and "Times" not in internal


def test_a_run_that_did_not_end_well_and_the_lines_of_a_table_nothing_was_learnt_of_are_named(tmp_path):
    s = _host(tmp_path)
    _run(s, "ext-tls", HOST, "started", job="j1")
    _run(s, "ext-tls", HOST, "ended", job="j1", exit=1)
    path = _table(s, "ext-web", {"differs": 3, "same": 40, "not probed: changes state": 12, "blocked": 2})
    cut = f"{load_pipelines()['ext-tls'].words} {NT.RUN_SAID['ended']}"
    assert each_line(_under(_debrief(s), "runs"), (cut, "[ext-tls: ended 1]"),
                     ("443/tcp: ", "12 line(s) not probed: changes state, 2 line(s) blocked", f"[ext-web; {path}]"))
    client = _section(s, "client")
    assert cut in client and "12 line(s) not probed: changes state" in client
    assert "ext-" not in client and path not in client


def test_a_run_the_gateway_cut_is_told_with_the_hosts_it_refused_and_not_as_one_that_found_nothing(tmp_path):
    s = _host(tmp_path)
    _run(s, "ext-archive", HOST, "ended", exit=0, unreached=["web.archive.org"], reason=RN.refused(["web.archive.org"]))
    assert each_line(_under(_debrief(s), "runs"), (NT.RUN_SAID["ended"], "gateway", "web.archive.org", "`pod.extra_allow`"))
    client = _section(s, "client")
    assert NT.RUN_SAID["ended"] in client and "gateway" not in client


KNOWN = "host origin method path state"


def _probed(s, port: str, job: str, *, pipeline: str = "app-react", code: int = 0, **kw) -> None:
    _run(s, pipeline, HOST, "started", subject=port, job=job, **kw)
    _run(s, pipeline, HOST, "ended", subject=port, job=job, exit=code, **kw)


def test_the_endpoints_a_document_names_that_no_probe_as_nobody_asked_are_counted_by_port(tmp_path):
    """A table counts as asked on a port only by a probe as nobody that ended well there and started after it, in ledger
    order; what reading it left out is said too."""
    s = _host(tmp_path / "a", "443/tcp:https", "8080/tcp:http")
    known_table(s, HOST, "any", "source/api", KNOWN, f"{HOST}  GET /a known", f"{HOST}  GET /b known")
    for port, job in (("443/tcp", "j1"), ("8080/tcp", "j2")):
        _probed(s, port, job, pipeline="app-inputs")
    _probed(s, "443/tcp", "j3")
    _probed(s, "8080/tcp", "j4", code=1)
    assert each_line(_known(s), (f"2 endpoint(s) {NT.KNOWN_SAID['source']} ", "8080/tcp", "[source/api]")) and "443" not in _known(s)[0]
    known_table(s, HOST, "443", "served/api-docs", KNOWN, f"{HOST} https://{HOST} GET /c known")
    provided(s, "alice")
    _probed(s, "443/tcp", "j5", pipeline="app-react-as", cred="evidence/provided/alice.password")
    known_table(s, HOST, "any", "brief.md", KNOWN, f"{HOST}  GET /d known", f"{HOST}  GET  left_out:_reads_as_a_secret",
                f"{HOST}  GET  left_out:_unreadable")
    unread = ("2 endpoint(s) ", "left out", "1 reads as a secret, 1 unreadable", "[brief.md]")
    assert each_line(_known(s)[1:], (f"1 endpoint(s) {NT.KNOWN_SAID['served']} ", "443/tcp", "[served/api-docs]"), unread,
                     ("1 endpoint(s) ", "8080/tcp", "443/tcp", "[brief.md]"))
    _probed(s, "443/tcp", "j6")
    _probed(s, "8080/tcp", "j7")
    assert each_line(_known(s), unread)
    client = _section(s, "client")
    assert "2 endpoint(s) a document" in client
    assert not re.search(r"brief\.md|api-docs|source/api", client)


def test_endpoints_named_of_a_host_no_run_looked_at_and_of_no_other_target(tmp_path):
    """A host nothing ran on says so; the repository served there and the network around it have none of its tables."""
    s = mk(tmp_path)
    host, repo = "gitlab.acme.test", "https://gitlab.acme.test/team/app"
    s.apply({"kind": "scope.add", "section": "in", "entry_kind": "repo", "value": repo, "source": "operator"})
    seed(s, host, repo, "10.0.0.0/24")
    known_table(s, host, "443", "brief.md", KNOWN, f"{host} https://{host} GET /d known")
    known_table(s, "10.0.0.0", "any", "brief.md", KNOWN, "10.0.0.0  GET /d known")
    said = [x.strip() for x in _debrief(s) if "endpoint(s)" in x]
    assert each_line(said, ("1 endpoint(s) ", "443/tcp", "[brief.md]"))
    known_table(s, host, "any", "brief.md", KNOWN, f"{host}  GET /d known")
    assert len([x for x in _debrief(s) if "1 endpoint(s) " in x and "443/tcp" not in x]) == 1
    listed = {si: SP.spawn_brief(s.state, s.map, si, "scout").count("known endpoints, ") for si in (host, repo, "10.0.0.0/24")}
    assert listed == {host: 2, repo: 0, "10.0.0.0/24": 0}


def test_what_did_not_run_on_a_host_is_no_gap_of_the_repository_served_there(tmp_path):
    s = mk(tmp_path)
    host, repo = "gitlab.acme.test", "https://gitlab.acme.test/team/app"
    s.apply({"kind": "scope.add", "section": "in", "entry_kind": "repo", "value": repo, "source": "operator"})
    seed(s, host, repo)
    for si, at in ((host, "/login"), (repo, "src/app.py:1")):
        spawn(s, si, worker_id=f"worker:{at}", binding="b", session_id=at)
    _run(s, "ext-tls", host, "started", job="j1")
    _run(s, "ext-tls", host, "ended", job="j1", exit=1)
    assert "\n".join(_debrief(s)).count(f"{load_pipelines()['ext-tls'].words} {NT.RUN_SAID['ended']}") == 1


def _mapped(s, port: str, *hosts: int) -> None:
    for n in hosts:
        s.apply({"kind": "inventory.upsert", "asset": f"10.1.0.{n}", "cls": "unknown", "live": True})
        s.apply({"kind": "map.upsert_host", "host": f"10.1.0.{n}", "ports": [port], "run": "int-ports"})


def test_the_assets_that_never_became_a_target_are_counted_by_range_and_by_group_and_never_listed(tmp_path):
    """A group is a cluster of the list of hosts, said as the list says its first host; one no scan recorded anything on is in
    none and is counted apart. An asset is one the inventory or the map holds, and an address that a worked host holds was worked."""
    s = _host(tmp_path)
    net = "10.1.0.0/24"
    seed(s, net)
    _mapped(s, "22/tcp:ssh", 1, 2, 3)
    _mapped(s, "5432/tcp:postgresql", 11, 12)
    _mapped(s, "25/tcp:smtp", 31, 32, 33)
    _mapped(s, "9100/tcp:jetdirect", 50)
    s.apply({"kind": "inventory.upsert", "asset": "10.1.0.99", "cls": "unknown", "live": False})
    seed(s, "10.1.0.31")
    spawn(s, "10.1.0.31", worker_id="worker:w9")
    ret(s, "10.1.0.31")
    s.apply({"kind": "coverage.close", "scope_item": "10.1.0.31", "verdict": "clean"})
    s.apply({"kind": "map.upsert_host", "host": "10.1.0.31", "addresses": ["10.1.0.32"]}, actor="coordinator")
    s.apply({"kind": "map.upsert_host", "host": "10.1.0.60"}, actor="coordinator")
    _run(s, "int-ssh", net, "empty")
    seed_step = {"per": "seed", "key": "", "label": "the seed"}
    smb, ports = (s.apply({"kind": "facet.open", "scope_item": net, "declared": f"external-methodology/{run}",
                           "subject": seed_step, "closes": {"record": "run"}, "run": run, "title": title, "phase": "recon",
                           "do": "do it", "skill": "external-methodology", "digest": "a" * 8}, actor="coordinator")
                  and row(s, net)["facets"][-1]["id"]
                  for run, title in (("int-smb", "The SMB services read"), ("int-ports", "The ports scanned")))
    s.apply({"kind": "facet.rule", "scope_item": net, "rule_out": [{"id": smb, "reason": "too loud here"}]}, actor="operator")
    lines = [x.strip() for x in _debrief(s)]
    at, told = lines.index("Networks and wildcards"), {h.host: h.stands for h in s.ranking().hosts}
    ranges = [re.sub(r"(int|ext):[0-9a-f]{12}", "CLUSTER", x) for x in lines[at + 1:at + 9]]
    counted = "7 host(s) in 4 group(s)"
    assert each_line(ranges, (f"{net}: 11 asset(s) found, 9 seen live, 2 worked",),
                     (f"The SMB services read: {NT.STEP_SAID[FC.RULED_OUT]}", "too loud here", f"[{smb}]"),
                     (f"The ports scanned: {NT.STEP_SAID[FC.OPEN]}", f"[{ports}]"), (NT.RUN_SAID["empty"], "[int-ssh: empty]"),
                     (counted, "1 of the groups", "2 host(s) are in no group"),
                     ("none of 3 hosts", "3 seen", told["10.1.0.1"], "[CLUSTER; 10.1.0.1]"),
                     ("none of 2 hosts", "2 seen", told["10.1.0.11"], "[CLUSTER; 10.1.0.11]"),
                     ("2 of 3 hosts", f"2 {NT.VERDICT_SAID['clean']}", "1 seen", told["10.1.0.31"], "[CLUSTER; 10.1.0.31]"))
    client = _section(s, "client")
    assert counted in client
    assert "10.1.0.1 " not in client and not re.search(r"int:[0-9a-f]{12}|int-ssh", client)


def test_a_group_found_on_the_way_is_told_to_the_client_without_the_pipeline_that_found_it(tmp_path):
    """The hosts lie in the client's range by their addresses, and no entry of the scope names them: the client reads their
    group without their names."""
    s = _host(tmp_path, type_="client")
    seed(s, "10.1.0.0/24")
    for n in (60, 61):
        name = f"vpn{n}.partner.test"
        s.apply({"kind": "inventory.upsert", "asset": name, "cls": "unknown", "resolves_to": [f"10.1.0.{n}"], "run": "ext-tls"})
        s.apply({"kind": "map.upsert_host", "host": name, "facts": [{"what": "os", "value": "FreeBSD 14"}], "run": "ext-tls"})
    [first] = [h for h in s.ranking().hosts if h.host == "vpn60.partner.test"]
    assert first.told == f"{first.band.says}; found by ext-tls"
    client = _section(s, "client")
    assert first.band.says in client
    assert "ext-tls" not in client and "partner.test" not in client


def test_a_flag_hunt_that_left_nothing_says_so_in_one_line(tmp_path):
    s = _host(tmp_path)
    _sweep(s, "all")
    assert each_line(_debrief(s), (HOST,))
    assert _section(s, "internal").split() == _debrief(s)[0].split()


def test_the_checklists_named_are_those_a_step_of_which_was_opened_on_the_target(tmp_path):
    d = new_engagement(tmp_path / "acme", "acme", "client", mode="supervised")
    with edit_yaml(d / "engagement.yaml") as doc:
        doc["checklists"] = ["web-recon", "internal-methodology", "cloud-aws-methodology"]
    with EventStore(d) as s:
        seed(s, HOST, "10.0.0.6")
        assert _debrief(s).count("  Checklists applied: none") == 2
        for si, checklist in ((HOST, "web-recon"), ("10.0.0.6", "internal-methodology")):
            s.apply({"kind": "facet.open", "scope_item": si, "declared": f"{checklist}/a-step", "title": "A step",
                     "subject": {"per": "row", "key": "", "label": "the row"}, "closes": {"fact": "a-step", "shape": "names"},
                     "phase": "recon", "do": "do it", "skill": checklist, "digest": "a" * 8}, actor="coordinator")
        assert [x for x in _debrief(s) if "Checklists" in x] == [
            "  Checklists applied: web-recon", "  Checklists applied: internal-methodology"]
        client, internal = (render(s, Selection(audience=a))[-1].text for a in ("client", "internal"))
    assert re.findall(r"Lists of steps applied: (.+)\.", client) == ["web recon", "internal methodology"]
    assert re.findall(r"Lists of steps applied: (.+)\.", internal) == ["web-recon", "internal-methodology"]


@pytest.mark.security
def test_the_clients_section_holds_what_the_ledgers_does_and_no_name_of_the_ledgers_own(tmp_path):
    """R6: what the internal document says of a host is in the client's by words and place, with no id, row, pipeline or pod
    path; a worker's text holding one is withheld and said to be."""
    s = _host(tmp_path, "443/tcp:https", "21/tcp:ftp", type_="client")
    provided(s, "alice")
    ref = "evidence/provided/alice.password"
    helper_session(s, "scout", HOST)
    _step(s, "as-account", phase="foothold", subject={"per": "account", "key": ref, "label": "alice"})
    _sweep(s, "blocked")
    _answer(s, _step(s, "vhosts", subject=WEB), ["admin.acme.example"])
    fid = _lead(s, "the login form takes a quote into its query", "/login?user")
    other = _lead(s, f"what {fid} read in evidence/app.js is a key of FT-1", "/app.js:key")
    _run(s, "ext-tls", HOST, "started", job="j1")
    _run(s, "ext-tls", HOST, "ended", job="j1", exit=1)
    waits = [{"kind": "right", "host": "api.acme.example", "account": "svc-export"}]        # a report tells the sentence alone
    _waits(s, HOST, WORKER, "the filter is off", awaits=waits)

    def check(internal: str, client: str, *refs: str) -> None:
        refs = (*refs, fid, other, "FT-2", "DE-1", ref, "ext-tls", "evidence/ft-2.txt", "web-recon")
        assert [x for x in refs if x not in internal] == [] and [x for x in refs if x in client] == []
        assert not re.search(r"(?i)\bft-\d|#f-|\bde-\d|evidence/", client)
        assert DL.held("client", client, "acme-app-v2") == () and "svc-export" not in internal + client
        for said in ("/login?user | the login form takes a quote into its query", "443/tcp", "answered blocked", "| 21/tcp |",
                     "alice", "443/tcp: The vhosts step", "sqli on /login: waf 403; reopens when (1) the filter is off",
                     "the automated reading of certificates did not complete"):
            assert said in client, said
        assert client.count("a lead, ") == internal.count("a lead, ") == 2
        assert "/app.js:key | _not printed: it holds a reference internal to the assessment_" in client
    check(_section(s, "internal"), _section(s, "client"))
    ret(s, HOST)
    (si, _) = lead_rows(s, HOST, fid, other)
    spawn(s, si, worker_id="worker:w2", binding="b", session_id="s2")
    _waits(s, si, "worker:w2", "the token is read", awaits=waits)
    check(_section(s, "internal"), _section(s, "client"), si)


def test_every_shipped_pipeline_says_what_its_run_is_without_naming_it():
    known = load_pipelines()
    assert [p.name for p in known.values() if not p.words] == []
    assert [p.name for p in known.values() if any(n in p.words for n in known)] == []
