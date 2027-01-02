"""The properties of what is kept of a secret (`docs/security.md`: C1, C2, C3), on the paths a run has: tool
calls, the run's prompts and log, the operator's pages."""
import json
import sqlite3
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing

import pytest
from fixtures.accounts import CredRig
from fixtures.autoingest import ROW, Worker
from fixtures.commands import operator_ctx
from fixtures.coordinator import CLEAN, lab, on_row, role_script, run_to_end
from fixtures.engyaml import scaffolded
from fixtures.gate_rig import SI
from fixtures.ledger_seed import helper_session, seed, spawn
from fixtures.pod import GuiPod, MemoryPod, needs
from fixtures.runtime import fake_hub  # noqa: F401 -- `leaked` serves its sessions from the in-memory hub
from fixtures.surfaces import LEAK, PROVIDED, SAID, leaked
from fixtures.worker import context_of, mcp_over, text_caller, tools_of

from magi.commands import execute
from magi.engagement.render import Selection, render
from magi.engagement.render import inventory as INV
from magi.exec import pipelines as PL
from magi.state import DB_NAME, EventStore
from magi.state import replies as RP
from magi.state import rows as RW
from magi.state.views import viewed

# ---------------------------------------------------------------- C1: a credential is a reference

REPO = "https://git.example/app"
ROWS = {"lab": ("host", SI), "client": ("host", SI), "bugbounty": ("host", SI), "osint": ("domain", "acme.test"),
        "codeaudit": ("repo", REPO)}            # each engagement type, with a target its scope takes
# Values a worker may hold: one no detector reads as a secret, a hash, one beside a reference, a key's text. Built at
# run time where a scanner would take one for a leak.
VALUES = {"password": "Winter2026", "hash": "31d6cfe0d16ae931b73c59d7e0c089c0", "beside a reference": "loot/a.txt Winter2026",
          "key": "-----BEGIN OPENSSH " + "PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAA\n-----END OPENSSH " + "PRIVATE KEY-----"}


@pytest.fixture(params=ROWS)
def sessions(request, tmp_path):
    """(ledger, pod, target, `session(role)`) of an engagement of each type: `session` gives a handler's or screen
    helper's served tools by name."""
    kind, target = ROWS[request.param]
    commit = {"commit": "0" * 40} if kind == "repo" else {}
    d = scaffolded(tmp_path, request.param, "supervised", scope={"in": [{"kind": kind, "value": target, **commit}]})
    s, pod = EventStore(d), GuiPod(tmp=str(tmp_path))
    s.apply({"kind": "scope.add", "section": "in", "entry_kind": kind, "value": target, "source": "engagement.yaml",
             **commit})
    seed(s, target)
    spawn(s, target, worker_id="worker:w1")
    helper_session(s, "screen", target)
    s.apply({"kind": "deadend.add", "target": target, "objective": "read the export", "failure_signature": "401", "deadend_kind": "transient",
             "unless": ["a token of the export"], "awaits": [{"kind": "judgement"}], "facet": "export", "severity": "high"})

    def session(role: str):
        mcp = mcp_over(context_of(d, role, "w1" if role == "handler" else "screen-1", store=s, scope_item=target), pod)
        call = text_caller(mcp)
        return {name: lambda name=name, **given: call(name, **given) for name in tools_of(mcp)}
    yield s, pod, target, session
    s.close()


def _places(target: str) -> list[tuple[str, str, str, dict]]:
    """(role, tool, argument, the other arguments) for each argument of a worker's tool that takes a credential's
    reference."""
    new = {"type": "password", "username": "svc", "found_on": target}
    return [
        ("handler", "record_cred", "cred", new),
        ("handler", "record_cred", "derived_from", {"cred": "loot/session.txt", "type": "token", "found_on": target}),
        ("handler", "record_chainlink", "credential", {"end": {"host": target, "level": "logs-in"}, "via": "ssh"}),
        ("handler", "record_cred", "cred", {"common": True}),
        ("handler", "gate_request", "cred", {"kind": "account-exclusive", "next_step": "a second login ends the first"}),
        ("handler", "lease_account", "cred", {}),
        ("screen", "record_cred", "cred", new),
        ("screen", "gui_rdp", "password_ref", {"host": target, "username": "svc"}),
        ("screen", "gui_vnc", "password_ref", {"host": target}),
        ("handler", "record_met", "cred", {"deadend": "DE-1", "condition": 1}),
    ]


@pytest.mark.security
@pytest.mark.parametrize("value", VALUES.values(), ids=VALUES)
def test_c1_a_value_given_where_a_reference_belongs_is_refused_on_every_type_and_repeated_by_nothing(sessions, value):
    """C1: a value in a reference's place, read as a secret or not, is refused, records and starts nothing and is not
    repeated."""
    s, pod, target, session = sessions
    head, places = s.state["last_seq"], _places(target)
    tools = {role: session(role) for role in ("handler", "screen")}
    for role, tool, field, others in places:
        if tool not in tools[role]:
            assert (tool, target) == ("lease_account", REPO)         # a repository's session leases no account
            continue
        if field == "password_ref" and value.startswith("loot/"):    # there it is the name of a file, blanks and all
            continue
        said = tools[role][tool](**{field: value, **others})
        assert said.startswith("REFUSED: "), (tool, field, said)
        assert not [part for part in value.splitlines() if part in said], (tool, field, said)
    assert s.log.events(head) == [] and pod.jobs == [] and pod.saved == {}
    for role, tool, field, others in places[:3]:
        assert not tools[role][tool](**{field: "loot/svc.txt", **others}).startswith(("REFUSED", "ERROR")), (tool, field)
    assert {c["cred"]: c["found_on"] for c in s.state["cred_approvals"]} == {
        "loot/svc.txt": target, "loot/session.txt": target}
    assert [link["credential"] for link in s.state["attack_chain"]] == ["loot/svc.txt"]


@pytest.mark.security
@needs("flock")
def test_c1_the_access_a_run_showed_of_a_share_is_recorded_under_a_reference_or_a_fixed_word(tmp_path, monkeypatch):
    """C1: under the credential's reference once the ledger holds one of that user, else `authenticated`; never the
    name or password given."""
    w = Worker(tmp_path, monkeypatch)
    csv = w.fixture("smb.csv", f'Host,Share,Privs,Comment\n{ROW},SYSVOL,READ_ONLY,"Logon server share"\n')
    w.tool("smbmap", f'o=; while [ $# -gt 0 ]; do [ "$1" = --csv ] && o=$2; shift; done; cp {csv} "$o"\n')

    def listed(out: str) -> list[str]:
        w.call("exec", command=f"smbmap -H {ROW} -u noah.b -p {VALUES['password']} --csv recon/{out}.csv")
        [host] = w.st.state["shares"]
        return [a["identity"] for share in host["shares"] for a in share["access"]]
    assert listed("before") == ["authenticated"]
    assert "noah.b" not in json.dumps(w.st.log.events(kinds=("shares.upsert",)))
    assert w.call("record_cred", cred="loot/noah.txt", type="password", username="noah.b", found_on=ROW).startswith("cred ")
    w.st.apply({"kind": "account.set", "cred": "loot/noah.txt", "status": "approved"}, actor="operator")
    assert listed("after") == ["authenticated", "loot/noah.txt"]
    assert VALUES["password"] not in json.dumps(w.st.log.events())


@pytest.mark.security
def test_c1_a_reference_that_reads_as_a_secret_is_withheld_by_a_refusal_its_gate_and_the_accounts_of_a_brief(tmp_path):
    """C1: a `ref:` id shaped as a key is told as withheld, never shown."""
    key, other = "AKIA" + "IOSFODNN7EXAMPLE", "AKIA" + "IOSFODNN8EXAMPLE"
    rig = CredRig(tmp_path)
    try:
        call = rig.tools()
        rig.record(call, f"ref:{key}", "token", username="svc-token")
        rig.record(call, f"ref:{other}", "password", username="qa1", test_account=True)
        login = f"curl -s -u svc-token:x http://{SI}/"
        refused = call("exec", command=login)
        [asked] = rig.gates("cred-use")
        rig.operator("deny")
        blocked = call("exec", command=login)
        assert "hard block" in blocked
        rig.passes()
        waits = call("exec", command=login.replace("svc-token", "qa1"))
        rig.operator("approve", f"ref:{other}")
        rig.passes()
        accounts = [ln for ln in viewed(rig.store, "spawn-brief", SI).splitlines() if "ACCOUNT" in ln]
        assert accounts
        for text in (refused, asked["next_step"], blocked, waits, "\n".join(accounts)):
            assert "(reference withheld)" in text and key not in text and other not in text, text
    finally:
        rig.close()


@pytest.mark.security
@pytest.mark.parametrize("type_", ["lab", "client"])
def test_c1_what_met_a_dead_end_names_a_credential_by_its_reference_and_withholds_one_that_reads_as_a_secret(tmp_path, type_):
    """C1: in the reply to the worker and to the operator, the row's brief and the internal report. A type that gates
    secrets records no such reference, so it has none to withhold."""
    key = "AKIA" + "IOSFODNN7EXAMPLE"
    d = lab(tmp_path, mode="supervised", type_=type_)
    refs = {"DE-1": "evidence/export.token", **({"DE-2": f"ref:{key}"} if type_ == "lab" else {})}
    with EventStore(d) as s:
        seed(s, SI)
        spawn(s, SI, worker_id="worker:w1")
        call = text_caller(mcp_over(context_of(d, "handler", "w1", store=s), MemoryPod()))
        for de, ref in refs.items():
            s.apply({"kind": "deadend.add", "target": SI, "objective": f"read export {de}", "failure_signature": "401", "deadend_kind": "transient",
                     "unless": ["a token of the export"], "awaits": [{"kind": "judgement"}], "facet": de, "severity": "high"})
            s.apply({"kind": "cred.set", "cred": ref, "type": "token", "found_on": SI})
        said = [call("record_met", deadend="DE-1", condition=1, cred=refs["DE-1"])]
        if type_ == "lab":
            said.append(execute(operator_ctx(d, s), "met", {"deadend": "DE-2", "condition": "1", "cred": refs["DE-2"]}))
        texts = ["\n".join(said), viewed(s, "spawn-brief", SI), render(s, Selection(audience="internal"))[-1].text]
    for text in texts:
        assert "met by credential evidence/export.token" in text, text
        assert ("met by credential (reference withheld)" in text) is (type_ == "lab"), text
    assert not [ln for text in texts for ln in text.splitlines() if "met by" in ln and key in ln]


REFUSED = {         # a call refused with a password among its arguments: in place of a reference, or in a sentence
    "a reference": ("record_cred", {"cred": VALUES["password"], "type": "password", "found_on": SI}),
    "a sentence": ("record_lead", {"claim": f"the admin password is {VALUES['password']}", "saw": "the login page",
                                   "for_class": "nope"}),
}


@pytest.mark.security
@pytest.mark.parametrize("type_", ["lab", "client"])
@pytest.mark.parametrize(("tool", "given"), REFUSED.values(), ids=REFUSED)
def test_c1_a_value_a_tool_refused_reaches_neither_the_ledger_nor_the_next_session_when_its_session_is_stopped(
        tmp_path, type_, tool, given):
    """C1: the next binding reads the refused call as its tool and reason, without the password it held."""
    d, value = lab(tmp_path, mode="supervised", type_=type_), VALUES["password"]

    def stopped(call: dict) -> dict:
        def works() -> list[str]:
            with EventStore(d) as s:
                ctx = context_of(d, "handler", call["worker_id"], store=s)
                said = text_caller(mcp_over(ctx, MemoryPod()))(tool, **given)
                assert said.startswith("REFUSED: ") and value not in said
                return list(ctx.journal)
        with ThreadPoolExecutor(1) as thread:                    # a tool call runs a loop of its own
            return {"status": "refusal", "error": "declined", "journal": thread.submit(works).result()}
    script, calls = role_script("handler", stopped, CLEAN)
    run_to_end(d, script, wait_for_operator=False)
    assert len(calls) == 2 and f"{tool}(…) → REFUSED: " in calls[1]["extra"]
    with EventStore(d) as s:
        holding = [e["kind"] for e in s.log.events() if value in json.dumps(e)]
    assert (holding, value in calls[1]["extra"]) == ([], False)


# ---------------------------------------------------------------- C3: what the harness writes and keeps is redacted

POD_PAGES = ("/file?path=evidence/", "/file?path=jobs/", "/frags/jobs", "/frags/exchange?", "/tabs/intel?sub=artifacts&artifact=")
EVERYWHERE = {"the session's journal", "the result of a batch", "the audit trail"}      # redacted on every type


@pytest.mark.security
@needs("tmux", "flock")
@pytest.mark.parametrize("type_", ["client", "bugbounty", "lab"])
def test_c3_a_secret_is_on_every_surface_a_session_works_from_and_in_nothing_a_type_that_gates_them_keeps(
        tmp_path, monkeypatch, type_):
    """C3: sessions see it as written; what a secret-gating type keeps holds none, a lab's all but the `EVERYWHERE`
    three. A provided account's value is in none."""
    got = leaked(tmp_path, monkeypatch, type_)
    assert not [name for name, text in {**got.kept, **got.worked}.items() if "quokka" not in text]
    assert [name for name, text in {**got.worked, **got.raw}.items() if LEAK not in text] == []
    holding = {name for name, text in got.kept.items() if LEAK in text}
    if type_ == "lab":
        assert holding == got.kept.keys() - EVERYWHERE
    else:
        assert holding == set() and LEAK not in got.events
        assert [name for name, text in got.pages.items() if LEAK in text and not name.startswith(POD_PAGES)] == []
    assert {p for p in POD_PAGES if any(LEAK in text for name, text in got.pages.items() if name.startswith(p))} == set(POD_PAGES)
    assert len(got.pages) > 40 and "logged in with ***" in got.kept["coordinator.log"]
    assert [name for name, text in {**got.kept, **got.worked, **got.pages}.items() if PROVIDED in text] == []


@pytest.mark.security
def test_c3_the_journal_of_a_call_that_ran_masks_what_either_redaction_reads_in_its_arguments(tmp_path):
    """C3: on a lab too, the line a session's journal keeps of a call that ran masks a password a command line carries
    and one a sentence shows beside its account, and keeps the other words."""
    rig = CredRig(tmp_path)
    try:
        ctx = context_of(rig.d, "handler", store=rig.store)
        call = text_caller(mcp_over(ctx, rig.pod))
        assert not call("exec", command=f"sshpass -p {LEAK} ssh root@{SI} id").startswith("REFUSED: ")
        assert not call("skill_search", query=f"admin / {LEAK} works").startswith("REFUSED: ")
        ran, asked = ctx.journal
        assert f"ssh root@{SI} id" in ran and "admin / " in asked and " works" in asked
        assert LEAK not in ran + asked
    finally:
        rig.close()


def test_c3_the_gate_that_quotes_a_command_shows_its_statement_and_not_the_password_in_it(tmp_path):
    """G3 and C3: on a lab too, the bulk delete's gate masks the password, and its approval runs the command."""
    rig = CredRig(tmp_path)
    try:
        call = rig.tools()
        line = f"mysql -h {SI} -u app -e \"DELETE FROM users WHERE password = '{LEAK}' OR 1=1\""
        assert not rig.runs(call, line)
        [gate] = rig.gates("destructive")
        assert "DELETE FROM users WHERE password =" in gate["next_step"] and "OR 1=1" in gate["next_step"]
        assert LEAK not in json.dumps(gate)
        rig.operator("approve")
        assert rig.runs(call, line)
    finally:
        rig.close()


@pytest.mark.security
def test_c3_a_password_named_in_prose_stays_in_the_record_it_was_written_in_and_a_key_is_refused(tmp_path):
    """C2 and C3, their limit: a password only the words beside it name stays in a record and the brief; a key is
    refused."""
    d = lab(tmp_path, mode="supervised", type_="client")
    with EventStore(d) as s:
        seed(s, SI)
        spawn(s, SI, worker_id="worker:w1")
        call = text_caller(mcp_over(context_of(d, "handler", store=s), MemoryPod()))
        key, saw = "AKIA" + "IOSFODNN7EXAMPLE", "a page of the portal"
        assert "literal secret" in call("record_lead", claim=f"the key {key} works", saw=saw, topic="credential")
        assert not call("record_lead", claim=SAID, saw=saw, topic="credential").startswith("REFUSED: ")
        on_row(d, "order", text=SAID)
        assert LEAK in viewed(s, "spawn-brief", SI)
        [lead, order] = s.log.events(kinds=("lead.add", "order.add"))
        assert lead["claim"] == SAID and LEAK not in order["text"] and "quokka" in order["text"]


# ---------------------------------------------------------------- C2: what the ingest cuts before the ledger judges

TITLE = "Reset 5f4dcc3b5aa765d6" + "1d8327deb882cf99"


def probe(port: int, **more) -> str:
    """A line of `httpx -json` on ROW's `port`: a 200 that names two technologies, with `more`."""
    return json.dumps({"timestamp": "2026-12-26T10:00:00Z", "url": f"https://{ROW}:{port}", "input": ROW, "status_code": 200,
                       "failed": False, "title": "Orders", "webserver": "nginx", "tech": ["Nginx", "PHP"], **more})


def held(st) -> str:
    """Every row of every table of the ledger `st`, as SQL."""
    with closing(sqlite3.connect(st.dir / DB_NAME)) as conn:
        return "\n".join(conn.iterdump())


@pytest.mark.security
@pytest.mark.parametrize("path", ["the job's end", "ingest_file"])
def test_c2_a_scanned_host_keeps_all_but_the_text_that_reads_as_a_secret_and_is_said_to_have_lost_it(
        tmp_path, monkeypatch, path):
    """C2: a client's ledger never holds the title, and says it was left out; an owner that gates nothing keeps it."""
    def ingested(w: Worker) -> str:
        w.fixture("out.json", "\n".join([probe(443, title=TITLE), probe(8443)]))
        if path == "ingest_file":
            w.call("exec", command=f"cp {w.home}/out.json kept.json")
            return w.call("ingest_file", path="kept.json", format="httpx-json")
        return w.call("exec", command=f"cp {w.home}/out.json recon/httpx.json")
    w = Worker(tmp_path / "client", monkeypatch, type_="client", mode="supervised")
    said = ingested(w)
    assert f"1 of {ROW}" in said and "secret-looking text" in said and TITLE[6:] not in said, said
    (host,) = RW.hosts(w.st.map)
    assert [p["port"] for p in host["ports"]] == [443, 8443]
    first, second = (RP.fact_parts("httpx", f["value"]) for f in host["facts"])
    assert (first["status"], first["tech"], first["server"]) == ("200", "Nginx;PHP", "nginx")
    assert first["title"].startswith("left out") and second["title"] == "Orders"
    assert TITLE[6:] not in held(w.st)
    if path != "ingest_file":
        assert any(f"1 of {ROW}" in entry for entry in w.journal())
    w.st.apply({"kind": "inventory.upsert", "asset": ROW})
    w.st.apply({"kind": "map.upsert_host", "host": ROW, "run": "ext-web", "source": host["facts"][0]["source"],
                "confidence": host["facts"][0]["confidence"],
                "facts": [{k: f[k] for k in ("what", "value", "method")} for f in host["facts"]]})      # as a run leaves it
    (host,) = RW.hosts(w.st.map)
    told = INV.document(w.st)
    assert told is not None
    reply = next(x for x in told.text.splitlines() if f"{ROW}:443" in x)
    assert "status `200`" in reply and "Nginx, PHP" in reply and "title `left out" in reply and TITLE[6:] not in told.text
    ingested(w)
    assert RW.hosts(w.st.map)[0]["facts"] == host["facts"]
    lab_ = Worker(tmp_path / "lab", monkeypatch)
    assert "secret-looking" not in ingested(lab_)
    assert TITLE in held(lab_.st)


HEX = TITLE[6:]
NMAP = (f'<nmaprun><host><status state="up"/><address addr="{ROW}" addrtype="ipv4"/><ports><port protocol="tcp" portid="22">'
        f'<state state="open"/><service name="ssh" product="{HEX}" version="9.6"/></port></ports>'
        f'<os><osmatch name="{HEX}"/></os></host></nmaprun>')
CUTS = {        # a scanner's file, how many texts of it are left out, and what the host's ports and facts hold after
    "an item of a list": ("httpx-json", probe(443, tech=["Nginx", HEX, "PHP"]), 1,
                          [("https", None)], {"tech": "Nginx;left out: reads as a secret;PHP", "title": "Orders"}),
    "a title with a comma": ("httpx-json", probe(443, title=f"Welcome, 7 {HEX}"), 1,
                             [("https", None)], {"title": "left out: reads as a secret", "server": "nginx"}),
    "a URL's path in a fact's name": ("httpx-json", probe(443, url=f"https://{ROW}/{HEX}"), 1, [("https", None)],
                                      {"status": "200", "title": "Orders"}),
    "a fact's name that is no URL": ("nuclei-jsonl", json.dumps({"template-id": HEX, "info": {"name": "x"}, "type": "tcp",
                                     "host": f"{ROW}:22", "matched-at": f"{ROW}:22"}), 1, [(None, None)], None),
    "a port's product and an os": ("nmap-xml", NMAP, 2, [("ssh", "9.6")], None),
}


@pytest.mark.security
@pytest.mark.parametrize("case", CUTS)
def test_c2_the_smallest_piece_of_an_observation_that_reads_as_a_secret_goes(tmp_path, monkeypatch, case):
    """C2: each such piece goes alone and is counted, and no table holds it."""
    fmt, text, gone, ports, parts = CUTS[case]
    w = Worker(tmp_path, monkeypatch, type_="client", mode="supervised")
    w.fixture("out", text)
    said = w.call("exec", command=f"cp {w.home}/out recon/out")
    assert said.splitlines()[-1].startswith(f"ingested: {fmt} 1 host 1 port") and f"({gone} of {ROW})" in said, said
    (host,) = RW.hosts(w.st.map)
    assert [(p["service"], p["version"]) for p in host["ports"]] == ports and not host["os"]
    facts = [RP.fact_parts("httpx", f["value"]) for f in host["facts"]]
    assert facts == [] if parts is None else parts.items() <= facts[0].items()
    assert HEX not in held(w.st)


RUN = "9fK2xQ7mZp4LrT8w"           # reads as a secret beside what stands around it, and not alone
LEFT = "left%20out:%20reads%20as%20a%20secret"
URLS = {        # a URL a scan asked, and the name its fact stands under
    "its path": (f"/in/{HEX}/a.js", f"/in/{LEFT}/a.js"),
    "a value of its query": (f"/in?a=1&key={HEX}", f"/in?a=1&key={LEFT}"),
    "its last path beside the fact's value": (f"/cb/{RUN}", f"/cb/{LEFT}"),
    "two of its paths": (f"/{HEX}/b/{HEX[::-1]}", f"/{LEFT}/b/{LEFT}")}


@pytest.mark.security
@pytest.mark.parametrize("case", URLS)
def test_c2_a_url_that_reads_as_a_secret_keeps_its_fact_under_its_origin_and_its_value_and_its_origin_alone_is_asked(
        tmp_path, monkeypatch, case):
    """C2: the URL's secret piece gives way to words saying so; the fact keeps its value and a detection scan asks
    the origin."""
    path, kept = URLS[case]
    gone = kept.count(LEFT)
    w = Worker(tmp_path, monkeypatch, "scout", type_="client", mode="supervised")
    origin = f"https://{ROW}"
    w.fixture("web", probe(443, url=origin + path, location=f"{origin}/{HEX}"))
    w.fixture("nuclei", json.dumps({"template-id": "tech-detect", "info": {"name": "Tech"}, "type": "http", "host": ROW,
                                    "template": "http/technologies/tech-detect.yaml", "matched-at": origin + path}))
    said = w.call("exec", command=f"cp {w.home}/web recon/web; cp {w.home}/nuclei recon/nuclei")
    assert f"({gone + 1} of {ROW}; {gone} of {ROW})" in said or f"({gone} of {ROW}; {gone + 1} of {ROW})" in said, said
    (host,) = RW.hosts(w.st.map)
    facts = {f["what"].replace("%3D", "="): f["value"] for f in host["facts"]}
    assert set(facts) == {origin + kept, f"nuclei:tech-detect {origin}{kept}"}
    web = RP.fact_parts("httpx", facts[origin + kept])
    assert (web["status"], web["title"], web["redirect"]) == ("200", "Orders", f"{origin}/left out: reads as a secret")
    assert not any(secret in held(w.st) for secret in (HEX, HEX[::-1], RUN))
    hosts = PL.Seed("hosts", RW.HOSTS, members=frozenset({ROW}))
    assert w.ctx.scope is not None
    built = PL._build(PL.load_pipelines()["ext-detect"], PL.Given(hosts, w.ctx.scope, hosts=[host]), (), w.ctx.scope)
    assert (built.items, built.skipped) == ((origin,), 0)


@pytest.mark.security
def test_c2_a_reply_of_a_target_whose_name_reads_as_a_secret_is_recorded_whole_and_a_secret_beside_the_name_goes(
        tmp_path, monkeypatch):
    """C2: the ingest reads a text beside the targets' names, as the ledger's gate does: a URL on such a host and its
    redirect there stay, and the title beside them that is a secret goes."""
    name = f"{HEX[::-1]}.acme.test"
    w = Worker(tmp_path, monkeypatch, "scout", scope=(f"host {ROW}", f"host {name}"), type_="client", mode="supervised")
    w.fixture("out", probe(443, url=f"https://{name}", location=f"https://{name}/in", title=HEX))
    said = w.call("exec", command=f"cp {w.home}/out recon/out")
    (host,) = RW.hosts(w.st.map)
    ((what, value),) = [(f["what"], RP.fact_parts("httpx", f["value"])) for f in host["facts"]]
    assert (what, value["redirect"]) == (f"https://{name}", f"https://{name}/in")
    assert value["title"].startswith("left out") and HEX not in held(w.st) and "1 secret-looking text" in said
