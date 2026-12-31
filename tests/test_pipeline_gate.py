"""The `pipeline` gate of ADR-0032's default-credentials pipeline (`ext-default-login`): the operator alone decides
it, an approval covers one run on the endpoint set it named, and a denial is final for the seed.
And the `probe` gate, which the scan policy alone decides: what a probe pipeline sends, in the requests file the
real `curl` runs against a server on loopback, and what `app_react.jq`, run by the real `jq`, says of the replies."""
import html
import http.server
import math
import re
import subprocess
import threading
from collections import Counter
from collections.abc import Callable, Iterator, Mapping
from contextlib import contextmanager
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from email.message import Message
from functools import partial
from pathlib import Path
from typing import Any, cast
from unittest.mock import Mock
from urllib.parse import unquote, urlsplit

import pytest
from fixtures.engyaml import engagement
from fixtures.pipelines import JobPod, answered, left_table, pipeline_file, scope, scope_of, scout, ships
from fixtures.profiles import shipped
from fixtures.scope import scope_check
from fixtures.worker import caller, mcp_over, refused_text, tool_text, worker_ctx
from pydantic import ValidationError
from test_pipelines import acme_ledger, built

from magi.engagement.models import Probe, Roe, ScanPolicy
from magi.engagement.profile import OwnerProfile, scan_in_force
from magi.exec.pipelines import (
    PROBED_CHARS,
    PROBED_MAX,
    PROBED_NAMES,
    Built,
    Given,
    PipelineError,
    Plan,
    Policy,
    _build,
    gate_refusal,
    load_pipeline,
    load_pipelines,
    load_probes,
    pipelines_dir,
    plan,
    policy_in_force,
    requests_file,
    resolve_seed,
    run_dirs,
    run_input,
)
from magi.exec.programs import PROGRAMS
from magi.exec.service import ExecError
from magi.mcp import loginguard as LG
from magi.mcp import tools_pipelines as TP
from magi.mcp.refusal import RateWaits, ToolRefused
from magi.state import access as AC
from magi.state import gate_ask as GA
from magi.state import gates as GT
from magi.state import pipeline_runs as RN

GATED = Policy(ScanPolicy(default_credentials="gated"), tags=("exposure", "default-login"),
               excluded=("intrusive",))
SEED = "10.0.0.0/24"
ROW = SEED                       # the row of `scout`'s session
STEP = GT.pipeline_step("ext-default-login", SEED)
JENKINS = "http://10.0.0.30:8080"


def with_product(ctx):
    """`acme_ledger` plus a Jenkins and a FreeSWITCH whose logins may be tried, an SSH port with a product and a web
    port with none."""
    acme_ledger(ctx.store)
    ships(ctx.store, ROW, "10.0.0.30", JENKINS)
    ships(ctx.store, ROW, "10.0.0.33", "10.0.0.33:8021", product="freeswitch")
    for h, port in (("10.0.0.30", "8080:http:Jenkins:2.4"), ("10.0.0.31", "443:https"), ("10.0.0.32", "22:ssh:OpenSSH")):
        ctx.store.apply({"kind": "map.upsert_host", "host": h, "ports": [port], "run": "int-ports"})


def gates(ctx) -> list[dict]:
    return [g for g in ctx.store.state["gates"]["open"] if g["kind"] == "pipeline"]


def session(tmp_path, pod: JobPod | None = None):
    pod, ctx = pod if pod is not None else JobPod(), scout(tmp_path, GATED, row=ROW)
    with_product(ctx)
    call = caller(mcp_over(ctx, pod))
    return pod, ctx, lambda: call("pipeline_start", pipeline="ext-default-login", seed=SEED)


def products(ctx, *addresses: str) -> None:
    """A Jenkins on port 8080 of each of `addresses`, as a census records it."""
    for a in addresses:
        ships(ctx.store, ROW, a, f"http://{a}:8080")


def test_the_input_holds_the_endpoints_of_a_product_whose_login_may_be_tried_and_says_which_it_leaves(tmp_path):
    """A session's record of a product or a login to try adds none; an endpoint not to be tried, or tried, is left."""
    _, _, _, b = built(tmp_path, "ext-default-login", SEED)
    assert b.items == () and b.dropped == 0
    ctx = scout(tmp_path / "p", GATED, row=ROW)
    with_product(ctx)
    for run, value in (("ext-detect", "none tried, product tomcat"), (None, "none tried, product tomcat, to-try tomcat")):
        ctx.store.apply({"kind": "map.upsert_host", "host": "10.0.0.34", **({"run": run} if run else {}), "facts": [
            {"what": "https://10.0.0.34/", "value": "status 200, tech Tomcat", "method": "httpx"},
            {"what": "default-login https://10.0.0.34", "value": value, "method": "nuclei"}]})
    answered(ctx.store, "10.0.0.34", "https://10.0.0.34/", reply="status 200, tech Tomcat")
    s = resolve_seed(scope_of(ctx), SEED)

    def read(name: str) -> Built:
        p = load_pipelines()[name]
        return run_input(ctx.store, scope_of(ctx), p, s, s.listed)
    web, tcp = read("ext-default-login"), read("int-default-login")
    assert (web.items, web.asked, web.logins, web.untried) == ((JENKINS,), (f"{JENKINS} (jenkins)",), 2, ("https://10.0.0.34", "https://10.0.0.5:8443"))
    assert (tcp.asked, tcp.untried) == (("10.0.0.33:8021 (freeswitch)",), ("10.0.0.20:445", "10.0.0.32:22", "10.0.0.5:22", "10.0.0.5:3306"))
    ctx.store.apply({"kind": "map.upsert_host", "host": "10.0.0.30", "run": "ext-default-login", "facts": [
        {"what": f"default-login {JENKINS}", "value": "tried once, asked jenkins", "method": "nuclei"}]})
    assert read("ext-default-login").items == ()


def test_the_policy_refuses_a_default_credentials_pipeline_until_the_seeds_gate_is_decided():
    p = load_pipelines()["ext-default-login"]
    assert "approves its gate" in (gate_refusal(p, GATED, False) or "")
    assert gate_refusal(p, GATED, False, "approved") is None
    assert "final" in (gate_refusal(p, GATED, False, "denied") or "")
    assert "default_credentials: off" in (gate_refusal(p, Policy(), False, "approved") or "")


@pytest.mark.security
def test_s5_a_default_credential_check_keeps_its_own_rate_whatever_the_web_scans_run_at():
    """S5: a client's web scans run at 50 requests a second, its default-credential checks at 5; setting one leaves
    the other."""
    owner = shipped()["client"].owner
    checks = [load_pipelines()[n] for n in ("ext-default-login", "int-default-login")]

    def rates(**scan: float) -> tuple[int, set[int]]:
        policy = policy_in_force(engagement("client", owner.default_mode, roe={"scan": scan}), owner, ())
        return policy.rate(load_pipelines()["ext-web"].rate), {policy.rate(p.rate) for p in checks}

    assert rates() == (50, {5})
    assert rates(http_rps=400) == (400, {5}) and rates(http_rps=2) == (2, {5})
    assert rates(login_rps=1) == (50, {1})


def most(command: str) -> str:
    """The bound a run's `command` gives the program that counts logins."""
    found = re.search(r"/services[.]tsv (\S+) ", command)
    assert found is not None
    return found[1]


@pytest.mark.security
def test_s5_the_bound_of_one_accounts_logins_is_the_target_owners_and_no_settings(tmp_path):
    """S5: the target owner alone bounds one account's logins: two for a client or a program, unbounded for a lab.
    An owner that says nothing has a client's bound; no engagement file sets one."""
    detect = load_pipelines()["ext-detect"]

    def bound(owner: OwnerProfile) -> str:
        policy = policy_in_force(engagement("client", "supervised"), owner, ("exposure",))
        items = Built((JENKINS,), fingerprints=((JENKINS, "http", ("jenkins",)),), services={JENKINS: ("10.0.0.30:8080",)})
        return most(plan(detect, resolve_seed(scope(), SEED), items, scope(), policy).command)
    owners = {prof.owner.directory: prof.owner for prof in shipped().values()}
    assert {name: bound(owner) for name, owner in owners.items()} == {"clients": "2", "programs": "2", "labs": "inf", "own": "inf"}
    silent = {k: v for k, v in owners["labs"].model_dump().items() if k != "account_logins"}
    assert bound(OwnerProfile.model_validate({**silent, "account_logins": None})) == "2"           # the key left empty
    assert bound(OwnerProfile.model_validate(silent)) == "2" == most(
        plan(detect, resolve_seed(scope(), SEED), Built((JENKINS,)), scope(), Policy()).command)
    for held in ({"account_logins": 9}, {"scan": {"account_logins": 9}}):
        with pytest.raises(ValidationError):
            engagement("client", "supervised", roe=held)


@pytest.mark.security
def test_g3_an_approval_covers_the_numbers_of_logins_its_gate_showed_and_the_run_sends_no_more(tmp_path):
    """G3: on a lab the gate shows the counted logins and no bound. Counted anew, the yes lapses and the new
    numbers are asked; approved, the run is held to them."""
    pod, ctx = JobPod(), scout(tmp_path, replace(GATED, account_logins=math.inf), row=ROW)
    with_product(ctx)

    def counted(logins: int, of_account: int) -> None:
        ctx.store.apply({"kind": "map.upsert_host", "host": "10.0.0.30", "run": "ext-detect", "facts": [
            {"what": f"default-login {JENKINS}", "method": "nuclei",
             "value": f"none tried, product jenkins, to-try jenkins, logins {logins}, of-account {of_account}"}]})

    def asked() -> tuple[int, int]:
        refused_text(start())
        [g] = gates(ctx)
        assert g["status"] == "pending"
        ctx.store.apply({"kind": "gate.decide", "scope_item": ROW, "next_step": STEP, "status": "approved"}, actor="operator")
        return g["facts"]["logins_each"], g["facts"]["logins_account"]
    start = lambda: caller(mcp_over(ctx, pod))("pipeline_start", pipeline="ext-default-login", seed=SEED)
    counted(56, 40)
    assert asked() == (56, 40)
    counted(60, 44)
    assert asked() == (60, 44) and pod.jobs == []
    assert "job j1" in tool_text(start()) and most(pod.jobs[0][0]) == "44" and " 44 60 " in pod.jobs[0][0]


@pytest.mark.security
def test_c7_a_check_for_default_logins_counts_for_every_account_of_a_host_and_starts_where_one_has_room(tmp_path, monkeypatch):
    """C7: its logins are counted before its job starts, for each account of the host, since only the pod's templates tell which
    it tries. The program is told what the limit leaves a host and which names it may not try. With no room anywhere the start
    waits for a window that ends soon, and spends no approval."""
    pod, ctx, _ = session(tmp_path)
    monkeypatch.setattr(ctx, "exec", pod)
    p, terms = load_pipelines()["ext-default-login"], lambda: LG.Terms.of(ctx.roe, False)

    def start() -> str:
        return TP.start(TP.PipelineTools(ctx), p)

    def approved() -> None:
        with pytest.raises(ToolRefused, match="A gate is open"):
            start()
        ctx.store.apply({"kind": "gate.decide", "scope_item": ROW, "next_step": STEP, "status": "approved"}, actor="operator")
    ctx.roe = Roe.model_validate({"logins": {"tries": 3, "minutes": 15}, "reserved_accounts": ["admin@10.0.0.30", "svc@elsewhere"]})
    approved()
    assert "job j1" in start()
    [told] = [text for path, text in pod.files.items() if path.endswith("/services.tsv")]
    assert told.rstrip("\n").split("\t") == [JENKINS, "10.0.0.30:8080,10.0.0.30=2", "10.0.0.30\\admin", "admin", "admin@10.0.0.30",
                                             "elsewhere\\svc", "svc@elsewhere"]          # its own `svc` is none of `elsewhere`'s
    assert [(e["realm"], e["accounts"]) for e in ctx.store.log.events(kinds=("login.try",))] == [("10.0.0.30", {AC.ANY: 2})]
    # a worker's next login there as anybody is the third
    assert LG.places(ctx.store, terms(), ["10.0.0.30", "10.0.0.31"])["10.0.0.30"].room == 1
    assert LG.reserve(ctx.store, terms(), [LG.own(["10.0.0.30"], {"someone": 1})], partial(LG.count, ctx)) is None
    ctx.store.apply({"kind": "pipeline.run", "scope_item": ROW, "pipeline": p.name, "seed": SEED, "status": "ended", "job": "j1", "exit": 1})
    ships(ctx.store, ROW, "10.0.0.30", "http://10.0.0.30:9090")
    approved()
    with pytest.raises(RateWaits, match="until"):
        start()
    ctx.roe = Roe.model_validate({"logins": {"tries": 3, "minutes": 1440}})
    with pytest.raises(ToolRefused) as far:                         # nothing waits a day for it
        start()
    assert not isinstance(far.value, RateWaits) and len(pod.jobs) == 1
    ctx.roe = Roe.model_validate({"logins": {"tries": 3, "minutes": 15}})
    monkeypatch.setattr(LG, "clock", lambda: datetime.now(UTC) + timedelta(minutes=16))
    assert "job j2" in start()


SITE, HELD = "https://app.acme.test", "https://10.0.0.60"                    # one service, by its name and by its address


@pytest.mark.security
@pytest.mark.parametrize(("first", "second", "together"), [
    ("domain", "range", True), ("range", "domain", True), ("domain", "range", False), ("range", "domain", False)])
def test_s5_a_service_two_seeds_reach_is_tried_under_the_first_that_starts_and_the_other_is_asked_what_is_left(
        tmp_path, first, second, together):
    """S5: a site and its address are one service, asked under the first start alone; the other seed's gate names what
    is left, and with nothing left none opens. A start the pod refuses takes nothing."""
    ctx, pod = scout(tmp_path, GATED, row=ROW), JobPod()
    ctx.store.apply({"kind": "coverage.set", "scope_item": "*.acme.test", "state": "untouched"}, actor="operator")
    ctx.store.runs.upsert_session(worker_id="scout-2", role="scout", binding="b", session_id="y", status="working", scope_item="*.acme.test")
    ctx.store.apply({"kind": "inventory.upsert", "asset": "app.acme.test", "run": "ext-resolve", "resolves_to": ["10.0.0.60"]})
    under = {"range": (ctx, SEED), "domain": (replace(ctx, scope_item="*.acme.test", worker_id="scout-2"), "*.acme.test")}

    def found(which: str) -> None:
        for host, endpoint in {"range": (("10.0.0.60", HELD), ("10.0.0.30", JENKINS)), "domain": (("app.acme.test", SITE),)}[which]:
            ships(ctx.store, under[which][1], host, endpoint)

    def start(which: str) -> str:
        return tool_text(caller(mcp_over(under[which][0], pod))("pipeline_start", pipeline="ext-default-login", seed=under[which][1]))

    def approve(which: str) -> None:
        ctx.store.apply({"kind": "gate.decide", "scope_item": under[which][1], "status": "approved",
                         "next_step": GT.pipeline_step("ext-default-login", under[which][1])}, actor="operator")
    for which in (first, second) if together else (first,):
        found(which)
    for which in (first, second) if together else (first,):
        assert "A gate is open" in start(which)
        approve(which)
    started, pod.job_start = pod.job_start, Mock(side_effect=ExecError("the pod is gone"))
    assert "the pod is gone" in start(first)
    pod.job_start = started
    assert "job j1" in start(first)
    if not together:
        found(second)
    said = start(second)
    assert len(pod.jobs) == 1 and ("no input" in said) is (second == "domain"), said
    if second == "range":
        [g] = [g for g in gates(ctx) if g["status"] == "pending"]
        assert g["facts"]["endpoints"] == [f"{JENKINS} (jenkins)"]
        approve(second)
        assert "job j2" in start(second)


def test_a_seed_with_no_product_endpoint_opens_no_gate(tmp_path):
    pod, ctx = JobPod(), scout(tmp_path, GATED, row=ROW)
    acme_ledger(ctx.store)
    ships(ctx.store, ROW, "10.0.0.33", "10.0.0.33:8021", product="freeswitch")
    text = refused_text(caller(mcp_over(ctx, pod))("pipeline_start", pipeline="ext-default-login", seed=SEED))
    assert "no input" in text and gates(ctx) == [] and pod.jobs == []


def test_a_policy_that_is_not_gated_refuses_without_opening_a_gate(tmp_path):
    pod, ctx = JobPod(), scout(tmp_path, Policy(ScanPolicy(default_credentials="off")), row=ROW)
    with_product(ctx)
    text = refused_text(caller(mcp_over(ctx, pod))("pipeline_start", pipeline="ext-default-login", seed=SEED))
    assert "default_credentials: off" in text and gates(ctx) == [] and pod.jobs == []


@pytest.mark.security
def test_s3_under_recon_a_check_for_default_logins_opens_no_gate_and_an_approval_given_before_starts_none(tmp_path):
    """S3: under `recon` nothing starts and his yes stays unspent; under `testing` the start asks him first."""
    pod, ctx, start = session(tmp_path)

    def depth(value: str) -> None:
        ctx.store.apply({"kind": "setting.set", "key": "roe.depth", "value": value}, actor="operator")
    depth("recon")
    assert "waits for testing" in refused_text(start()) and gates(ctx) == []
    depth("testing")
    assert "A gate is open" in refused_text(start()) and [g["status"] for g in gates(ctx)] == ["pending"]
    ctx.store.apply({"kind": "gate.decide", "scope_item": ROW, "next_step": STEP, "status": "approved"}, actor="operator")
    depth("recon")
    assert "waits for testing" in refused_text(start()) and pod.jobs == []
    depth("testing")
    assert "job j1" in tool_text(start()) and len(ctx.store.log.events(kinds=("gate.open",))) == 1


def test_a_gate_pending_on_another_endpoint_set_asks_again_on_the_set_the_input_holds(tmp_path):
    pod, ctx, start = session(tmp_path)
    refused_text(start())
    products(ctx, "10.0.0.40")
    refused_text(start())
    [g] = gates(ctx)
    assert g["status"] == "pending" and g["facts"]["endpoints"] == [f"{JENKINS} (jenkins)", "http://10.0.0.40:8080 (jenkins)"]
    assert {(x["label"], x["value"]) for x in GA.shown(g)} >= {("Logins at most, an endpoint", "2"), ("Logins at most, an account name at one service", "2"), ("Endpoints", "2")}
    assert pod.jobs == [] and len(ctx.store.log.events(kinds=("gate.open",))) == 2


# ---------------------------------------------------------------------------------------------- the ledger's rules

def test_a_pipeline_gate_covers_the_endpoint_set_it_named_and_no_other():
    many = [f"10.0.0.{n}:8080" for n in range(10, 40)]                 # 30: more than the gate shows
    facts = GT.pipeline_gate(ROW, "ext-default-login", SEED, many)["facts"]
    assert (facts["count"], facts["endpoints"]) == (30, many[:GT.PIPELINE_ENDPOINTS_SHOWN])
    assert GT.covers(facts, reversed(many))
    assert not GT.covers(facts, [*many[:-1], "10.0.0.99:8080"])          # the same count and endpoints shown
    assert not any(GT.covers(facts, other) for other in (many[:-1], [*many, "10.0.0.99:8080"], many[:20]))
    assert not GT.covers({k: v for k, v in facts.items() if k != GT.PIPELINE_DIGEST}, many)


def test_two_endpoint_sets_that_join_to_one_text_name_different_facts():
    head = [f"10.0.0.{n}:8080" for n in range(10, 30)]                 # 20: the gate shows these and no more
    a, b = [*head, "z1", "z2\nz3"], [*head, "z1\nz2", "z3"]
    fa, fb = (GT.pipeline_gate(ROW, "ext-default-login", SEED, x)["facts"] for x in (a, b))
    assert fa["count"] == fb["count"] == 22 and fa["endpoints"] == fb["endpoints"]
    assert fa[GT.PIPELINE_DIGEST] != fb[GT.PIPELINE_DIGEST]
    assert GT.covers(fa, a) and not GT.covers(fa, b) and GT.covers(fb, b) and not GT.covers(fb, a)


# ---------------------------------------------------------------------------------------------- the probe

# a probe pipeline as `app-react` is one: its steps, its list of values and its comparison are the shipped ones
REACT = """name: t-react
description: Sends each input a crawl listed one value a class and compares what it answers.
stage: census
range: any
contacts: target
input: web
gate: probe
rate: http_rps
probes: app-react.probes
first: [document, source, described, form, link, script, string, discovery]
steps:
  - run: curl -q -sS --rate {rate}/s -K {requests} > {work}/replies.tsv 2> {work}/curl.log
    tolerate: true
  - run: jq -rRn --rawfile order {order} -f FILTER {work}/replies.tsv > {out}/reactions.tsv
""".replace("FILTER", str(PROGRAMS["app_react"]))
CLASSES = ("quote", "traversal", "template", "number", "callback", "mixed")
COLUMNS = ("host", "origin", "method", "path", "param", "class", "state", "base_status", "base_length", "status", "length",
           "time", "seen")


def seen(path: str, params: str = "", query: str = "", method: str = "GET", origin: str = "http://10.0.0.5", **more: str
         ) -> dict[str, str]:
    """A line of an inputs table, by column."""
    return {"host": "10.0.0.5", "origin": origin, "method": method, "path": path, "query": query, "params": params,
            "data": "", "seen": "link", "from": "", "status": "200", "length": "10", **more}


def probing(tmp_path: Path, rows: list[dict[str, str]], probe: Probe = "safe") -> Plan:
    """The run of a probe pipeline on the inputs `rows` under scan policy `probe`, the pod at 172.17.0.2."""
    p = load_pipeline(shipped_beside(tmp_path / "content"))
    check = scope("host 10.0.0.5")
    check.self_source = lambda: {"172.17.0.2", "fd00::2"}
    return plan(p, resolve_seed(check, "10.0.0.5"), Built(("x",), rows=tuple(rows)), check,
                Policy(ScanPolicy(http_rps=1000, probe=probe)), root=tmp_path / "content")


def shipped_beside(root: Path, text: str = REACT) -> Path:
    """`text` as a pipeline file of `root`, with the shipped list of values beside it."""
    path = pipeline_file(root, "t-react", text)
    (root / "app-react.probes").write_text((pipelines_dir() / "app-react.probes").read_text())
    return path


def file_of(run: Plan, name: str) -> str:
    return run.files[f"{run.work}/{name}"]


def ran_in(run: Plan, tmp_path: Path) -> list[dict[str, str]]:
    """The lines of `reactions.tsv` once the run's own command ended, by the real `curl` and `jq`, `/workspace` under
    `tmp_path`."""
    here = str(tmp_path / "pod")
    for path, text in run.files.items():
        f = Path(path.replace("/workspace", here, 1))
        f.parent.mkdir(parents=True, exist_ok=True)
        f.write_text(text)
    subprocess.run(["bash", "-c", run.command.replace("/workspace", here)], check=True, timeout=60)
    head, *lines = (Path(run.out.replace("/workspace", here, 1)) / "reactions.tsv").read_text().splitlines()
    assert tuple(head.split("\t")) == COLUMNS
    return [dict(zip(COLUMNS, line.split("\t"), strict=True)) for line in lines]


@contextmanager
def site(answer: Callable[[str, bytes], tuple[int, bytes]] = lambda path, body: (200, b"ok"),
         headers: list[Message] | None = None) -> Iterator[tuple[str, list[tuple[str, str, str, bytes]]]]:
    """A web server on loopback: its origin, and the (method, target, Host, body) of every request it was sent, whose
    headers go to `headers` where a test reads them."""
    got: list[tuple[str, str, str, bytes]] = []

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            body = self.rfile.read(int(self.headers.get("content-length") or 0))
            got.append((self.command, self.path, self.headers["host"], body))
            if headers is not None:
                headers.append(self.headers)
            status, text = answer(self.path, body)
            self.send_response(status)
            self.send_header("content-length", str(len(text)))
            self.end_headers()
            self.wfile.write(text)
        do_POST = do_DELETE = do_PUT = do_GET

        def log_message(self, format: str, *args: object) -> None: ...
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        yield f"http://127.0.0.1:{server.server_port}", got
    finally:
        server.shutdown()
        server.server_close()


@pytest.mark.security
def test_s5_a_probe_sends_nothing_under_off_and_under_each_level_the_methods_it_names_whatever_named_the_input(
        tmp_path, monkeypatch):
    """S5: `off` sends nothing, `safe` GET alone, `forms` GET and POST, `all` every method; an input left out says
    why. No run sends more than PROBED_MAX inputs."""
    known = {"t-react": load_pipeline(shipped_beside(tmp_path / "served"))}
    monkeypatch.setattr(TP, "load_pipelines", lambda: known)
    pod, ctx = JobPod(), scout(tmp_path / "off", Policy(ScanPolicy(probe="off")), row=ROW)
    with_product(ctx)
    text = refused_text(caller(mcp_over(ctx, pod))("pipeline_start", pipeline="t-react", seed=SEED))
    assert "probe: off" in text and "roe.scan.probe" in text and pod.jobs == [] and pod.files == {}
    assert gate_refusal(known["t-react"], Policy(ScanPolicy(probe="safe")), False) is None

    values, sent = 2 + len(CLASSES), {}
    with site() as (origin, got):
        rows = [seen("/item", "id", "id=7", origin=origin), seen("/invoices/{id=42}", "id", origin=origin, seen="document"),
                seen("/buy", "item,n", method="POST", origin=origin, status=""),
                seen("/items", "name,qty", method="POST", data='{"qty":1,"name":"x"}', origin=origin, seen="described"),
                seen("/items/{id=1}", "id", method="DELETE", origin=origin, seen="source"),
                seen("/items/{id=1}", "id,q", method="PUT", data="q=a%26b", origin=origin, seen="script")]
        levels: tuple[Probe, ...] = ("safe", "forms", "all")
        for probe in levels:
            sent[probe] = ran_in(probing(tmp_path / probe, rows, probe), tmp_path / probe), got[:]
            got.clear()
    # the input that answered 200 is asked once more after each twentieth request
    counts = {probe: Counter(m for m, *_ in requests) for probe, (_, requests) in sent.items()}
    left = {probe: [line["method"] for line in lines if line["state"].startswith("not probed")] for probe, (lines, _) in sent.items()}
    posts = (2 + 2 * len(CLASSES)) * 2
    assert counts == {"safe": {"GET": 2 * values}, "forms": {"GET": 2 * values + 2, "POST": posts},
                      "all": {"GET": 2 * values + 3, "POST": posts, "DELETE": values, "PUT": 2 + 2 * len(CLASSES)}}
    assert left == {"safe": ["POST", "POST", "DELETE", "PUT"], "forms": ["DELETE", "PUT"], "all": []}
    assert {line["state"] for line in sent["safe"][0] if line["method"] != "GET"} == {"not probed: changes state"}
    asked = {(m, path, body) for m, path, _, body in sent["all"][1]}
    assert {("GET", "/invoices/42", b""), ("GET", "/invoices/%27", b""), ("GET", "/invoices/..%2F", b""),
            ("POST", "/buy", b"item=&n="), ("POST", "/buy", b"item=%27&n="),
            ("POST", "/items", b'{"qty":1,"name":"x"}'), ("POST", "/items", b'{"qty":1,"name":"\'"}'),
            ("POST", "/items", b'{"qty":"99999999999999999999","name":"x"}'), ("DELETE", "/items/%27", b""),
            ("PUT", "/items/1", b"q=a%26b"), ("PUT", "/items/%27", b"q=a%26b"), ("PUT", "/items/1", b"q=%27")} <= asked

    many = [seen(f"/{n}", method="POST" if n % 2 else "GET") for n in range(2 * PROBED_MAX + 2)]
    order = [line.split("\t") for line in file_of(probing(tmp_path / "many", many), "order.tsv").splitlines()]
    assert [line[6] for line in order if line[3] == "GET"] == [""] * PROBED_MAX + ["over the bound"]


@pytest.mark.security
def test_s5_a_body_and_a_session_are_the_requests_own_and_no_text_of_a_body_is_an_option(tmp_path):
    """S5, S1: whatever a JSON body holds is the body, never an option of the request. One that is no JSON object, or
    holds a character no line does, is not sent."""
    account = tmp_path / "alice.headers"
    account.write_text("Cookie: sid=alice\n")
    headers: list[Message] = []
    data = '{"note":"a\\nurl = \\"http://evil.test/\\"","\\ud800":"\\t\\\\"}'
    with site(headers=headers) as (origin, got):
        row = seen("/n", "note", method="POST", data=data, origin=origin)
        for session in (None, str(account)):
            text, order = requests_file([row], [("quote", "'")], "forms", session, "", "Name")
            (tmp_path / "requests.curl").write_text(text)
            subprocess.run(["curl", "-q", "-sS", "-K", str(tmp_path / "requests.curl")], check=True, capture_output=True, timeout=60)
    assert {body for *_, body in got} == {data.encode(), data.replace('a\\nurl = \\"http://evil.test/\\"', "'").encode()}
    assert {path for _, path, *_ in got} == {"/n"} and len(got) == 6 and order.endswith("\t\tlink\n")
    assert {h["content-type"] for h in headers} == {"application/json"}
    assert [h["cookie"] for h in headers] == [None] * 3 + ["sid=alice"] * 3
    assert {h["user-agent"] for h in headers} == {"Name"}
    for body in ('{"a":', "{a}", '{"a":1}\nurl = "http://evil.test/"', "a=1\nb", "a=\x1b"):
        text, order = requests_file([seen("/n", "a", method="POST", data=body)], [("quote", "'")], "all", None, "", "Name")
        assert text == "" and order.count("\n") == 1 and order.split("\t")[6] == "unreadable", body


@pytest.mark.security
@pytest.mark.parametrize("session", [None, "/workspace/loot/alice.txt"])
def test_s5_no_level_and_no_account_sends_an_upload_or_a_socket_anything(session):
    """S5: a line marked as an upload or a socket is sent no request under any level, and the order file says why."""
    rows = [seen("/avatar", "caption,pic", method="POST", state="upload"), seen("/import", "f", method="GET", state="upload"),
            seen("/live", "room", state="socket"), seen("/files", "f", method="PUT", state="upload", seen="described")]
    for probe in ("safe", "forms", "all"):
        text, order = requests_file(rows, [("quote", "'")], probe, session, "", "Name")
        assert text == "" and [line.split("\t")[6] for line in order.splitlines()] == [
            "uploads a file", "uploads a file", "a socket", "uploads a file"]


@pytest.mark.security
def test_s5_a_value_in_a_cookie_or_a_header_is_that_one_field_and_never_an_accounts_cookie(tmp_path):
    """S5, S1: `cookie:<name>` and `header:<name>` put a value in that one field. As an account a cookie is not sent;
    a name no header has is not sent."""
    values, headers = load_probes(pipelines_dir() / "app-react.probes"), list[Message]()
    with site(headers=headers) as (origin, got):
        rows = [seen("/", "cookie:la%26ng", origin=origin, state="object"), seen("/o", "header:X-Tenant,page", "page=1", origin=origin),
                *(seen("/bad", f"{place}:{name}", origin=origin) for place in ("cookie", "header")
                  for name in ("a%0D%0AHost", "a%3Ab", "a%20b", "%40x", "%C3%A9"))]
        lines = ran_in(probing(tmp_path / "nobody", rows), tmp_path / "nobody")
        text, order = requests_file(rows, [("quote", "'")], "all", "/workspace/loot/alice.txt", "", "Name")
    raw = [value.replace("POD", "172.17.0.2") for _, value in values]
    assert Counter((path, h["cookie"], h["x-tenant"]) for (_, path, *_), h in zip(got, headers, strict=True) if h["cookie"] or h["x-tenant"]) == {
        **{("/", f"la&ng={value}", None): 1 for value in raw}, **{("/o?page=1", None, value): 1 for value in raw}}
    assert {host for _, _, host, _ in got} == {origin.removeprefix("http://")} and len(got) == 2 * 2 + 3 * 6 + 1
    assert {line["state"] for line in lines if line["path"] == "/bad"} == {"not probed: unreadable"}
    assert {line["param"] for line in lines if line["path"] == "/o"} == {"", "header:X-Tenant", "page"}
    why = [line.split("\t")[6] for line in order.splitlines()]
    assert why == ["stands in the session", "", *["stands in the session"] * 5, *["unreadable"] * 5]
    assert "Cookie" not in text and text.count('header = "X-Tenant: \'"\n') == 1 and text.count("@/workspace/loot/alice.txt") == 4


@pytest.mark.security
def test_s5_a_graphql_mutation_is_sent_under_all_alone_whatever_names_or_carries_it():
    """S5: a mutation in a JSON body, a form or a query is sent under `all` alone. A query is sent as its method is,
    and so is a text that only holds the word."""
    mutations = [seen("/graphql", "query", method="POST", data='{"query":"mutation x($a: ID){drop(a: $a)}"}', seen="document"),
                 seen("/graphql", "variables.a", method="POST", data='{"query":"mutation drop{drop}","variables":{}}', seen="described"),
                 seen("/graphql", "query", method="POST", data=r'{"query":"# a\nfragment F on T{a} mutation\n Drop {drop}"}'),
                 seen("/graphql", "query", method="POST", data="query=mutation+%7Bdrop%7D"), seen("/graphql", "query", "query=mutation%20x%7Bdrop%7D")]
    others = [seen("/graphql", "query", method="POST", data='{"query":"query mutations{a}"}'), seen("/genes", "kind", "kind=mutation")]
    levels: tuple[Probe, ...] = ("safe", "forms", "all")
    why = {probe: [line.split("\t")[6] for line in requests_file([*mutations, *others], [("quote", "'")], probe, None, "", "Name")[1].splitlines()]
           for probe in levels}
    assert why == {"safe": ["changes state"] * 6 + [""], "forms": ["changes state"] * 5 + ["", ""], "all": [""] * 7}


HOSTILE = ("/a\"b", "/a\\b", '/x"\\', "/a[0-3]", "/%0aurl=x", "/../../etc/passwd", "/ b", "/é", "/100%", "/a'b",
           "//evil.test/", "/file:///etc/passwd", "/@/etc/passwd", "/\\n")
REFUSED = ("/a\nurl = \"http://evil.test/\"", "/a\tb", "/a\rb", "@evil.test/", ".evil.test/", "file:///etc/passwd", "@/etc/passwd",
           "{x=@evil.test}/", "/{x", "/a{1,2}", "/{x=a/b}")
OPTIONS = {"url", "request", "globoff", "path-as-is", "insecure", "proto", "max-time", "output", "data-raw", "write-out", "next",
           "user-agent"}


def urls_of(text: str) -> list[str]:
    """The `url` of each request of a `curl` config file, as `curl` reads it."""
    return [re.sub(r"\\(.)", r"\1", url) for url in re.findall(r'^url = "(.*)"$', text, re.MULTILINE)]


@pytest.mark.security
@pytest.mark.parametrize("method", ["GET", "POST"])
def test_s1_no_text_a_crawl_listed_adds_an_option_a_scheme_or_a_host_to_the_requests_file(tmp_path, method):
    """S1: the inputs table is the target's text. Whatever it holds, the requests file has the harness's options
    alone, and `curl` asks the input's own server and reads no file."""
    names = [t.replace(",", "%2C") for t in (*HOSTILE, *REFUSED, "a=b&c", "#x", "--output", "-K")]
    with site() as (origin, got):
        rows = [*(seen(path, method=method, origin=origin) for path in (*HOSTILE, *REFUSED)),
                *(seen("/f", name, method=method, origin=origin) for name in names),
                *(seen("/q", "id", f"id={text}&x", method=method, origin=origin) for text in (*HOSTILE, "@/etc/passwd")),
                seen("/etc/passwd", method=method, origin="file://")]
        run = probing(tmp_path, rows, "all")
        lines = ran_in(run, tmp_path)
        text = file_of(run, "requests.curl")
        assert {line.partition(" = ")[0] for line in text.splitlines()} <= OPTIONS
        assert len(re.findall(r"^url = ", text, re.MULTILINE)) == len(re.findall(r"^next$", text, re.MULTILINE)) + 1
        assert {host for _, _, host, _ in got} == {origin.removeprefix("http://")}
    unread = [line["path"] for line in lines if line["state"] == "not probed: unreadable"]
    assert len(unread) == len(REFUSED) + sum(not name.isprintable() for name in names)
    assert not [line for line in lines if "\n" in line["path"] or "root:" in line["path"]]
    assert not any(b"root:" in body for *_, body in got)
    asked = [path for m, path, _, body in got if m == method]
    assert set(HOSTILE[:4]) <= set(asked) and "/%20b" in asked and "/../../etc/passwd" in asked
    if method == "POST":
        assert {b"%40%2Fetc%2Fpasswd=", b"%40%2Fetc%2Fpasswd=%27"} <= {body for *_, body in got}
    # the scheme no web input has is refused by curl itself, and read as a server that did not answer
    assert [line["base_status"] for line in lines if line["origin"] == "file://"] == ["000"]
    # what the server was sent shows no request to another: each `url` names the row's own host, as an input built of the
    # table's lines holds none whose origin is another's
    assert {urlsplit(url).netloc for url in urls_of(text)} == {origin.removeprefix("http://"), ""}
    away = [seen("/x", method=method, origin=f"http://{to}") for to in (
        "evil.test", "10.0.0.5@evil.test", "10.0.0.5.evil.test", "evil.test/10.0.0.5", "10.0.0.50", "evil.test#10.0.0.5")]
    react, check = load_pipelines()["app-react"], scope("host 10.0.0.5", "host evil.test", "host 10.0.0.50")
    own = [{**row, "origin": "http://10.0.0.5"} for row in rows if row["origin"] == origin]
    seed = resolve_seed(check, "10.0.0.5")
    given = _build(react, Given(seed, check), [*own, *away], check)
    asked = urls_of(file_of(plan(react, seed, given, check, Policy(ScanPolicy(probe="all"))), "requests.curl"))
    assert {urlsplit(url).hostname for url in asked} == {"10.0.0.5"} and given.dropped >= len(away)


def test_a_probe_replaces_one_value_and_keeps_what_the_crawl_saw(tmp_path):
    """A crawled query keeps its values however it spells its names; a form's fields, seen with no value, go empty."""
    with site() as (origin, got):
        ran_in(probing(tmp_path, [seen("/s", "a%2Cb,id,user[name]", "id=7&a,b=x&user%5bname%5D=bob&go", origin=origin),
                                  seen("/f", "q,lang", origin=origin)]), tmp_path)
    asked = [path for _, path, *_ in got]
    assert asked[:2] == ["/s?id=7&a,b=x&user%5bname%5D=bob&go"] * 2
    assert asked[2] == "/s?id=7&a,b=%27&user%5bname%5D=bob&go" and asked[8] == "/s?id=%27&a,b=x&user%5bname%5D=bob&go"
    assert asked[14:20] == [f"/s?id=7&a,b=x&user%5bname%5D={v}&go" for v in (
        "%27", "..%2F", "%7B%7B7%2A7%7D%7D", "99999999999999999999", "http%3A%2F%2F172.17.0.2%3A9%2F",
        "%3Cz%3E%22z%27z%60%25%7D%7D%29z%24%7B%7Bz%5C")]
    assert "/f?q=&lang=" in asked and "/f?q=&lang=%27" in asked


def test_an_input_that_is_not_sent_says_why(tmp_path):
    rows = [seen("/none", status="404", seen="baseline"), seen("/account/{act=log-out}", "act"), seen("/Signoff.aspx", "t"), seen("/blog/outer"),
            seen("/a\x00b"), seen("/x", "a\x1fb"), seen("no-slash"), seen("/pay", method="POST"),
            seen("/wide", ",".join(f"p{n}" for n in range(PROBED_NAMES + 1))), seen("/" + "a" * PROBED_CHARS)]
    lines = [line.split("\t") for line in file_of(probing(tmp_path, rows), "order.tsv").splitlines()]
    assert [(line[0], line[4], line[6]) for line in lines] == [
        ("1", "/account/{act=log-out}", "ends a session"), ("2", "/Signoff.aspx", "ends a session"), ("3", "/blog/outer", ""),
        ("4", "/a%00b", "unreadable"), ("5", "/x", "unreadable"), ("6", "no-slash", "unreadable"),
        ("7", "/pay", "changes state"), ("8", "/wide", "over the bound"), ("9", rows[-1]["path"], "over the bound")]


def test_a_session_goes_with_every_request_as_the_path_of_its_file(tmp_path):
    rows = [seen("/", "a"), *(seen(f"/{n}", "a") for n in range(4))]
    text, _ = requests_file(rows, [("quote", "'"), ("callback", "http://POD:9/")], "safe", "/workspace/loot/alice.txt", "", "Name")
    assert "canary" in text and text.count("url = ") == text.count('header = "@/workspace/loot/alice.txt"\n') == 21
    assert "header" not in requests_file(rows, [("quote", "'")], "safe", None, "", "Name")[0]


def test_a_canary_repeats_the_first_input_read_that_answered_200_after_every_twentieth_request(tmp_path):
    rows = [seen("/gone", status="404"), seen("/a", method="POST"), seen("/home"), *(seen(f"/{n}", "x") for n in range(5))]
    text = file_of(probing(tmp_path, rows, "all"), "requests.curl")
    asked = re.findall(r'^url = "http://10.0.0.5(\S+)"(?:\n(?!next).*)*\nwrite-out = "\d+\\\\t([a-z]+)', text, re.MULTILINE)
    assert [k for k, (_, cls) in enumerate(asked, 1) if cls == "canary"] == [21, 42]
    assert {path for path, cls in asked if cls == "canary"} == {"/home"}
    without = file_of(probing(tmp_path, [seen(f"/{n}", "x", status="403") for n in range(9)], "all"), "requests.curl")
    assert "canary" not in without


def test_a_run_as_an_account_repeats_an_input_that_account_reads_and_nobody_does(tmp_path, monkeypatch):
    """The canary tells whether the session still holds. Another account's pages are not inputs of the run, and two
    accounts started in one second have a directory each."""
    monkeypatch.setattr("magi.exec.pipelines.CANARY_EVERY", 2)
    monkeypatch.setattr("magi.exec.pipelines.utc_compact", lambda now=None: "20261208T101500Z")
    ctx = worker_ctx(tmp_path, "handler", row="10.0.0.5")
    ctx.scope, ctx.exec = scope_check("host 10.0.0.5"), cast(Any, pod := JobPod())
    ctx.pipeline_policy, ctx.auto_gates = Policy(ScanPolicy(probe="safe")), frozenset({"cred-use"})
    alice, bob = "loot/alice.headers", "loot/bob.headers"
    for ref in (alice, bob):
        ctx.store.apply({"kind": "cred.set", "cred": ref, "type": "token", "found_on": "10.0.0.5"})

    def lists(pipeline: str, account: str, *pages: str) -> None:
        left_table(ctx.store, pipeline, "10.0.0.5", "host origin method path query params seen status",
                   *(f"10.0.0.5 http://10.0.0.5 GET {x.split()[0]}   link {x.split()[1]}" for x in pages), account=account)
    lists("app-inputs", "", "/ 200", "/orders 302", "/admin 302")
    lists("app-inputs-as", bob, "/ 200", "/admin 200", "/bobs 200")
    lists("app-inputs-as", alice, "/ 200", "/admin 403", "/orders 200", "/alices 200")
    call = caller(mcp_over(ctx, pod))
    for ref, own in ((alice, "/orders"), (bob, "/admin")):
        said = tool_text(call("pipeline_start", pipeline="app-react-as", seed="10.0.0.5", account=ref))
        assert "Next: job_wait" in said, said
        text = [x for path, x in pod.files.items() if path.endswith("/requests.curl")][-1]
        asked = [b for b in text.split("next\n") if "canary" in b]
        assert asked and all(f'url = "http://10.0.0.5{own}"' in b and f"@/workspace/{ref}" in b for b in asked), ref
        given = "".join(x for path, x in pod.files.items() if path.endswith(("/order.tsv", "/requests.curl")) and "react" in path)
        assert "/bobs" not in given if ref == alice else given.count("\t/alices\t") == 1
    left = {ref: run_dirs(RN.at(ctx.store.state, "10.0.0.5", account=ref)["app-react-as"].path) for ref in (alice, bob)}
    assert len({d for dirs in left.values() for d in dirs}) == 4
    for ref, (_, work) in left.items():
        text = pod.files[f"{work}/requests.curl"]
        assert set(re.findall(r'^header = "@/workspace/(.+)"$', text, re.MULTILINE)) == {ref}


def compared(tmp_path: Path, order: list[tuple], replies: list[tuple]) -> list[tuple[str, ...]]:
    """The (path, param, class, state) of each line `app_react.jq` writes of an order file and a replies file."""
    (tmp_path / "order.tsv").write_text("".join("\t".join(map(str, line)) + "\n" for line in order))
    (tmp_path / "replies.tsv").write_text("".join("\t".join(map(str, line)) + "\n" for line in replies))
    out = subprocess.run(["jq", "-rRn", "--rawfile", "order", str(tmp_path / "order.tsv"), "-f",
                          str(PROGRAMS["app_react"]), str(tmp_path / "replies.tsv")],
                         check=True, capture_output=True, text=True).stdout
    return [tuple(line.split("\t")[3:7]) for line in out.splitlines()[1:]]


def asked_of(n: int, path: str, params: str = "", skip: str = "") -> tuple:
    return (n, "h", "http://h", "GET", path, params, skip)


def reply(n: int, cls: str, i: int = 0, status: int | str = 200, length: int = 100, time: float = 0.1) -> tuple:
    return (n, cls, i, status, length, time, 0, 0)


def test_a_reaction_is_a_status_a_length_or_a_time_the_input_itself_did_not_show(tmp_path):
    base = [reply(1, "base", length=100, time=0.1), reply(1, "base", length=120, time=0.2)]
    lines = compared(tmp_path, [asked_of(1, "/a", "x,y"), asked_of(2, "/b"), asked_of(3, "/c", "z", "changes state"),
                                asked_of(4, "/d", "z"), asked_of(5, "/e")],
                     [*base, reply(1, "quote", 1, status=500), reply(1, "number", 1, length=110, time=0.59),
                      reply(1, "quote", 2, length=121), reply(1, "traversal", 2, length=99), reply(1, "template", 2, time=0.61),
                      reply(1, "callback", 2, status="000", length=0), reply(2, "base"), reply(2, "base"),
                      reply(4, "base", status="000", length=0), reply(4, "base", status="000", length=0),
                      reply(4, "quote", 1, status="000", length=0, time=9), reply(4, "number", 1)])
    assert lines == [
        ("/a", "", "base", "read"), ("/a", "x", "quote", "differs"), ("/a", "x", "number", "same"),
        ("/a", "y", "quote", "differs"), ("/a", "y", "traversal", "differs"), ("/a", "y", "template", "differs"),
        ("/a", "y", "callback", "differs"), ("/b", "", "base", "read"), ("/c", "", "", "not probed: changes state"),
        ("/d", "", "base", "read"), ("/d", "z", "quote", "same"), ("/d", "z", "number", "differs"),
        ("/e", "", "", "not probed: no reply")]


def test_a_value_answered_as_every_other_value_of_its_parameter_is_no_reaction(tmp_path):
    classes = ("quote", "traversal", "template", "number", "mixed")
    base = lambda n: [reply(n, "base"), reply(n, "base")]
    lines = compared(tmp_path, [asked_of(1, "/id", "x"), asked_of(2, "/quote", "x"), asked_of(3, "/slow", "x")],
                     [*base(1), *(reply(1, c, 1, status=404, length=40) for c in classes),
                      *base(2), *(reply(2, c, 1, status=500 if c in ("quote", "mixed") else 200) for c in classes),
                      *base(3), *(reply(3, c, 1, length=40, time=5 if c == "quote" else 0.1) for c in classes)])
    reacted = {path: [cls for at, _, cls, state in lines if at == path and state == "differs"] for path in ("/id", "/quote", "/slow")}
    assert reacted == {"/id": [], "/quote": ["quote", "mixed"], "/slow": ["quote"]}


def test_a_parameter_that_breaks_the_site_on_every_value_has_one_line_that_differs_and_a_broken_site_none(tmp_path):
    """An input that is a server error as it stands, in either of its two readings, shows none."""
    classes = ("quote", "traversal", "template", "number", "callback")
    def values(n: int, status: Callable[[str], int], length: Callable[[int], int] = lambda i: 40) -> list[tuple]:
        return [reply(n, c, 1, status=status(c), length=length(i)) for i, c in enumerate(classes)]
    lines = compared(tmp_path, [asked_of(n, path, "x") for n, path in enumerate(("/all", "/two", "/apart", "/down", "/shaky", "/gateway"), 1)],
                     [*[reply(1, "base")] * 2, *values(1, lambda c: 500),
                      *[reply(2, "base", length=40)] * 2, *values(2, lambda c: 503 if c in ("number", "callback") else 200),
                      *[reply(3, "base")] * 2, *values(3, lambda c: 500, lambda i: 200 + i),
                      *[reply(4, "base", status=500, length=40)] * 2, *values(4, lambda c: 500),
                      reply(5, "base"), reply(5, "base", status=500, length=40), *values(5, lambda c: 502),
                      *[reply(6, "base", status=500, length=40)] * 2, *values(6, lambda c: 502)])
    reacted = {path: [cls for at, _, cls, state in lines if at == path and state == "differs"] for path in dict.fromkeys(x[0] for x in lines)}
    assert reacted == {"/all": ["quote"], "/two": ["number", "callback"], "/apart": [*classes], "/down": [], "/shaky": [], "/gateway": []}


def test_what_follows_ten_refusals_in_a_row_or_a_refused_canary_is_blocked_and_any_other_failed_canary_logged_out(tmp_path):
    order = [asked_of(1, "/shut", "x"), asked_of(2, "/a", "x"), asked_of(3, "/b", "x"), asked_of(4, "/late", "x", "over the bound")]
    shut = [reply(1, "base", status=403), reply(1, "base", status=403), *(reply(1, "quote", 1, status=403) for _ in range(12))]
    opened = [reply(2, "base"), reply(2, "base")]
    after = [reply(3, "base", status=403), reply(3, "base", status=403), reply(3, "quote", 1, status=403)]
    states = lambda replies: [(path, state) for path, _, _, state in compared(tmp_path, order, [*shut, *opened, *replies])][13:]
    nine = [reply(2, "quote", 1, status=429) for _ in range(9)]
    broken = [*nine, reply(2, "number", 1), *nine]
    late = ("/late", "not probed: over the bound")
    assert ("/a", "blocked") not in states(broken)
    assert states([*nine, reply(2, "number", 1, status=403), reply(2, "quote", 1, status=403), *after]) == [
        ("/a", "read"), *[("/a", "differs")] * 10, ("/a", "blocked"), ("/b", "blocked"), ("/b", "blocked"), late]
    assert states([reply(2, "quote", 1), reply(2, "canary"), reply(2, "quote", 1), reply(2, "canary", status=302),
                   reply(2, "quote", 1), reply(3, "base"), reply(3, "base"), reply(3, "quote", 1)]) == [
        ("/a", "read"), ("/a", "same"), ("/a", "same"), ("/a", "logged out"), ("/b", "logged out"), ("/b", "logged out"), late]
    assert states([reply(2, "quote", 1), reply(2, "canary", status=429), reply(2, "quote", 1), reply(2, "canary", status=302),
                   *after]) == [("/a", "read"), ("/a", "same"), ("/a", "blocked"), ("/b", "blocked"), ("/b", "blocked"), late]


def test_a_run_says_which_inputs_react(tmp_path):
    """A parameter that breaks on a double quote alone is shown by the combined value."""
    def answer(path: str, _: bytes) -> tuple[int, bytes]:
        breaks = "%27" if path.startswith("/item") else "%22"
        return (500, b"syntax error") if breaks in path else (200, b"a page")
    with site(answer) as (origin, _):
        lines = ran_in(probing(tmp_path, [seen("/item", "id", "id=7", origin=origin), seen("/", origin=origin),
                                          seen("/find", "q", origin=origin)]), tmp_path)
    assert [(line["path"], line["param"], line["class"]) for line in lines if line["status"] == "500"] == [
        ("/item", "id", "quote"), ("/item", "id", "mixed"), ("/find", "q", "mixed")]
    assert {line["state"] for line in lines if line["status"] == "500"} == {"differs"}
    assert [(line["path"], line["base_status"], line["base_length"]) for line in lines if line["class"] == "base"] == [
        ("/item", "200", "6"), ("/", "200", "6"), ("/find", "200", "6")]


def test_a_run_says_where_a_value_comes_back_as_it_was_sent(tmp_path):
    """A value given back escaped is no echo."""
    def answer(path: str, _: bytes) -> tuple[int, bytes]:
        place, value = path.partition("?")[0], unquote(path.partition("=")[2])
        pages = {"/raw": f"no file {value} here", "/twice": f"{value} and {value}", "/escaped": f"for {html.escape(value)}",
                 "/flat": "nothing by that name" if value else "ask"}
        return (404 if place == "/raw" else 200), pages[place].encode()
    with site(answer) as (origin, _):
        lines = ran_in(probing(tmp_path, [seen(path, "q", origin=origin) for path in ("/twice", "/raw", "/escaped", "/flat")]),
                       tmp_path)
    assert {line["path"] for line in lines if line["state"] == "echoed"} == {"/raw", "/twice"}


@pytest.mark.parametrize("text, why", [
    (REACT.replace("gate: probe", "gate: none"), "set gate: probe"),
    (REACT.replace("probes: app-react.probes\n", ""), "`probes` names a file exactly when"),
    (REACT.replace("probes: app-react.probes", "probes: none.probes"), "'none.probes' is not a file beside it"),
    (re.sub(r"probes: .*\n", "", re.sub(r"\{(requests|order)\}", "{input}", REACT)), "`first` says which inputs"),
    (re.sub(r"\{(requests|order)\}", "{input}", REACT.replace("probes: app-react.probes\n", "")), "goes with `probes`")])
def test_a_probe_pipeline_that_is_not_whole_does_not_load(tmp_path, text, why):
    with pytest.raises(PipelineError, match=re.escape(why)):
        load_pipeline(shipped_beside(tmp_path, text))


@pytest.mark.parametrize("lines", ["", "quote '\n", "base\t'\n", "quote\t'\n\nnumber\t9\n"])
def test_a_list_of_values_that_is_no_list_of_a_class_and_a_value_does_not_load(tmp_path, lines):
    path = shipped_beside(tmp_path)
    (tmp_path / "app-react.probes").write_text(lines)
    with pytest.raises(PipelineError, match="app-react.probes: not a file of"):
        load_pipeline(path)


def test_each_owners_file_sets_the_probe_and_the_engagements_word_replaces_it():
    owners = {p.name: p.owner for p in shipped().values()}
    said: Mapping[str, Probe] = {name: owner.scan.probe for name, owner in owners.items()}
    assert {owner.directory: owner.scan.probe for owner in owners.values()} == {
        "clients": "safe", "programs": "safe", "labs": "all", "own": "forms"}
    for name, owner in owners.items():
        mode = owner.default_mode
        assert scan_in_force(engagement(name, mode), owner).probe == said[name]
        for word, read in (("off", "off"), (False, "off"), ("safe", "safe"), ("forms", "forms"), ("all", "all")):     # YAML reads `off` as false
            assert scan_in_force(engagement(name, mode, roe={"scan": {"probe": word}}), owner).probe == read
