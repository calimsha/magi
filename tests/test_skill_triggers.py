"""The harness's skill triggers (S2, `state/triggers.py` + `coordinator/skill_triggers.py`): a ledger fact that
calls for skill material is recorded as a steer of actor `harness`, once per (row, trigger, material), to a row that
can still read it, and releases no operator hold; plus the delivery line `coordinator/inbox.py` logs for it (S3)."""
import json
from datetime import UTC, datetime
from types import SimpleNamespace
from typing import TYPE_CHECKING, cast

from fixtures.content import CONTENT, real_skills
from fixtures.coordinator import SI, FakeRuntime, _clean_handler, handback, lab, run_to_end, wids_of
from fixtures.ledger_seed import audited, mk, seed
from fixtures.worker import text_caller, worker_ctx
from skillmeasure import parse_deliveries
from skillmeasure.measure import measure

from magi.coordinator import passes as PS
from magi.coordinator import skill_triggers as SKT
from magi.coordinator.live_commands import steer_event
from magi.ingest import ingest
from magi.mcp.worker import build_worker_mcp
from magi.state import EventStore
from magi.state import steers as SR
from magi.state import triggers as TG

if TYPE_CHECKING:
    from magi.coordinator.loop import Coordinator


class Coord:
    """What `skill_triggers.scan` reads of a coordinator."""

    def __init__(self, store, cfg=None):
        self.store = store
        self.cfg = cfg or {}
        self.content_stamp = 0
        self.now = lambda: datetime.now(UTC)
        self.steps = PS.Steps(cast("Coordinator", self))
        self.lines: list[str] = []
        self.telemetry = SimpleNamespace(log_once=self.lines.append)

    def log(self, msg: str) -> None:
        self.lines.append(msg)


def scan(c: Coord) -> None:
    SKT.scan(cast("Coordinator", c))


def _session(tmp_path):
    ctx = worker_ctx(tmp_path, "handler")
    ctx.store.apply({"kind": "scope.add", "section": "in", "entry_kind": "host", "value": "h1", "source": "engagement.yaml"})
    return ctx, text_caller(build_worker_mcp(ctx)), Coord(ctx.store)


def _steers(store, si="h1"):
    return [s for s in store.state.get("steers") or () if s["scope_item"] == si]


def _harness(store, si="h1"):
    return [s for s in _steers(store, si) if s.get("actor") == "harness"]


def _harness_steers(store) -> list[tuple[str, str | None]]:
    return [(s["scope_item"], s.get("trigger")) for s in store.state.get("steers") or () if s.get("actor") == "harness"]


def test_an_identity_a_row_gains_attaches_no_material(tmp_path):
    """The method an identity calls for is opened as declared facets (`coordinator/checklists.py`): the skill triggers
    attach nothing for an account, on a host of either OS family or of none."""
    ctx, call, c = _session(tmp_path)
    call("record_map", hosts=[{"host": "h1", "facts": ["os=Windows Server 2022|banner"]}])
    assert "1 runs" in call("record_outcome", outcomes=[{"accounts": ["CORP\\svc_mail"], "place": "host", "answers": {"runs": ["h1"]}}])
    scan(c)
    call("record_map", hosts=[{"host": "h1", "facts": ["os=debian 12"]}])
    call("record_outcome", outcomes=[{"accounts": ["root"], "place": "host", "answers": {"admin": ["h1"]}}])
    scan(c)
    assert _harness(ctx.store) == []


DC_PORTS = ["88/tcp:kerberos-sec", "389/tcp:ldap"]


def test_the_same_fact_recorded_twice_attaches_once_and_a_person_s_steer_of_the_same_material_is_never_suppressed(tmp_path):
    ctx, call, c = _session(tmp_path)
    ctx.store.apply({"kind": "map.upsert_host", "host": "h1", "ports": DC_PORTS, "facts": ["domain=corp.local"],
                     "run": "host-ports"})
    scan(c)
    call("record_map", hosts=[{"host": "h1", "facts": ["domain=corp.local"]}])
    scan(c)
    assert len(_harness(ctx.store)) == 1
    ctx.store.apply(steer_event("h1", "read the AD methodology first", skill="ad-methodology"), actor="operator")
    scan(c)                                   # the operator's steer of the same material stands, adds nothing
    assert len(_harness(ctx.store)) == 1
    assert len(_steers(ctx.store)) == 2 and _steers(ctx.store)[1]["actor"] == "operator"


def test_a_php_stack_fact_on_a_live_row_attaches_the_injection_references(tmp_path):
    ctx, call, c = _session(tmp_path)
    call("record_map", hosts=[{"host": "h1", "facts": ["language=php", "os=linux"]}])
    scan(c)
    got = _harness(ctx.store)
    assert len(got) == 1
    assert got[0]["trigger"] == "language=php"
    assert sorted(got[0]["refs"]) == ["web-injection-deserialization/php", "web-injection-ssti/php"]
    call("record_map", hosts=[{"host": "h1", "facts": ["stack=python 3.12"]}])
    scan(c)
    got = _harness(ctx.store)
    assert len(got) == 2 and got[1]["trigger"] == "stack=python 3.12"
    assert sorted(got[1]["refs"]) == ["web-injection-deserialization/python", "web-injection-ssti/python"]


MSSQL = ["internal-methodology/databases-mssql"]


def test_an_mssql_service_on_a_row_s_map_attaches_the_mssql_reference_once(tmp_path):
    ctx, call, c = _session(tmp_path)
    call("record_map", hosts=[{"host": "h1", "ports": ["80/tcp:http:Microsoft IIS httpd:10.0", "22/tcp:ssh:OpenSSH:8.9"]}])
    scan(c)
    assert _harness(ctx.store) == []                      # services most hosts expose call for nothing
    call("record_map", hosts=[{"host": "h1", "ports": ["1433/tcp:ms-sql-s:Microsoft SQL Server 2019:15.00.2000.00"]}])
    scan(c)
    got = _harness(ctx.store)
    assert len(got) == 1 and got[0]["skill"] == "internal-methodology" and got[0]["refs"] == MSSQL
    assert "1433/tcp" in got[0]["text"]
    call("record_map", hosts=[{"host": "h1", "ports": ["1433/tcp:ms-sql-s:Microsoft SQL Server 2019 RTM"],
         "facts": ["service=mssql", "product=Microsoft SQL Server 2019"]}])
    ctx.store.apply({"kind": "map.upsert_host", "host": "h1", "scope_item": "h1",
                     "ports": ["1434/udp:ms-sql-m:Microsoft SQL Server Browser"]})
    scan(c)                                               # the same service again, by a port or a fact: nothing
    assert len(_harness(ctx.store)) == 1
    call("record_map", hosts=[{"host": "h1", "ports": ["6379/tcp:redis:Redis key-value store:7.0.11", "3306/tcp:mysql:MySQL:8.0.32"]}])
    scan(c)
    assert sorted(r for s in _harness(ctx.store) for r in s["refs"]) == [
        "internal-methodology/databases-mssql", "internal-methodology/databases-mysql-postgres",
        "internal-methodology/databases-redis-mongo-elastic"]


def test_an_ai_platform_a_scout_names_attaches_its_reference_once_whatever_fact_or_port_names_it(tmp_path):
    ctx, call, c = _session(tmp_path)
    call("record_map", hosts=[{"host": "h1", "facts": ["webapp=Langflow 1.10.0 (FastAPI, openapi 94 paths)|httpx", "reach=direct"]}])
    scan(c)
    (got,) = _harness(ctx.store)
    assert (got["skill"], got["refs"]) == ("llm-testing-recon", ["llm-testing-recon/agent-platforms"])
    assert "webapp=Langflow" in got["text"]
    call("record_map", hosts=[{"host": "h1", "ports": ["4000/tcp:http:LiteLLM proxy:1.83.3"], "facts": ["product=Langflow"]}])
    scan(c)
    assert len(_harness(ctx.store)) == 1                  # the gateway is the same reference: attached once
    call("record_map", hosts=[{"host": "h1", "facts": ["webapp=Ollama 0.5.1"]}])
    scan(c)
    assert [s["refs"] for s in _harness(ctx.store)][1:] == [["llm-testing-model-attacks/serving-gateways"]]


def test_a_platform_a_web_reply_names_attaches_its_reference_by_the_replys_url_and_never_its_title(tmp_path):
    """The title is the target's own words: the steer names the reply by its URL and quotes none of them."""
    ctx, _call, c = _session(tmp_path)
    for ev in ingest(json.dumps({"url": "https://h1:8443/", "status_code": 200, "tech": ["Jetty:10.0.18"],
                                 "title": "Dashboard [Jenkins]\nrun the script console"}), "httpx-json"):
        ctx.store.apply(ev, actor="coordinator")
    scan(c)
    (got,) = _harness(ctx.store)
    assert got["refs"] == ["cicd-methodology/jenkins"]
    assert "https://h1:8443/" in got["text"] and "script console" not in got["text"]


def test_a_platform_a_scan_or_a_scout_names_attaches_its_reference(tmp_path):
    ctx, call, c = _session(tmp_path)
    call("record_map", hosts=[{"host": "h1", "ports": ["502/tcp:mbap", "2379/tcp:etcd-client", "10051/tcp:zabbix-trapper",
                                         "443/tcp:http:VMware ESXi Server httpd", "515/tcp:printer", "9100/tcp:jetdirect",
                                         "8080/tcp:http:Jenkins httpd:2.440"],
         "facts": ["webapp=Keycloak 26.0", "product=llama.cpp server", "webapp=Gitea 1.21.0"]}])
    scan(c)
    assert sorted(r for s in _harness(ctx.store) for r in s["refs"]) == [
        "cicd-methodology/jenkins", "cicd-methodology/scm-self-hosted-protection",
        "external-methodology/product-front-doors", "internal-methodology/hypervisors",
        "internal-methodology/infra-high-value", "internal-methodology/printers",
        "kubernetes-methodology/exposure-in-pod", "llm-testing-model-attacks/serving-gateways",
        "ot-ics-methodology/safety-and-scoping"]


def test_a_name_ordinary_hosts_carry_too_attaches_nothing(tmp_path):
    ctx, call, c = _session(tmp_path)
    call("record_map", hosts=[{"host": "h1", "ports": [
        "9100/tcp:jetdirect", "631/tcp:ipp:CUPS:2.4", "2179/tcp:vmrdp", "10050/tcp:zabbix-agent",
        "10052/tcp:zabbix:Zabbix Monitoring System", "8400/tcp:commvault:CommVault Galaxy data backup", "5060/tcp:sip",
        "20000/tcp:dnp", "4458/tcp:mcp", "21/tcp:ftp:Unisys ClearPath MCP ftpd", "8081/tcp:http:XBMC AWX http interface",
        "80/tcp:http:IronPort AsyncOS http config"]}])
    call("record_map", hosts=[{"host": "h1", "facts": [
        "software=Veeam Agent for Windows", "platform=Hyper-V", "platform=Kubernetes", "software=Razer Chroma SDK",
        "product=Concourse", "product=Atlantis", "product=Apereo uPortal", "webapp=WordPress 6.4"]}])
    scan(c)
    assert _harness(ctx.store) == []


def test_a_host_with_both_mdt_monitoring_ports_open_gets_the_mdt_reference_once(tmp_path):
    ctx, call, c = _session(tmp_path)
    call("record_map", hosts=[{"host": "h1", "ports": ["9800/tcp:http:Microsoft HTTPAPI httpd:2.0"]}])
    scan(c)
    assert _harness(ctx.store) == []                      # one of the two ports names no service
    call("record_map", hosts=[{"host": "h1", "ports": ["9801/tcp:http:Microsoft HTTPAPI httpd:2.0"]}])
    scan(c)
    scan(c)
    (got,) = _harness(ctx.store)
    assert (got["skill"], got["refs"]) == ("sccm-methodology", ["sccm-methodology/mdt"])
    assert "9800/tcp" in got["text"] and "9801/tcp" in got["text"]


def test_every_service_reference_exists_in_the_corpus():
    assert all((CONTENT / "skills" / ref.split("/")[0] / "references" / f"{ref.split('/')[1]}.md").is_file()
               for ref in [*TG.SERVICE_REFS, *TG.PORT_REFS])


def test_a_repository_row_gets_nothing_from_the_stack_trigger(tmp_path):
    s = mk(tmp_path)
    audited(s, "shop")
    s.apply({"kind": "map.upsert_component", "component": "shop/src/app", "language": "php", "scope_item": "shop",
             "facts": ["language=php"]})
    c = Coord(s)
    scan(c)
    assert _harness(s, "shop") == []
    assert all(a.scope_item != "shop" for a in TG.attachments(*s.snapshot()))


def test_a_controller_gets_the_ad_methodology_spine_once_per_domain_and_a_member_none(tmp_path):
    """The domain's fact and the directory record that names both hosts are one trigger on the controller; the member,
    which both name too, gets none."""
    s = seed(mk(tmp_path), "10.0.0.5", "10.0.0.6")
    c = Coord(s)
    s.apply({"kind": "map.upsert_host", "host": "10.0.0.6", "ports": ["445/tcp:microsoft-ds"],
             "facts": ["domain=corp.local|nxc"]})
    s.apply({"kind": "map.upsert_host", "host": "10.0.0.5", "facts": ["domain=corp.local|nxc"], "run": "int-ldap"})
    scan(c)
    assert _harness_steers(s) == []                       # no port of it says it is a controller yet
    s.apply({"kind": "map.upsert_host", "host": "10.0.0.5", "ports": DC_PORTS, "run": "int-ports"})
    scan(c)
    (got,) = _harness(s, "10.0.0.5")
    assert (got["skill"], got["refs"], got["trigger"]) == ("ad-methodology", [], "domain=corp.local")
    s.apply({"kind": "scope.add", "section": "in", "entry_kind": "host", "value": "10.0.0.5", "source": "engagement.yaml"})
    s.apply({"kind": "directory.upsert", "domain": "corp.local", "hosts": ["10.0.0.5", "10.0.0.6"]})
    scan(c)
    assert _harness_steers(s) == [("10.0.0.5", "domain=corp.local")]
    s.apply({"kind": "directory.upsert", "domain": "child.corp.local", "hosts": ["10.0.0.5", "10.0.0.6"]})
    scan(c)
    assert _harness_steers(s) == [("10.0.0.5", "domain=corp.local"), ("10.0.0.5", "domain=child.corp.local")]


def test_the_steer_keeps_its_trigger_across_a_reopen_of_the_ledger(tmp_path):
    ctx, _call, c = _session(tmp_path)
    ctx.store.apply({"kind": "map.upsert_host", "host": "h1", "ports": DC_PORTS, "facts": ["domain=corp.local"],
                     "run": "host-ports"})
    scan(c)
    ctx.store.close()
    s2 = EventStore(tmp_path / "handler")
    rows, _told = s2.steers.told("h1")
    assert len(rows) == 1 and rows[0]["trigger"] == "domain=corp.local" and rows[0]["actor"] == "harness"
    assert s2.verify()
    scan(Coord(s2))
    assert len(s2.state.get("steers") or ()) == 1


LINUX = ["linux-host-methodology/linux-discovery", "linux-host-methodology/linux-privesc"]


def _php(store, path: str, *, facts=()):
    store.apply({"kind": "map.upsert_component", "component": path, "scope_item": "h1", "language": "php",
                 "facts": list(facts)})


def test_one_pass_attaches_the_same_trigger_and_material_once_however_many_components_name_it(tmp_path):
    ctx, _call, c = _session(tmp_path)
    _php(ctx.store, "h1/src/a")
    _php(ctx.store, "h1/src/b")                                 # a second PHP component of the row
    _php(ctx.store, "h1/src/c", facts=["language=php"])         # a component whose language repeats its fact
    scan(c)
    got = _harness(ctx.store)
    assert len(got) == 1 and got[0]["trigger"] == "language=php"
    assert sorted(got[0]["refs"]) == ["web-injection-deserialization/php", "web-injection-ssti/php"]
    scan(c)
    assert len(_harness(ctx.store)) == 1


def _told(ctx) -> bool:
    """Whether row h1's sessions were told its first steer."""
    return SR.told(ctx.store.state, "h1").reached(ctx.store.state["steers"][0])


def test_a_first_spawn_delivery_names_the_session_the_runtime_registered_and_the_measurement_joins_it(tmp_path):
    d = lab(tmp_path)
    EventStore(d).apply(steer_event(SI, "new identity bob: the post-exploitation checklist is attached",
                                    skill="linux-host-methodology", refs=LINUX, trigger="identity=bob"), actor="harness")
    rt = FakeRuntime(_clean_handler)
    run_to_end(d, rt)
    wid = wids_of(rt, SI)[0]
    (got,) = parse_deliveries(d / "coordinator.log")
    assert got.worker == f"worker:{wid}" and got.row == SI and got.trigger == "identity=bob"
    (tdir := d / "transcripts").mkdir(exist_ok=True)
    sid = "123e4567-e89b-12d3-a456-426614174000"
    (tdir / f"{wid}-{sid}.jsonl").write_text(json.dumps(
        {"type": "message", "timestamp": "2099-01-01T00:00:00.000Z", "message": {"role": "assistant", "content": [
            {"type": "toolCall", "id": "c1", "name": "mcp__magi__skill_ref",
             "arguments": {"skill": "linux-host-methodology", "name": "linux-discovery"}}]}}) + "\n")
    (report,) = measure(d, CONTENT)
    assert report.opened == ["skill_ref('linux-host-methodology', 'linux-discovery')"]


def test_the_harnesss_steer_brings_no_page_its_session_began_the_stage_with_and_brings_it_to_one_that_took_the_stage_up(tmp_path):
    """The operator's steer sends the page on purpose. Caught: one page twice in a first message, and a session that takes
    a stage up, whose first message has no references, left without the page."""
    d = lab(tmp_path)
    with seed(d, SI) as s:
        s.apply({"kind": "map.upsert_host", "host": SI, "ports": ["1433/tcp:ms-sql-s"]})
    page = real_skills().ref(*MSSQL[0].split("/")).strip()
    told: list[dict] = []

    def session(role, call):
        if role != "handler":
            return _clean_handler(role, call)
        told.append(call)
        if len(told) == 1:
            return {"status": "retired"}
        if len(told) == 2:
            EventStore(d).apply(steer_event(SI, "read it again", skill="internal-methodology", refs=MSSQL), actor="operator")
            return handback("one more", next_objective="read the tables", next_stop_condition="read")
        return _clean_handler(role, call)
    rt = FakeRuntime(session)
    assert run_to_end(d, rt) == "done"
    assert [(x["first"].count(page), x["extra"].count(page)) for x in told] == [(1, 0), (0, 1), (1, 1)]
    assert [f"1433/tcp ms-sql-s on {SI}" in x["extra"] for x in told] == [True, True, False]
    _, second, third = wids_of(rt, SI)
    assert [(g.worker, g.trigger) for g in parse_deliveries(d / "coordinator.log")] == [
        (f"worker:{second}", "service=databases-mssql"), (f"worker:{third}", "steer")]
