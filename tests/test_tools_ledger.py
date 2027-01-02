"""The worker's ledger tools in process: the typed `record_*` tools (schemas from the event models, ownership, the
secret gate), skill tools, helper spawns, host gate requests, map facts, the reporter's write_deliverable and
`record_finding`."""
import re
import threading

import pytest
from fixtures.audit_repo import _REPO
from fixtures.content import own_content
from fixtures.coordinator import open_gates
from fixtures.documents import FILLED, SLUG
from fixtures.engyaml import engagement_model, new_engagement, with_provided
from fixtures.ledger_seed import attempt_event
from fixtures.pod import MemoryPod, host_exec
from fixtures.profiles import profiles
from fixtures.scope import scope_check
from fixtures.tuned import tuned
from fixtures.worker import (
    caller,
    context_of,
    drafts_pod,
    finding_draft,
    gave,
    helper_ctx,
    mcp_over,
    refused_text,
    scaffolded,
    scope_ctx,
    text_caller,
    tool_text,
    tools_of,
    worker_ctx,
)

from magi.config.schema import roles
from magi.coordinator.policy import open_gate_policy
from magi.engagement.loader import load_work
from magi.mcp.registry import TOOLS
from magi.mcp.tools_ledger import RECORDS
from magi.state import EventStore, Refused
from magi.state import access as AC
from magi.state import placement as PL
from magi.state import rows as RW
from magi.state import views as VW
from magi.state.fold.registry import records
from magi.state.models import MAP_ENTRIES_MAX


def spawning(tmp_path):
    """A handler's MCP in a run that starts any helper, with room for four at once, and `asked()`: the role and what
    was asked of each helper booked."""
    ctx = worker_ctx(tmp_path, "handler")
    tuned("state.fold.helpers.AT_ONCE", 4)
    ctx.no_helper = lambda role: None
    mcp = mcp_over(ctx)
    return mcp, caller(mcp), lambda: [(e["role"], {k: v for k, v in e["asked"].items() if v})
                                      for e in ctx.store.log.events(kinds=("helper.spawn",))]


def test_a_record_tool_shows_the_event_fields_and_refuses_a_bad_shape_naming_the_field(tmp_path):
    """The client's schema carries the event model's enums and lists. A refused call records nothing, and counts
    against the budget unless the tool is budget-free."""
    ctx = worker_ctx(tmp_path, "handler")
    mcp = mcp_over(ctx)
    call = caller(mcp)
    tools = tools_of(mcp)
    assert tools["record_finding"].input_schema["properties"]["severity"]["enum"] == ["critical", "high", "medium", "low", "info"]
    cred = tools["record_cred"].input_schema
    assert cred["properties"]["suspected_on"]["type"] == "array" and "suspected_on" not in cred.get("required", ())
    seq = ctx.store.state["last_seq"]

    bad = call("record_finding", title="t", severity="urgent", draft="findings/h1-t.md", artifact="evidence/t.txt")
    assert "severity" in refused_text(bad)
    bad = call("record_cred", cred="evidence/c.txt", type="password", found_on="h1", suspected_on="h1")
    assert "suspected_on" in refused_text(bad)
    bad = call("record_cred", cred="evidence/c.txt", status="approved")
    assert "status" in refused_text(bad)
    bad = call("record_attempt", facet="x", outcome="progress")
    assert "outcome" in refused_text(bad)
    assert ctx.store.state["last_seq"] == seq and ctx.budget.calls == 1 and ctx.turn.refusal_streak == 4


def _logins(ctx) -> list[dict]:
    return ctx.store.log.events(kinds=("login.seen",))


@pytest.mark.security
@pytest.mark.parametrize("role", ["handler", "scout", "generator", "screen", "cve"])
def test_c6_a_session_says_what_came_of_its_logins_as_its_own_word_whatever_mark_it_asks_for(tmp_path, role):
    """C6: every role that can use a credential says it, never as a tool's output or the harness's check, and it approves nothing."""
    ctx = worker_ctx(tmp_path, role)
    st, call = ctx.store, caller(mcp_over(ctx))
    st.apply({"kind": "scope.add", "section": "in", "entry_kind": "host", "value": "h1", "source": "engagement.yaml"})
    st.apply({"kind": "cred.set", "cred": "ref:shop", "type": "token", "username": "shop", "found_on": "h1"})
    entry = {"cred": "ref:shop", "place": "service", "service": "443/tcp", "answers": {"opened": ["h1"]}}
    kept = st.state["cred_approvals"], st.state["accounts"]
    for forged in ({"basis": "stdout"}, {"job": "j1"}, {"answers": {"locked": ["h1"]}}):
        refused_text(call("record_outcome", outcomes=[{**entry, **forged}]))
    assert _logins(ctx) == []
    tool_text(call("record_outcome", outcomes=[entry]))
    [e] = _logins(ctx)
    assert (e["basis"], e["place"], e["service"], e["answers"]) == ("word", "service", "443/tcp", {"opened": {"h1": ["shop"]}})
    assert (st.state["cred_approvals"], st.state["accounts"]) == kept


def test_one_call_says_what_came_of_many_logins_and_names_each_entry_it_did_not_record(tmp_path):
    ctx = worker_ctx(tmp_path, "handler")
    st, call = ctx.store, text_caller(mcp_over(ctx))
    for h in ("h1", "h2"):
        st.apply({"kind": "scope.add", "section": "in", "entry_kind": "host", "value": h, "source": "engagement.yaml"})
    st.apply({"kind": "cred.set", "cred": "loot/spray.txt", "type": "password", "found_on": "h1"})
    said = call("record_outcome", outcomes=[
        {"cred": "loot/spray.txt", "accounts": ["CORP\\ann", "bob"], "place": "host", "service": "ssh", "answers": {"opened": ["h1"], "refused": ["h2"]}},
        {"cred": "loot/other.txt", "place": "host", "answers": {"opened": ["h1"]}},
        {"accounts": ["root"], "place": "host", "answers": {"admin": ["h2"]}},
        {"cred": "loot/spray.txt", "accounts": ["two\\of\\them"], "place": "host", "answers": {"opened": ["h1"]}},
        {"cred": "loot/spray.txt", "place": "host", "answers": {"unseen": ["elsewhere"]}}])
    assert [line.partition(":")[0] for line in said.splitlines() if "refused: " in line] == ["entry 2", "entry 4", "entry 5"]
    assert "record it first" in said and "no one account" in said and "not in scope" in said
    with st.borrowed() as (snap, mp):
        assert [(r.host, r.realm, r.account, r.strength) for r in AC.held(snap, mp)] == [
            ("h1", "corp", "ann", AC.LOGS_IN), ("h1", "h1", "bob", AC.LOGS_IN), ("h2", "h2", "root", AC.ADMINISTERS)]


def test_where_a_credential_logged_in_is_no_field_of_its_record_nor_of_an_attempts(tmp_path):
    ctx = worker_ctx(tmp_path, "handler")
    call, head = text_caller(mcp_over(ctx)), ctx.store.state["last_seq"]
    assert "unknown argument(s) valid_on" in call("record_cred", cred="loot/a.txt", type="password", found_on="h1", valid_on=["h1"])
    assert "unknown argument(s) access" in call("record_attempt", facet="shell", outcome="achieved", access="root")
    for ev in ({"kind": "cred.set", "cred": "loot/a.txt", "type": "password", "found_on": "h1", "valid_on": ["h1"]},
               attempt_event("h1", "shell", "achieved", access="root"), attempt_event("h1", "shell", "achieved", account={"name": "root"})):
        with pytest.raises(Refused, match="record_outcome"):
            ctx.store.apply(ev)
    assert ctx.store.state["last_seq"] == head


def test_a_record_tool_records_for_the_sessions_actor_and_takes_no_actor_or_kind(tmp_path):
    """A worker cannot forge the actor or the event kind: neither is in any `record_*` schema."""
    ctx = worker_ctx(tmp_path, "handler")
    mcp = mcp_over(ctx)
    call = caller(mcp)
    tools = {**tools_of(mcp), **tools_of(mcp_over(helper_ctx(tmp_path, "reporter", "h1")))}
    assert [r.name for r in RECORDS if {"actor", "kind"} & set(tools[r.name].input_schema["properties"])] == []
    seq = ctx.store.state["last_seq"]
    for forged in ({"actor": "operator"}, {"actor": "coordinator"}, {"kind": "scope.add"}):
        text = refused_text(call("record_map", hosts=[{"host": "h1", "ports": ["22/tcp:ssh"]}], **forged))
        assert f"unknown argument(s) {next(iter(forged))}" in text, text
        assert next(iter(forged)) in refused_text(call("record_map", hosts=[{"host": "h1", **forged}]))
    assert ctx.store.state["last_seq"] == seq
    call("record_map", hosts=[{"host": "h1", "ports": ["22/tcp:ssh"]}])
    assert [(e["kind"], e["actor"]) for e in ctx.store.log.events(seq)] == [("map.upsert_host", "worker:w1")]


def test_record_deadend_names_the_claims_id_and_takes_confirms_never_an_id(tmp_path):
    """record_deadend's schema offers `confirms` and no `id` (the store numbers dead ends); its reply names the id a
    structural dead end is claimed under, and the session that claimed it cannot confirm it."""
    ctx = worker_ctx(tmp_path, "handler")
    mcp = mcp_over(ctx)
    call = caller(mcp)
    props = tools_of(mcp)["record_deadend"].input_schema["properties"]
    assert "confirms" in props and "id" not in props
    dead = {"objective": "sqli on /login", "failure_signature": "waf 403", "deadend_kind": "structural",
            "why": "the JSON body was not tested"}
    reply = tool_text(call("record_deadend", **dead, name="login takes no quote"))
    assert "DE-1" in reply and ctx.store.state["dead_ends"][0]["name"] == "login takes no quote"
    assert "DE-1" in refused_text(call("record_deadend", **dead, confirms="DE-1"))
    assert [d["status"] for d in ctx.store.state["dead_ends"]] == ["claimed"]


def test_a_record_tool_is_served_to_exactly_the_roles_its_kinds_actor_rules_admit():
    """No role holds a record tool whose events the store refuses it, and every admitted role has the tool."""
    for rec in RECORDS:
        kinds = [m.model_fields["kind"].default for m in rec.models]
        assert set(TOOLS[rec.name].roles) == {r for r in roles("session") if all(records(r, k) for k in kinds)}, rec.name
    assert {r.name for r in RECORDS if TOOLS[r.name].roles == {"reporter"}} == {"record_report", "record_summary"}
    assert not any(records(role, kind) for role in roles("session") if role != "reporter"
                   for kind in ("finding.report", "report.summary"))


def test_only_a_reporter_session_is_given_documents_to_write_whatever_its_caller_names(tmp_path):
    """`write_deliverable` takes only `WorkerContext.deliverables`, which is empty for every other role."""
    d = scaffolded(tmp_path, type_="bugbounty", scope_in=("10.0.0.5",))
    names = ["analysis.md", "deliverables/index.md"]
    given = {role: set(context_of(d, role, scope_item=None, deliverables=names).deliverables)
             for role in roles("session")}
    assert given.pop("reporter") == set(names)
    assert all(names_given == set() for names_given in given.values()) and len(given) == len(roles("session")) - 1


def test_skill_tools_serve_the_real_corpus(tmp_path):
    """skill_load/skill_ref/skill_search through the actual MCP tool path (not the bare service)."""
    ctx = worker_ctx(tmp_path, "handler")
    refusals: list[str] = []
    ctx.on_refusal = refusals.append
    call = caller(mcp_over(ctx))

    text = tool_text(call("skill_load", name="osint-methodology"))
    assert text.startswith("# skill: osint-methodology")
    ref = tool_text(call("skill_ref", skill="binary-methodology", name="memory-corruption"))
    assert ref and ref != text
    text = tool_text(call("skill_ref", skill="osint-methodology", name="memory-corruption"))
    assert text.startswith("ERROR:") and "binary-methodology" in text and refusals == []
    found = tool_text(call("skill_search", query="ESC8"))
    assert found and found != ref and refusals == []


def test_spawn_helper_refuses_skill_names_the_corpus_lacks_and_passes_refs(tmp_path):
    """A ref without a skill and an unknown role are refused too. `surface` is for the screen role alone: a host, not
    a URL, stored lower-cased."""
    mcp, call, asked = spawning(tmp_path)
    task = {"role": "scout", "task": "map the API"}

    refused_text(call("spawn_helper", **task, skill="web-nope"))
    assert "soap" in refused_text(call("spawn_helper", **task, skill="web-api", refs=["graphql", "soap"]))
    refused_text(call("spawn_helper", **task, refs=["graphql"]))
    call("spawn_helper", **task, skill="web-api", refs=["graphql"])

    call("spawn_helper", role="cve", task="CVEs of Apache httpd 2.4.49", skill="cve-research", refs=["vetting"])
    refused_text(call("spawn_helper", role="planner", task="x"))

    assert "surface" in refused_text(call("spawn_helper", role="screen", task="drive the RDP"))
    refused_text(call("spawn_helper", role="screen", task="x", surface="rdp://10.0.0.5:3389/"))
    refused_text(call("spawn_helper", role="scout", task="x", surface="10.0.0.5"))
    call("spawn_helper", role="screen", task="drive the RDP", surface=" WIN-DC.corp.local ")
    assert asked() == [
        ("scout", {"task": "map the API", "skill": "web-api", "refs": ["graphql"]}),
        ("cve", {"task": "CVEs of Apache httpd 2.4.49", "skill": "cve-research", "refs": ["vetting"]}),
        ("screen", {"task": "drive the RDP", "surface": "win-dc.corp.local"})]
    props = tools_of(mcp)["spawn_helper"].input_schema["properties"]
    assert "surface" in props and "prior_attempts_path" not in props


@pytest.mark.parametrize("kind, bad, good, stored", [
    ("new-host", "not a host", "10.0.0.5/24", "10.0.0.0/24"),
    ("scope", "http://wifi.initech.lab/", "WiFi.Initech.LAB", "wifi.initech.lab")])
def test_a_host_gate_request_carries_a_valid_destination(tmp_path, kind, bad, good, stored):
    ctx = worker_ctx(tmp_path, "handler")
    refusals: list[str] = []
    ctx.on_refusal = refusals.append
    call = caller(mcp_over(ctx))

    missing = refused_text(call("gate_request", kind=kind, next_step="step"))
    invalid = refused_text(call("gate_request", kind=kind, next_step="step", host=bad))
    assert refusals == [missing, invalid]
    assert not open_gates(ctx.store, None)
    call("gate_request", kind=kind, next_step="step", host=good)
    call("gate_request", kind="noise", next_step="full sweep", host="10.0.0.9")
    gates = {g["kind"]: g for g in open_gates(ctx.store, None)}
    assert gates[kind]["host"] == stored and "host" not in gates["noise"]


def test_a_new_host_gate_request_takes_one_address_validated_and_scope_checked(tmp_path):
    """The address is the one the hostname was seen on. A refusal records nothing."""
    ctx = scope_ctx(tmp_path)
    ctx.store.apply({"kind": "scope.rule", "host": "10.13.37.66", "action": "deny"}, actor="operator")
    gave(ctx.store, "10.0.0.1", "10.13.37.10")
    gate = caller(mcp_over(ctx))
    portal = "portal.initech.lab"

    def call(**args):
        return gate("gate_request", **{"kind": "new-host", "next_step": "step", **args})
    for bad in ("10.13.37.0/24", "portal", "127.0.0.1"):
        refused_text(call(host=portal, address=bad))
    assert 'kind="new-host"' in refused_text(call(kind="scope", host=portal, address="10.13.37.10"))
    refused_text(call(host="10.13.37.9", address="10.13.37.10"))
    refused_text(call(host=portal, address="10.13.37.66"))
    assert not open_gates(ctx.store, None)
    call(host="Portal.Initech.LAB", address=" 10.13.37.10 ")
    (g,) = open_gates(ctx.store, None)
    assert (g["host"], g["address"]) == (portal, "10.13.37.10")


@pytest.mark.security
def test_s2_no_gate_is_opened_for_a_host_that_is_closed_or_excluded(tmp_path):
    """S2: only the operator lifts a deny. Caught: a scope gate approved by ctf's policy that put an allow in its
    place."""
    ctx = scope_ctx(tmp_path)
    ctx.store.apply({"kind": "scope.rule", "host": "shop.initech.lab", "action": "deny", "group": "www.initech.lab"},
                    actor="coordinator")
    gate = caller(mcp_over(ctx))
    for kind in ("scope", "new-host"):
        assert "no gate opens it" in refused_text(gate("gate_request", kind=kind, next_step="step", host="Shop.initech.lab"))
    assert not open_gates(ctx.store, None)


def test_a_link_local_host_is_asked_for_with_a_scope_gate_no_policy_approves_and_reported_by_no_new_host_gate(tmp_path):
    """`roe.auto_approve` may approve a new-host gate unattended, which puts the host in scope: hence the
    refusal of a link-local address in any spelling."""
    ctx = scope_ctx(tmp_path, mode="supervised")
    gate = caller(mcp_over(ctx))
    for host in ("169.254.169.254", "fe80::1%eth0", "::ffff:169.254.169.254", "FE80::/64", "169.254.0.0/15"):
        assert "link-local" in refused_text(gate("gate_request", kind="new-host", next_step="step", host=host)), host
    assert not open_gates(ctx.store, None)
    gate("gate_request", kind="new-host", next_step="step", host="10.13.37.9")
    gate("gate_request", kind="scope", next_step="read the instance role", host="169.254.169.254")
    asked = {g["kind"]: g for g in open_gates(ctx.store, None)}
    assert (asked["new-host"]["host"], asked["scope"]["host"]) == ("10.13.37.9", "169.254.169.254")
    for mode, want in (("auto", "deny"), ("supervised", "block"), ("ctf", "block")):
        eng = engagement_model("lab", mode=mode, roe={"auto_approve": ["scope", "new-host"]})
        assert open_gate_policy(profiles("lab").owner, "remote", eng, asked["scope"]) == want, mode
    refused_text(gate("gate_request", kind="new-host", next_step="step", host="2130706433"))
    gate("gate_request", kind="new-host", next_step="another", host="10.1")
    written = {g["host"] for g in open_gates(ctx.store, None) if g["kind"] == "new-host"}
    assert written == {"10.13.37.9", "10.1"}
    assert scope_check("host 10.0.0.1", out=["host 10.1"]).classify("10.1") == "excluded"


def test_record_map_of_a_host_signals_the_coordinator_from_its_thread_and_never_drops_a_hostname(tmp_path):
    ctx = worker_ctx(tmp_path, "handler")
    calls: list[str] = []
    ctx.pass_due = lambda: calls.append(threading.current_thread().name)
    call = caller(mcp_over(ctx))

    call("record_map", hosts=[{"host": "10.13.37.1", "hostnames": ["wifi.initech.lab"]}])
    call("record_map", components=[{"component": "src/app.py", "language": "python"}])
    assert len(calls) == 1 and calls[0] != threading.main_thread().name
    refused_text(call("record_map", hosts=[{"host": "10.13.37.1", "drop_hostnames": ["wifi.initech.lab"]}]))
    assert len(calls) == 1 and RW.hosts(ctx.store.map)[0]["hostnames"] == ["wifi.initech.lab"]


def test_record_map_records_each_entry_on_its_own_and_tells_the_refused_one_by_its_place(tmp_path):
    """A call that records no entry is a refusal; one with too many entries, or none, records nothing."""
    ctx = helper_ctx(tmp_path, "scout", "h1")
    mcp = mcp_over(ctx)
    call, tell = caller(mcp), text_caller(mcp)
    head = ctx.store.state["last_seq"]
    said = tell("record_map", hosts=[{"host": "10.0.0.1", "ports": ["22/tcp:ssh"]},
                                     {"host": "10.0.0.2", "facts": ["os-build=latest"]},
                                     {"host": "10.0.0.3", "facts": ["banner=nginx"]}],
                components=[{"component": "src/app.py", "language": "python"}])
    lines = said.splitlines()
    assert lines[0] == "recorded 3 of 4 entries" and lines[1].startswith("hosts 2: refused: ") and "os-build" in lines[1]
    assert [e.get("host") or e["component"] for e in ctx.store.log.events(head)] == ["10.0.0.1", "10.0.0.3", "src/app.py"]
    assert ctx.budget.calls == 1
    head = ctx.store.state["last_seq"]
    assert "hosts 1" in refused_text(call("record_map", hosts=[{"host": "10.0.0.2", "facts": ["os-build=latest"]}]))
    refused_text(call("record_map", hosts=[{"host": f"10.0.1.{n}"} for n in range(MAP_ENTRIES_MAX + 1)]))
    refused_text(call("record_map"))
    assert ctx.store.state["last_seq"] == head


def test_record_map_keeps_the_addresses_of_a_hosts_interfaces_with_who_recorded_them_and_the_brief_shows_them(tmp_path):
    """As `ip addr` lists them: the prefix length goes, and the host's own key and the special ones are left out. An entry
    that names a network, or what is no address, is refused by itself."""
    ctx = worker_ctx(tmp_path, "handler", row="10.0.0.1")
    mcp = mcp_over(ctx)
    call, tell = caller(mcp), text_caller(mcp)
    said = tell("record_map", hosts=[
        {"host": "10.0.0.1", "addresses": ["127.0.0.1/8", "10.0.0.1/24", "10.77.2.2/16", "fe80::1%eth1/64", "fd00:2::5/64", "10.77.2.2"]},
        {"host": "10.0.0.2", "addresses": ["10.77.3.9", "10.77.3.0/24"]}]).splitlines()
    assert said[0] == "recorded 1 of 2 entries" and said[1].startswith("hosts 2: refused: ") and "10.77.3.0/24" in said[1]
    for wrong in ("10.77.3.255/24", "eth0", "", "10.0.0.5/99"):
        refused_text(call("record_map", hosts=[{"host": "10.0.0.2", "addresses": [wrong]}]))
    assert ctx.store.state[PL.ADDRESSES] == [{"host": "10.0.0.1", "address": a, "by": "worker:w1"}
                                             for a in ("10.77.2.2", "fd00:2::5")]
    assert "\n  addresses: 10.77.2.2, fd00:2::5" in VW.view(*ctx.store.snapshot(), "spawn-brief", "10.0.0.1")


def _bounty_reporter(root, **kw):
    """A bug bounty reporter's context: F-001 to F-003 accepted (critical, low, info), F-004 pending high
    and an accepted critical finding whose explicit id is a path."""
    d = scaffolded(root, type_="bugbounty", scope_in=("10.0.0.5",))
    with EventStore(d) as st:
        for sev in ("critical", "low", "info", "high"):
            st.apply({"kind": "finding.add", "title": f"{sev} finding", "severity": sev, "artifact": f"evidence/{sev}.txt"})
        st.apply({"kind": "finding.add", "id": "../../evil", "title": "path id", "severity": "critical",
                  "artifact": "evidence/path.txt"})
        for fid in ("F-001", "F-002", "F-003", "../../evil"):
            st.apply({"kind": "finding.review", "id": fid, "verdict": "accept"})
    return context_of(d, "reporter", scope_item=None, **kw)


def test_write_deliverable_writes_only_the_documents_of_the_sessions_deliverable_set(tmp_path):
    """A per-finding report exists only for an accepted finding rated low or higher whose id is a file name. A
    close-out round narrows the set to the documents it rewrites."""
    pod = MemoryPod()
    call = caller(mcp_over(_bounty_reporter(tmp_path / "bounty"), pod))
    ok = {"analysis.md": "analysis.md", "deliverables/index.md": "deliverables/index.md",
          "deliverables/F-001.md": "report one", "deliverables/F-002.md": "report two"}    # a report's text names no id
    for name, text in ok.items():
        assert tool_text(call("write_deliverable", name=name, content=text)) == f"/workspace/{name}"
    for bad in ("report.md", "writeup.md", "executive-summary.md", "debrief.md", "deliverables/F-003.md",
                "deliverables/F-004.md", "deliverables/F-009.md", "deliverables/../../evil.md", "../../evil.md",
                "deliverables/../analysis.md", "../analysis.md", "/workspace/analysis.md", "./analysis.md",
                "deliverables//F-001.md", "deliverables/F-001.md/../../../etc/x.md", "findings/F-001.md",
                "deliverables", "deliverables/", ""):
        refused_text(call("write_deliverable", name=bad, content="x"))
    assert pod.files == {f"/workspace/{n}": text for n, text in ok.items()}

    round_two = MemoryPod()
    call = caller(mcp_over(_bounty_reporter(tmp_path / "round", deliverables=["deliverables/F-002.md"]), round_two))
    refused_text(call("write_deliverable", name="analysis.md", content="x"))
    call("write_deliverable", name="deliverables/F-002.md", content="fixed")
    assert round_two.files == {"/workspace/deliverables/F-002.md": "fixed"}

    lab = MemoryPod()
    call = caller(mcp_over(context_of(scaffolded(tmp_path / "lab", scope_in=("10.0.0.5",)), "reporter",
                                      scope_item=None), lab))
    call("write_deliverable", name="writeup.md", content="w")
    refused_text(call("write_deliverable", name="deliverables/index.md", content="x"))
    assert lab.files == {"/workspace/writeup.md": "w"}

    client = MemoryPod()                         # a client's views are rendered: the reporter writes its analysis alone
    call = caller(mcp_over(context_of(scaffolded(tmp_path / "client", type_="client", scope_in=("10.0.0.5",)),
                                      "reporter", scope_item=None), client))
    call("write_deliverable", name="analysis.md", content="a")
    for view in ("executive-summary.md", "report.md", "ledger.md"):
        assert "analysis.md" in refused_text(call("write_deliverable", name=view, content="x"))
    assert client.files == {"/workspace/analysis.md": "a"}


# One name of each kind `internal_names.find` knows, in each form the ledger, the exec service and the pod give it.
INTERNAL_NAMES = (("finding id", "F-001"), ("finding id", "F-001.2"), ("finding id", "F-001.e1"),
                  ("finding id", "F-001.2.e3"), ("dead-end id", "DE-4"), ("cleanup id", "cl-7"), ("cleanup id", "fx-2"),
                  ("job id", "20261101-000001-abc001"), ("evidence path", "evidence/poc/run1.log"),
                  ("evidence path", "./evidence/b.txt"), ("evidence path", "/workspace/evidence/c.txt"),
                  ("engagement slug", "Acme-Portal"), ("engagement slug", SLUG))


def _named_reporter(root, type_, title="high finding", **kw):
    """A reporter's context on an engagement of `type_` whose slug is `SLUG` (two words, so it is an internal name)
    and whose ledger holds one accepted high finding, F-001, titled `title`; `kw`: `context_of`'s."""
    repo = {"kind": "repo", "value": _REPO, "commit": "0123456789abcdef0123456789abcdef01234567"}
    scope = [repo if type_ == "codeaudit" else {"kind": "host", "value": "10.0.0.5"}]
    d = new_engagement(root, SLUG, type_, mode="supervised", scope=scope)
    with EventStore(d) as st:
        st.apply({"kind": "finding.add", "title": title, "severity": "high", "artifact": "evidence/high.txt"})
        st.apply({"kind": "finding.review", "id": "F-001", "verdict": "accept"})
    return context_of(d, "reporter", scope_item=None, **kw)


@pytest.mark.security
@pytest.mark.parametrize(("type_", "name"), sorted(FILLED))
def test_write_deliverable_refuses_a_document_a_third_party_reads_that_holds_an_internal_name(tmp_path, type_, name):
    """The refusal names the kind, the name and the heading, at most five of them, and the round hears of every write,
    refused or not."""
    pod, heard = MemoryPod(), []
    tell = lambda _w, n, hits: heard.append((n, [str(h) for h in hits]))
    call = caller(mcp_over(_named_reporter(tmp_path, type_, on_deliverable=tell), pod))
    filled = FILLED[type_, name]
    for kind, text in INTERNAL_NAMES:
        said = refused_text(call("write_deliverable", name=name, content=f"{filled}\n## Notes\nas {text} shows\n"))
        assert f"{name} is read by a third party and holds the document: {kind} {text} (notes)" in said, said
        assert "nothing was written" in said
    assert heard == [(name, [f"the document, notes: {kind} {text}"]) for kind, text in INTERNAL_NAMES]
    many = refused_text(call("write_deliverable", name=name, content=" ".join(f"F-00{n}" for n in range(1, 8))))
    assert "finding id F-005 (opening); and 2 more" in many and "F-006" not in many
    assert pod.files == {} and len(heard[-1][1]) == 7
    assert tool_text(call("write_deliverable", name=name, content=filled)) == f"/workspace/{name}"
    assert pod.files == {f"/workspace/{name}": filled} and heard[-1] == (name, [])


@pytest.mark.security
@pytest.mark.parametrize(("type_", "name", "taken"), [("codeaudit", "report.md", False), ("codeaudit", "analysis.md", True),
                                                      ("client", "analysis.md", False), ("lab", "writeup.md", True)])
@pytest.mark.parametrize("provided", [True, False])
def test_c4_the_reporter_is_refused_a_document_that_quotes_a_registered_credentials_value_and_told_which(
        tmp_path, type_, name, taken, provided):
    """C4: the value is a password no detector knows. The refusal names the credential and never the value; the
    operator's own documents on a type that gates no secrets may quote it."""
    secret, heard = "Winter" + "Garden", []
    ctx = _named_reporter(tmp_path, type_, on_deliverable=lambda _w, n, hits: heard.append((n, [str(h) for h in hits])))
    ref = "evidence/provided/jdoe.password" if provided else "loot/db.txt"
    pod = MemoryPod({} if provided else {ref: f"{secret}\n"})
    if provided:
        d = with_provided(ctx.store.dir, {"username": "jdoe", "secret_file": "creds/jdoe"}, secret=f"{secret}\n")
        ctx = context_of(d, "reporter", scope_item=None, on_deliverable=ctx.on_deliverable)
    else:
        ctx.store.apply({"kind": "cred.set", "cred": ref, "type": "password", "found_on": "10.0.0.5"})
    before, call = dict(pod.files), caller(mcp_over(ctx, pod))
    if taken:
        assert tool_text(call("write_deliverable", name=name, content=f"it takes {secret}\n")) == f"/workspace/{name}"
        return
    said = refused_text(call("write_deliverable", name=name, content=f"it takes {secret}\n"))
    assert ref in said and secret not in said and "nothing was written" in said and pod.files == before
    [(told, [why])] = heard
    assert told == name and ref in why and secret not in why
    assert tool_text(call("write_deliverable", name=name, content="it takes the password\n")) == f"/workspace/{name}"


def test_write_deliverable_writes_the_operators_documents_with_their_ids_and_evidence_paths(tmp_path):
    """The analysis of every work, a bug bounty's index and a lab's write-up are the operator's own: each is written
    with ledger ids, a job id, `evidence/` paths and the engagement's name in it."""
    internal = f"F-001.2 (DE-4, fx-2), job 20261101-000001-abc001, evidence/poc/run1.log, the {SLUG} run\n"
    sets = {"bugbounty": ["analysis.md", "deliverables/index.md"], "codeaudit": ["analysis.md"], "osint": ["analysis.md"],
            "lab": ["analysis.md", "writeup.md"], "client": ["analysis.md"]}
    for type_, names in sets.items():
        pod = MemoryPod()
        call = caller(mcp_over(_named_reporter(tmp_path / type_, type_), pod))
        for name in names:
            assert tool_text(call("write_deliverable", name=name, content=internal)) == f"/workspace/{name}"
        assert pod.files == {f"/workspace/{n}": internal for n in names}


def test_a_per_finding_report_is_checked_whichever_finding_a_round_names_it_for(tmp_path):
    """A round's report is read by a third party by its name alone, `<dir>/<finding id>.md`: one the ledger holds no
    candidate for by the time the session starts is refused for an internal name like any other."""
    pod = MemoryPod()
    call = caller(mcp_over(_named_reporter(tmp_path, "bugbounty", deliverables=["deliverables/F-009.md"]), pod))
    assert "finding id F-001" in refused_text(call("write_deliverable", name="deliverables/F-009.md", content="as F-001"))
    assert pod.files == {}


def test_a_work_file_that_names_no_audience_loads_and_every_document_it_has_written_is_checked(tmp_path, monkeypatch):
    """With no `audience` key, every document but `analysis.md` is a client's, a lab's write-up included."""
    from magi.engagement.deliverables import audience
    for p in (own_content(monkeypatch, tmp_path / "content", "work") / "work").glob("*.yaml"):
        p.write_text(re.sub(r"(?m)^  audience: .*\n", "", p.read_text()))
    load_work.cache_clear()
    try:
        written = [("lab", "writeup.md"), ("bugbounty", "deliverables/index.md"), ("bugbounty", "deliverables/F-001.md"),
                   ("codeaudit", "report.md"), ("osint", "dossier.md")]
        assert {audience(profiles(t).work, name) for t, name in written} == {"client"}
        assert {audience(profiles(t).work, "analysis.md") for t in ("lab", "bugbounty", "codeaudit", "osint", "client")} == {
            "internal"}
        pod = MemoryPod()
        call = caller(mcp_over(_named_reporter(tmp_path / "lab", "lab"), pod))
        assert "finding id F-001 (opening)" in refused_text(call("write_deliverable", name="writeup.md", content="as F-001"))
        assert tool_text(call("write_deliverable", name="analysis.md", content="as F-001")) == "/workspace/analysis.md"
        assert pod.files == {"/workspace/analysis.md": "as F-001"}
    finally:
        load_work.cache_clear()


def test_a_word_of_the_targets_own_that_reads_as_an_internal_name_is_written_with_a_space_for_its_hyphen(tmp_path):
    """The words are an F-16 feed and the postcode DE-10115, which read as a finding id and a dead-end id."""
    pod = MemoryPod()
    ctx = _named_reporter(tmp_path, "bugbounty", title="F-16 telemetry feed answers anyone")
    call = caller(mcp_over(ctx, pod))
    [finding] = ctx.store.state["findings"]
    report = f"# {finding['title']} — Acme Portal — HackerOne report\n\n## Asset\nThe office network at DE-10115 Berlin.\n"
    said = refused_text(call("write_deliverable", name="deliverables/F-001.md", content=report))
    assert "finding id F-16" in said and "dead-end id DE-10115 (asset)" in said
    assert "(F 16)" in said and pod.files == {}
    spaced = report.replace("F-16", "F 16").replace("DE-10115", "DE 10115")
    assert tool_text(call("write_deliverable", name="deliverables/F-001.md", content=spaced)) == "/workspace/deliverables/F-001.md"
    assert pod.files == {"/workspace/deliverables/F-001.md": spaced}


def test_record_finding_names_its_root_cause_as_a_slug_and_a_known_one_records_an_instance(tmp_path):
    """record_finding's schema requires `root_cause`, a slug: a call without one or with another shape is refused
    naming it, nothing recorded; a second draft with the same root cause is recorded as the first one's instance."""
    ctx = worker_ctx(tmp_path, "handler")
    mcp = mcp_over(ctx, drafts_pod("findings/h1-a.md", "findings/h1-b.md"))
    call = caller(mcp)
    assert "root_cause" in tools_of(mcp)["record_finding"].input_schema["required"]
    base = {"title": "t", "severity": "low", "draft": "findings/h1-a.md", "artifact": "evidence/a.txt"}
    seq = ctx.store.state["last_seq"]
    for bad in ({}, {"root_cause": "SQLi in search"}, {"root_cause": "x" * 49}):
        assert "root_cause" in refused_text(call("record_finding", **base, **bad))
    assert ctx.store.state["last_seq"] == seq
    assert "F-001" in tool_text(call("record_finding", **base, root_cause="sqli-search"))
    assert "F-001.1" in tool_text(call("record_finding", **{**base, "draft": "findings/h1-b.md"}, root_cause="sqli-search"))


def test_record_finding_files_a_draft_at_a_findings_fix_site_on_its_host_as_its_entry_point_and_names_no_site(tmp_path):
    """A second draft naming the first one's fix site in another spelling is recorded as its entry point, the reply
    naming it; the normal form the store stamps (`site`) is no parameter of the tool."""
    ctx = worker_ctx(tmp_path, "handler")
    mcp = mcp_over(ctx, drafts_pod("findings/h1-a.md", "findings/h1-b.md"))
    call = caller(mcp)
    assert "site" not in tools_of(mcp)["record_finding"].input_schema["properties"]
    base = {"title": "t", "severity": "low", "artifact": "evidence/a.txt"}
    assert "F-001" in tool_text(call("record_finding", **base, draft="findings/h1-a.md", root_cause="idor-orders",
                                     fix_site="app/orders.py:load_order"))
    out = tool_text(call("record_finding", **base, draft="findings/h1-b.md", root_cause="idor-invoices",
                         fix_site="./App/orders.py:Load_Order", affected="http://h1/invoices"))
    assert "F-001.e1" in out and "http://h1/invoices" in out
    assert "refused" not in tool_text(call("record_finding", **base, draft="findings/h1-b.md", root_cause="idor-invoices",
                                           fix_site="./App/orders.py:Load_Order"))


def test_record_finding_refuses_a_draft_missing_or_leaving_empty_a_section_of_its_type_naming_them(tmp_path):
    """A heading in a code block or a `###` one is no section; any case of a `#` or `##` heading counts."""
    ctx = worker_ctx(tmp_path, "handler")
    ctx.finding_sections = tuple(profiles("codeaudit").work.finding_sections)
    partial = ("# x\n## summary\nheap overflow\n## PATH\nmain -> parse\n## Impact\n\n## Evidence\nevidence/x.txt\n"
               "```\n## Auth state\n```\n### Preconditions\nnone\n")
    pod = MemoryPod({"findings/h1-x.md": partial, "evidence/x.txt": "a heap overflow\n"})
    args = {"title": "x", "severity": "high", "draft": "findings/h1-x.md", "artifact": "evidence/x.txt",
            "root_cause": "heap-overflow-parse"}
    text = refused_text(caller(mcp_over(ctx, pod))("record_finding", **args))
    assert all(name in text for name in ("Auth state", "Preconditions", "Impact", "Fidelity"))
    assert not ctx.store.state["findings"]
    (empty := tmp_path / "pod").mkdir()                                      # a pod workspace holding no draft
    unreadable = caller(mcp_over(ctx, host_exec(empty)))
    assert "findings/h1-x.md" in refused_text(unreadable("record_finding", **args))
    pod.files["/workspace/findings/h1-x.md"] = finding_draft("x", ctx.finding_sections)
    assert "F-001" in tool_text(caller(mcp_over(ctx, pod))("record_finding", **args))
