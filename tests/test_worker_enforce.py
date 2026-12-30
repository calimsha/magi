"""Scope enforcement of a worker context (`WorkerContext.check_scope`, `_enforce`): the unknown-host policies, refusal
kinds, ctf auto-scope, the exec, job and gui tools, and the context every worker session gets."""
import asyncio
import base64
import copy
import ipaddress
from dataclasses import replace
from typing import cast

import pytest
from fixtures.engyaml import amend_engagement, edit_yaml
from fixtures.linecheck_scope import exec_line, passed
from fixtures.pod import DirPod, scripted_exec, stub_pod_network
from fixtures.pod import VncPod as _GuiPod
from fixtures.scope import scope_check
from fixtures.worker import (
    caller,
    context_of,
    mcp_over,
    ran,
    refused_reason,
    refused_text,
    tool_text,
)
from fixtures.worker import scope_ctx as _scope_ctx
from fixtures.worker_enforce import _ran
from fixtures.worker_enforce import pod_context as _pod_context
from fixtures.worker_enforce import serve_eng as _serve_eng

from magi.cli.common import harness_cfg
from magi.config.schema import roles
from magi.engagement.models import ScopeEntry
from magi.exec.extract.tables import Reader
from magi.exec.scope import HELD, ScopeCheck
from magi.exec.service import ExecError
from magi.mcp.refusal import ToolRefused
from magi.mcp.worker import OUT_DENIED, OUT_UNDECLARED, OUT_UNREAD, build_worker_mcp
from magi.state.modes import UnknownHostsPolicy

PLACES = {"contact": "nc {} 80", "mention": "git commit -m 'Reviewed {} earlier'", "a URL aside": "echo http://{}/x",
          "aside": "echo {}"}
HOSTS = {"excluded": "192.0.2.9", "held": "held.acme.htb", "unread": "silent.acme.htb", "link-local": "169.254.169.254",
         "undeclared": "203.0.113.9"}
# What a line comes to whose one destination stands there and is that: the kind of its refusal, the words of its note, or
# "" where it passes unsaid (ADR-0040). `POLICY`: as the role and the unknown-host policy say.
POLICY, OUTSIDE = "policy", "outside the declared scope"
COMES_TO = {
    "contact": {"excluded": OUT_DENIED, "held": HELD, "unread": OUT_UNREAD, "link-local": POLICY, "undeclared": POLICY},
    "mention": {"excluded": OUT_DENIED, "held": HELD, "unread": OUT_UNREAD, "link-local": OUTSIDE, "undeclared": OUTSIDE},
    "a URL aside": {"excluded": "excluded from the scope", "held": HELD, "unread": "", "link-local": OUTSIDE, "undeclared": OUTSIDE},
    "aside": {"excluded": "excluded from the scope", "held": HELD, "unread": "", "link-local": "", "undeclared": ""}}


@pytest.mark.parametrize("role", ["handler", "cve"])
@pytest.mark.parametrize("policy", ["refuse", "gate", "allow", "add"])
def test_what_a_line_comes_to_is_told_by_where_its_destination_stands_what_it_is_the_role_and_the_policy(
        tmp_path, policy: UnknownHostsPolicy, role):
    """ADR-0040's table: only an undeclared or link-local destination follows the role and unknown-host policy, and
    nothing else opens a gate (docs/architecture/scope.md)."""
    ctx = _scope_ctx(tmp_path, role, policy)
    inside = [ScopeEntry(kind="host", value=HOSTS["held"], after=["/workspace/app"]), ScopeEntry(kind="host", value=HOSTS["unread"])]
    ctx.scope = ScopeCheck(inside, [ScopeEntry(kind="host", value=HOSTS["excluded"])], (), (), ctx.store, (), inside[:1])
    ctx.scope.resolve_many = lambda names: {n: (set(), "") for n in names if n != HOSTS["unread"]}
    gated = set()
    for place, line in PLACES.items():
        for kind, host in HOSTS.items():
            refused, notes, want = None, "", COMES_TO[place][kind]
            try:
                notes = passed(ctx, line.format(host))
            except ToolRefused as e:
                refused = str(e)
            if want == POLICY and policy == "allow" and kind == "undeclared" and role != "cve":
                want = ""
            elif want == POLICY:
                gated |= {host} if policy == "gate" and role != "cve" else set()
                want = OUT_UNDECLARED
            stops = place == "contact" or place == "mention" and want != OUTSIDE
            assert (refused is not None) == (stops and want != ""), (place, kind, refused)
            assert want in (refused or notes) and bool(want) == bool(refused or notes), (place, kind, refused, notes)
            assert {g["host"] for g in ctx.store.state["gates"]["open"]} == gated, (place, kind)


# commands that give a domain with an account of it
WITH_DOMAIN = ("nxc smb 10.0.0.7 -u bob -p pw -d corp.lab", "secretsdump.py corp.lab/bob:pw@10.0.0.7",
               "GetUserSPNs.py corp.lab/bob:pw -dc-ip 10.0.0.7", "bloodyAD -d corp.lab -u bob -p pw --host 10.0.0.7 get writable")


def _on_range(tmp_path, policy: UnknownHostsPolicy):
    ctx = _scope_ctx(tmp_path, policy=policy)
    ctx.scope = scope_check("cidr 10.0.0.0/24", rules=ctx.store)
    return ctx


@pytest.mark.security
@pytest.mark.parametrize("policy", ["refuse", "gate"])
def test_the_own_name_of_a_known_ad_domain_passes_and_no_other_name_does(tmp_path, policy):
    """S1: once the ledger knows an AD domain, its own name passes with no gate or rule, while a machine under it,
    another domain and a name the operator denied are refused."""
    ctx = _on_range(tmp_path, policy)
    for line in WITH_DOMAIN:
        assert refused_reason(passed, ctx, line).startswith(OUT_UNDECLARED)
    ctx = _on_range(tmp_path / "known", policy)
    ctx.store.apply({"kind": "directory.upsert", "domain": "corp.lab"})
    before = ctx.store.state["last_seq"]
    for line in WITH_DOMAIN:
        passed(ctx, line)
    assert ctx.store.state["last_seq"] == before
    for name in ("hr.corp.lab", "corp.lab.evil.test", "other.lab"):
        assert refused_reason(passed, ctx, f"nxc smb 10.0.0.7 {name} -u bob -p pw -d corp.lab").startswith(
            OUT_UNDECLARED)
    ctx.store.apply({"kind": "scope.rule", "host": "corp.lab", "action": "deny"})
    assert refused_reason(passed, ctx, WITH_DOMAIN[0]).startswith(OUT_DENIED)


def test_in_ctf_a_known_ad_domain_passes_whatever_its_top_level_domain(tmp_path):
    """ctf adds a lab name by itself and refuses any other: a lab's domain under a public top-level domain passes once
    the ledger knows it, and a machine under it is still refused."""
    line = "nxc smb 10.0.0.7 -u bob -p pw -d corp.example.com"
    ctx = _on_range(tmp_path, "add")
    assert refused_reason(passed, ctx, line).startswith(OUT_UNDECLARED)
    ctx.store.apply({"kind": "directory.upsert", "domain": "corp.example.com"})
    passed(ctx, line)
    assert refused_reason(passed, ctx, "nxc smb dc01.corp.example.com -u bob -p pw").startswith(OUT_UNDECLARED)


@pytest.mark.security
@pytest.mark.parametrize(("answer", "passes"), [
    ({"corp.lab": ({"10.0.0.7", "10.0.0.8"}, "")}, True), ({"corp.lab": (set(), "")}, True),
    ({"corp.lab": ({"10.0.0.7", "10.9.0.7"}, "")}, False), ({"corp.lab": ({"203.0.113.9"}, "")}, False), ({}, False),
], ids=("inside the scope", "to nothing", "one controller outside", "a public site", "no answer"))
def test_the_name_of_a_known_ad_domain_passes_only_while_the_pod_resolves_it_inside_the_scope(tmp_path, answer, passes):
    ctx = _on_range(tmp_path, "gate")
    ctx.store.apply({"kind": "directory.upsert", "domain": "corp.lab"})
    cast(ScopeCheck, ctx.scope).resolve_many = lambda names: {n: answer[n] for n in names if n in answer}
    if passes:
        passed(ctx, WITH_DOMAIN[0])
    else:
        assert refused_reason(passed, ctx, WITH_DOMAIN[0]).startswith(OUT_UNDECLARED)
    assert [g["host"] for g in ctx.store.state["gates"]["open"]] == ([] if passes else ["corp.lab"])


# a command reaching a link-local address or range -> the scope.in entry that declares it
LINK_LOCAL = {"curl -s http://169.254.169.254/latest/meta-data/": "host 169.254.169.254",
              "ping -c1 169.254.10.20": "cidr 169.254.10.0/24",
              "ping6 -c1 fe80::1%eth0": "host fe80::1%eth0",
              "curl -s http://[::ffff:169.254.169.254]/": "host 169.254.169.254",
              "nmap -sn 169.254.20.0/24": "cidr 169.254.0.0/16"}


@pytest.mark.parametrize("policy", ["refuse", "gate", "allow", "add"])
def test_exec_refuses_a_link_local_destination_under_every_policy_until_the_operator_declares_it(tmp_path, policy):
    """A link-local destination (a neighbour, the metadata service) is refused before the pod runs it, under every
    policy, until scope.in or an operator allow declares it; loopback runs undeclared."""
    pod = DirPod(tmp_path)
    ctx = _scope_ctx(tmp_path, policy=policy)
    call = caller(mcp_over(ctx, pod))
    for command in LINK_LOCAL:
        text = refused_text(call("exec", command=command))
        assert OUT_UNDECLARED in text and ("link-local" in text or policy == "gate"), command
    assert OUT_UNDECLARED in refused_text(call("exec", command="curl -s http://10.0.0.1/ http://169.254.169.254/"))
    assert pod.ran == [] and not ctx.store.state.get("scope_rules")
    gated = {"169.254.169.254", "169.254.10.20", "fe80::1", "169.254.20.0/24"} if policy == "gate" else set()
    assert {g["host"] for g in ctx.store.state["gates"]["open"]} == gated
    if policy == "allow":
        text = refused_text(call("exec", command="curl -s http://203.0.113.9/ http://169.254.169.254/"))
        assert OUT_UNDECLARED in text and "169.254.169.254 is not in scope" in text
        assert 'gate_request(kind="scope", host="169.254.169.254"' in text
        ran(call, pod, "curl -s http://203.0.113.9/")
    ran(call, pod, "curl -s http://127.0.0.1:8080/health http://[::1]:8080/")

    for command, entry in LINK_LOCAL.items():
        ctx.scope = scope_check("host 10.0.0.1", entry, rules=ctx.store)
        ran(call, pod, command)
    ctx.scope = scope_check("host 10.0.0.1", rules=ctx.store)
    assert OUT_UNDECLARED in refused_text(call("exec", command="ping6 -c1 fe80::1%eth0"))
    ctx.store.apply({"kind": "scope.rule", "host": "fe80::/64", "action": "allow"}, actor="operator")
    ran(call, pod, "ping6 -c1 fe80::1%eth0")


@pytest.mark.parametrize("policy", ["refuse", "gate", "allow", "add"])
def test_an_ipv4_mapped_dev_tcp_host_is_its_ipv4_address_under_every_policy(tmp_path, policy):
    """A `/dev/tcp` or `/dev/udp` host written as an IPv4-mapped IPv6 literal is checked as the IPv4 address it maps,
    under every unknown-host policy."""
    ctx = _scope_ctx(tmp_path, policy=policy, out=["host 10.0.0.9"])
    sc = cast(ScopeCheck, ctx.scope)
    for line in ("exec 3<>/dev/tcp/::ffff:{}/80", "echo x > /dev/udp/::ffff:{}/53"):
        for host, out, explicit, link in (("10.0.0.9", OUT_DENIED, True, False),
                                          ("169.254.169.254", OUT_UNDECLARED, False, True)):
            cmd = line.format(host)
            assert refused_reason(passed, ctx, cmd).startswith(out), cmd
            v = sc.verdict(cmd, reader=Reader.EXEC)
            assert v is not None and (v.host, v.explicit, v.link_local) == (host, explicit, link), cmd
        scoped = line.format("10.0.0.1")
        passed(ctx, scoped)
        assert sc.destinations(scoped) == ([("10.0.0.1", ipaddress.ip_network("10.0.0.1"))], []), scoped
    gated = {"169.254.169.254"} if policy == "gate" else set()
    assert {g["host"] for g in ctx.store.state["gates"]["open"]} == gated
    assert not ctx.store.state.get("scope_rules")


def test_scope_refusals_name_their_kind_and_only_an_undeclared_one_offers_the_scope_gate(tmp_path):
    """An explicit exclusion is refused as `(denied)` and offers no gate; an undeclared destination as `(unknown
    destination, …)`, naming the `scope` gate to request under `refuse` and for a public host under ctf `add`."""
    ctx = _scope_ctx(tmp_path, out=["host 10.0.0.250"])

    for policy in ("refuse", "gate", "add"):
        ctx.scope_unknown = policy
        text = refused_reason(passed, ctx, "curl http://10.0.0.250/")
        assert text.startswith(OUT_DENIED) and "gate_request" not in text, (policy, text)
    ctx.store.apply({"kind": "scope.rule", "host": "evil.top", "action": "deny"}, actor="operator")
    text = refused_reason(passed, ctx, "curl https://evil.top/")
    assert text.startswith(OUT_DENIED) and "gate_request" not in text

    ctx.scope_unknown = "refuse"
    text = refused_reason(passed, ctx, "curl https://x.test/")
    assert text.startswith(OUT_UNDECLARED) and 'gate_request(kind="scope", host="x.test"' in text
    assert not ctx.store.state["gates"]["open"]                      # offered, never opened on the worker's behalf
    ctx.scope_unknown = "add"
    text = refused_reason(passed, ctx, "curl https://attacker.io/")
    assert text.startswith(OUT_UNDECLARED) and 'gate_request(kind="scope", host="attacker.io"' in text
    assert not ctx.store.state["gates"]["open"]
    ctx.role = "scout"                                               # it holds no gate_request
    for policy in ("refuse", "add"):
        ctx.scope_unknown = policy
        text = refused_reason(passed, ctx, "curl https://attacker.io/")
        assert text.startswith(OUT_UNDECLARED) and "gate_request" not in text and "hand-back" in text


class _Lookups:
    """A `scripted_exec` pod with no address of its own, resolving names from `dns`; while `down`, every call fails as
    on a pod that is gone."""

    def __init__(self, dns: dict[str, str]) -> None:
        self.dns, self.down = dns, False

    def __call__(self, script: str, *, args=(), stdin: bytes | None = None) -> tuple[int, str, str]:
        if self.down:
            raise ExecError("pod container no-such-container not found")
        return 0, "".join(f"{n} {self.dns[n]} STREAM {n}\n" for n in args if n in self.dns), ""


def _lookup_world(tmp_path, pod_dns: dict[str, str], *, policy: UnknownHostsPolicy = "refuse", out=(), rules=()):
    """(context, pod, lookups, call): a handler under `policy` scoping 10.0.0.1, excluding `out`, with the operator's
    `rules` ((host, action)); its scope check asks `_Lookups` and caches nothing."""
    (tmp_path / "pod").mkdir()
    pod, lookups = DirPod(tmp_path / "pod"), _Lookups(pod_dns)
    ctx = _scope_ctx(tmp_path, policy=policy, out=out)
    for host, action in rules:
        ctx.store.apply({"kind": "scope.rule", "host": host, "action": action}, actor="operator")
    sc = cast(ScopeCheck, ctx.scope)
    sc.resolve_ttl = sc.resolve_retry = 0.0
    sc.bind_pod(scripted_exec(lookups))
    return ctx, pod, lookups, caller(mcp_over(ctx, pod))


@pytest.mark.security
@pytest.mark.parametrize("policy,out,denied", [("refuse", ["cidr 203.0.113.0/24"], None), ("gate", ["host 203.0.113.9"], None),
                                               ("allow", ["cidr 203.0.113.0/24"], None), ("add", ["cidr 203.0.113.0/24"], None),
                                               ("allow", [], "203.0.113.9")])
def test_a_name_the_scope_admits_is_refused_while_the_pod_cannot_say_what_an_exclusion_holds_of_it(tmp_path, policy, out,
                                                                                                 denied):
    """Where an exclusion holds an address, an admitted name the pod cannot resolve is refused under every policy, as
    a check not answered and not as excluded."""
    names = {"www.acme.test": "203.0.113.9", "api.acme.test": "198.51.100.7"}
    rules = [*((n, "allow") for n in names), *([(denied, "deny")] if denied else [])]
    ctx, pod, lookups, call = _lookup_world(tmp_path, names, policy=policy, out=out, rules=rules)
    recorded = copy.deepcopy(ctx.store.state["scope_rules"])
    lookups.down = True
    for name in names:
        text = refused_text(call("exec", command=f"curl http://{name}/"))
        assert text.startswith(f"REFUSED: {OUT_UNREAD}") and OUT_DENIED not in text, text
        assert f"{name} cannot be compared with scope.out and the operator's denies" in text, text
        assert "the pod could not be asked what it resolves to" in text, text
    assert pod.ran == [] and ctx.store.state["gates"]["open"] == [] and ctx.store.state["scope_rules"] == recorded
    lookups.down = False
    text = refused_text(call("exec", command="curl http://www.acme.test/"))
    assert text.startswith(f"REFUSED: {OUT_DENIED}") and "www.acme.test resolves to 203.0.113.9" in text, text
    ran(call, pod, "curl http://api.acme.test/")


def test_what_is_refused_whatever_the_pod_answers_is_refused_before_a_name_it_could_not_be_asked_about(tmp_path):
    """While the pod cannot be asked, a call that also names an excluded destination or random targets is refused for
    that, in any order; an undeclared one does not hide the unread name."""
    rules = [("www.acme.test", "allow"), ("old.acme.test", "deny")]
    ctx, pod, lookups, call = _lookup_world(tmp_path, {}, policy="allow", out=["cidr 203.0.113.0/24"], rules=rules)
    lookups.down = True
    for command, why in (("curl http://www.acme.test/ http://old.acme.test/", "old.acme.test was denied by the operator"),
                         ("curl http://old.acme.test/ http://www.acme.test/", "old.acme.test was denied by the operator"),
                         ("curl http://www.acme.test/ http://203.0.113.9/", "203.0.113.9 is explicitly out of scope"),
                         ("nmap -iR 5 www.acme.test", "picks random targets")):
        text = refused_text(call("exec", command=command))
        assert text.startswith(f"REFUSED: {OUT_DENIED}") and why in text and OUT_UNREAD not in text, text
    text = refused_text(call("exec", command="curl http://other.test/ http://www.acme.test/"))
    assert text.startswith(f"REFUSED: {OUT_UNREAD}") and "www.acme.test cannot be compared" in text, text
    assert pod.ran == [] and ctx.store.state["gates"]["open"] == []


@pytest.mark.parametrize("out,denied", [([], None), (["host admin.acme.test"], None), ([], "admin.acme.test")])
def test_a_pod_that_cannot_be_asked_changes_no_verdict_where_no_exclusion_holds_an_address(tmp_path, out, denied):
    """Where no exclusion holds an address and no target is held back, a pod that cannot be asked changes no
    verdict."""
    rules = [("www.acme.test", "allow"), *([(denied, "deny")] if denied else [])]
    _ctx, pod, lookups, call = _lookup_world(tmp_path, {"www.acme.test": "203.0.113.9"}, out=out, rules=rules)
    excluded = OUT_DENIED if out or denied else OUT_UNDECLARED
    for lookups.down in (False, True):
        ran(call, pod, "curl http://www.acme.test/")
        ran(call, pod, "curl http://10.0.0.1/")
        for command, kind in (("curl http://admin.acme.test/", excluded), ("curl http://other.test/", OUT_UNDECLARED),
                              ("curl http://203.0.113.9/", OUT_UNDECLARED)):
            assert refused_text(call("exec", command=command)).startswith(f"REFUSED: {kind}"), (lookups.down, command)


def _session(tmp_path, monkeypatch, role: str, pod):
    """(ctx, call): a `role` session over `_serve_eng` as `worker_context` builds it (the engagement's scope check,
    the ledger's scope rules read live, its unknown-host policy), its tools on `pod`."""
    stub_pod_network(monkeypatch)
    ctx = context_of(_serve_eng(tmp_path), role)
    return ctx, caller(mcp_over(ctx, pod))


def test_an_in_scope_screen_host_starts_the_vnc_client_and_ordinary_typed_text_passes(tmp_path, monkeypatch):
    pod = _GuiPod()
    _, call = _session(tmp_path, monkeypatch, "screen", pod)
    call("gui_vnc", host="10.0.0.5", port=5900)
    (client,) = pod.started
    assert client.split()[-1] == "10.0.0.5::5900"
    call("gui_type", text="P@ssw0rd123!")
    assert base64.b64encode(b"P@ssw0rd123!").decode() in pod.calls[-1][0]       # typed as data, never in the line


def test_gui_tools_refuse_a_reference_outside_evidence_and_loot_before_the_pod_sees_it(tmp_path, monkeypatch):
    """A gui `password_ref` or screenshot `save` outside evidence/ and loot/ is refused before the pod is reached,
    without echoing it: a secret typed in its place must not reach the model's context."""
    pod = _GuiPod()
    _ctx, call = _session(tmp_path, monkeypatch, "screen", pod)
    for tool, ref, args in (("gui_rdp", "ref:abc", {"host": "10.0.0.5", "username": "bob"}),
                            ("gui_vnc", "../../etc/shadow", {"host": "10.0.0.5", "port": 5900}),
                            ("gui_screenshot", "/etc/cron.d/x", {})):
        reason = refused_text(call(tool, **args, **{"save" if tool == "gui_screenshot" else "password_ref": ref}))
        assert "evidence" in reason and ref not in reason, (tool, reason)
    assert pod.calls == [] and pod.started == []


def test_a_worker_context_is_scope_checked_and_bound_to_the_pod(tmp_path, monkeypatch):
    """A worker's context holds the engagement's scope check, bound to the pod: the pod's own address is an implicit
    destination."""
    d = _serve_eng(tmp_path)
    ran: list[str] = []
    ctx = _pod_context(monkeypatch, _ran(ran), d)
    assert ctx.scope is not None and ctx.scope.classify("10.0.0.5") == "in"
    mcp = build_worker_mcp(ctx)
    assert "out of scope" in refused_text(asyncio.run(mcp.call_tool("exec", {"command": "nmap -p 80 10.0.0.9"})))
    assert ran == []                                                  # the refused command never reached the pod
    asyncio.run(mcp.call_tool("exec", {"command": "nmap -p 80 10.0.0.5"}))
    asyncio.run(mcp.call_tool("exec", {"command": "curl http://10.10.14.2:8000/x"}))   # the pod's own address
    assert ran == ["nmap -p 80 10.0.0.5", "curl http://10.10.14.2:8000/x"]


def test_a_worker_books_listeners_on_published_ports_and_is_budgeted_in_tool_calls_and_results(
        tmp_path, monkeypatch, harness_yaml):
    """A worker books callback listeners only on the ports a nat pod publishes, from the harness pools, and gets its
    role's tool-call budget and the result budget."""
    with edit_yaml(harness_yaml) as cfg:
        cfg["roles"]["handler"].update(max_tool_calls=3, extend_calls=None)
    d = _serve_eng(tmp_path, pod={"ports": ["9443"]})
    ran: list[str] = []
    ctx = _pod_context(monkeypatch, _ran(ran, "x" * 30_000), d, cfg=harness_cfg())
    call = caller(build_worker_mcp(ctx))
    assert "9443" in tool_text(call("listener_request", purpose="shell"))
    assert [(x["port"], x["purpose"]) for x in ctx.store.state["listeners"]] == [(9443, "shell")]
    refused = refused_text(call("listener_request", purpose="http"))             # no http pool port is published
    assert all(str(port) in refused for port in (8000, 8080, 8443, 8888))
    assert len(ctx.store.state["listeners"]) == 1
    out = tool_text(call("exec", command="nmap -p 80 10.0.0.5"))
    assert 4_000 < out.count("x") <= 8_000
    refused_text(call("exec", command="nmap -p 80 10.0.0.5"))         # the fourth call of three
    assert ran == ["nmap -p 80 10.0.0.5"]


@pytest.mark.parametrize("role", sorted(roles("session")))
def test_every_worker_context_is_guarded(tmp_path, monkeypatch, role):
    """Whatever its role or worker id, a context refuses out-of-scope destinations, request bursts, offline cracks,
    bulk deletes, quarantine runs and calls outside the rules-of-engagement window."""
    d = amend_engagement(_serve_eng(tmp_path),
                         roe={"window": {"start": "2026-01-01T00:00:00Z", "end": "2026-01-02T00:00:00Z"}})
    stub_pod_network(monkeypatch)
    for worker_id in ("w1", "operator"):
        ctx = context_of(d, role, worker_id)
        assert "out of scope" in refused_reason(passed, ctx, "nmap -p 80 10.0.0.9")
        burst = "for i in $(seq 1 130); do curl -s http://10.0.0.5/admin; done"
        assert "request loop" in refused_reason(passed, ctx, burst)
        assert "crack" in refused_reason(passed, ctx, "hashcat -m 1000 h.txt rockyou.txt")
        inside = replace(ctx, roe=None)
        for line, why in (("ssh root@10.0.0.5 'find /workspace/app -mtime +7 -delete'", "bulk delete"),
                          ("python3 loot/pocs/CVE-2024-1234/poc.py", "PoC quarantine")):
            assert why in refused_reason(exec_line, inside, ctx.exec, line)
        assert "not run:" in refused_reason(ctx.check_roe)
