"""Scope enforcement of the advisory hosts: what a cve session reaches, which roles reach a vendor advisory host, and
the files naming one."""
import asyncio

import pytest
from fixtures.engyaml import amend_engagement
from fixtures.linecheck_scope import passed
from fixtures.pod import stub_pod_network
from fixtures.worker import context_of, refused_reason, refused_text, scaffolded, tool_text
from fixtures.worker_enforce import _ran
from fixtures.worker_enforce import pod_context as _pod_context
from fixtures.worker_enforce import serve_eng as _serve_eng

from magi.config.defaults import vendor_hosts
from magi.engagement import browsers
from magi.exec.service import ExecService
from magi.mcp.linecheck import check_content
from magi.mcp.refusal import ToolRefused
from magi.mcp.worker import OUT_UNDECLARED, WorkerContext, build_worker_mcp
from magi.state import EventStore


@pytest.mark.parametrize("role", ["cve", "handler"])
def test_the_advisory_hosts_are_reached_from_a_cve_session_only(tmp_path, monkeypatch, role):
    """Only a cve session reaches the advisory hosts, exact names, which never join scope and which an operator deny
    beats; it is refused other undeclared hosts with no gate."""
    d = _serve_eng(tmp_path, type_="client")
    ran: list[str] = []
    ctx = _pod_context(monkeypatch, _ran(ran), d, role)
    assert ctx.role == role and ctx.scope is not None and ctx.scope.classify("services.nvd.nist.gov") == "unknown"
    nvd = "curl -s 'https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2021-41773' | jq '.vulnerabilities[0]'"
    gates = lambda: [g["host"] for g in ctx.store.state["gates"]["open"] if g["kind"] == "scope"]
    if role != "cve":
        with pytest.raises(ToolRefused, match="A vendor advisory host"):
            passed(ctx, nvd)
        assert gates() == [] and ctx.store.state.get("scope_rules", []) == []
        return
    fetch = "curl -sL -o loot/pocs/CVE-2021-41773/edb-50383.sh https://www.exploit-db.com/raw/50383"
    shell: list[list[str]] = []
    monkeypatch.setattr(ExecService, "sh", lambda self, script, *, args=(), stdin=None: (shell.append(list(args)) or
                                                                                          (0, "200 \nbody", "")))
    mcp = build_worker_mcp(ctx)
    assert passed(ctx, nvd) == "" and "exec" not in {t.name for t in asyncio.run(mcp.list_tools())}
    url = "https://www.exploit-db.com/raw/50383"
    assert tool_text(asyncio.run(mcp.call_tool("advisory_fetch", {"url": url}))) == "[http 200]\nbody" and shell[0][0] == url
    for host in ("evil.github.com", "pypi.org"):
        with pytest.raises(ToolRefused, match="Not an advisory host: hand back the URL"):
            passed(ctx, f"curl -sL https://{host}/x")
    assert gates() == [] and ctx.store.state.get("scope_rules", []) == []
    ctx.store.apply({"kind": "scope.rule", "host": "www.exploit-db.com", "action": "deny", "note": "operator"},
                    actor="operator")
    with pytest.raises(ToolRefused, match="was denied by the operator"):
        passed(ctx, fetch)
    assert "was denied by the operator" in refused_text(asyncio.run(mcp.call_tool("advisory_fetch", {"url": url})))
    assert len(shell) == 1


@pytest.mark.parametrize("role", ["cve", "handler"])
def test_the_read_only_advisory_hosts_are_a_cve_sessions_advisory_fetchs_only(tmp_path, monkeypatch, role):
    """`pods.advisory_read_hosts` are read by a cve session's advisory_fetch alone: its poc_fetch and command lines
    are refused, and other roles are refused them as vendor advisory hosts."""
    from magi.config.defaults import PODS
    read_host = "cert-portal.siemens.com"
    d = amend_engagement(_serve_eng(tmp_path, type_="client"), roe={"scan": {"headers": ["X-Bug-Bounty: me"]}})
    ctx = _pod_context(monkeypatch, _ran([]), d, role)
    scope = ctx.scope
    assert ctx.role == role and scope is not None
    assert scope.classify(read_host) == "unknown" and read_host not in str(scope.advisory)
    url = f"https://{read_host}/productcert/csaf/ssa-711309.json"
    gates = lambda: [g["host"] for g in ctx.store.state["gates"]["open"] if g["kind"] == "scope"]
    if role != "cve":
        assert ctx.advisory_read == frozenset() and read_host in ctx.vendor
        assert "advisory_fetch" not in {t.name for t in asyncio.run(build_worker_mcp(ctx).list_tools())}
        with pytest.raises(ToolRefused, match="A vendor advisory host"):
            passed(ctx, f"curl -s {url}")
        assert gates() == [] and ctx.store.state.get("scope_rules", []) == []
        return
    assert ctx.advisory_read == frozenset(PODS["advisory_read_hosts"])
    shell: list[list[str]] = []
    monkeypatch.setattr(ExecService, "sh", lambda self, script, *, args=(), stdin=None: (shell.append(list(args)) or
                                                                                          (0, "200 \n{}", "")))
    mcp = build_worker_mcp(ctx)
    assert tool_text(asyncio.run(mcp.call_tool("advisory_fetch", {"url": url}))) == "[http 200]\n{}"
    assert shell == [[url, "60000", "5000000", browsers.pick(ctx.slug)]]       # the header that names the tester goes to targets alone
    poc = {"cve_id": "CVE-2023-28831", "url": url, "name": "ssa.json"}
    assert "A read-only advisory host (pods.advisory_read_hosts)" in refused_text(asyncio.run(mcp.call_tool("poc_fetch", poc)))
    with pytest.raises(ToolRefused, match=r"A read-only advisory host \(pods\.advisory_read_hosts\)"):
        passed(ctx, f"curl -s {url}")
    assert len(shell) == 1 and gates() == [] and ctx.store.state.get("scope_rules", []) == []
    assert scope.classify(read_host) == "unknown"


def _vendor_eng(tmp_path, monkeypatch, mode: str, unknown_hosts: str | None, scope_in: tuple[str, ...] = ()):
    """A lab engagement in `mode` (scope.in 10.0.0.5 and `scope_in`, `unknown_hosts` set when given), its store, and
    `ctx_of(role, worker_id)` building the context a coordinator-run worker of that role gets."""
    stub_pod_network(monkeypatch)
    d = scaffolded(tmp_path / "eng", mode=mode, scope_in=("10.0.0.5", *scope_in), unknown_hosts=unknown_hosts,
                   seed="10.0.0.5")
    st = EventStore(d)

    def ctx_of(role: str, wid: str = "w1") -> WorkerContext:
        return context_of(d, role, wid, store=st)
    return st, ctx_of


_NON_CVE = ["handler", "scout", "generator", "screen", "reviewer", "reporter"]


def _vendor_names() -> list[str]:
    return sorted(vendor_hosts(None))


@pytest.mark.parametrize("mode,unknown_hosts,policy", [("supervised", "refuse", "refuse"), ("supervised", "gate", "gate"),
                                                       ("auto", "allow", "allow"), ("ctf", None, "add")])
def test_no_role_but_cve_reaches_a_vendor_advisory_host_under_any_policy(tmp_path, monkeypatch, mode, unknown_hosts, policy):
    """A handler and a scout are refused every vendor advisory host under every policy, with no gate, rule or ledger
    write, and told the way out; code-hosting hosts keep the policy."""
    st, ctx_of = _vendor_eng(tmp_path, monkeypatch, mode, unknown_hosts)
    names = _vendor_names()
    assert {"nvd.nist.gov", "services.nvd.nist.gov", "www.cisa.gov", "cve.org", "www.cve.org", "www.exploit-db.com",
            "api.osv.dev", "osv.dev", "msrc.microsoft.com", "cveawg.mitre.org"} <= set(names)
    assert not set(names) & {"github.com", "api.github.com", "raw.githubusercontent.com", "objects.githubusercontent.com",
                             "codeload.github.com", "gitlab.com"}
    seq = st.state["last_seq"]
    for role in ["handler", "scout"]:
        ctx = ctx_of(role)
        assert ctx.scope_unknown == policy
        for host in names:
            for cmd in (f"curl -s https://{host}/x", f"curl -s https://{host}/x | jq ."):
                with pytest.raises(ToolRefused, match="A vendor advisory host") as e:
                    passed(ctx, cmd)
                msg = str(e.value)
                assert ("spawn_helper(role=\"cve\")" in msg) == (role == "handler"), (role, host)
                assert ("Hand back the URL" in msg) == (role != "handler") and "gate_request" not in msg
                assert "scope.in" in msg
            with pytest.raises(ToolRefused, match="A vendor advisory host"):
                ctx.check_destination(host)
            if policy == "allow":                        # `allow` looks past the line's first undeclared destination
                with pytest.raises(ToolRefused, match="A vendor advisory host") as e:
                    passed(ctx, f"curl -s https://x.test/ https://{host}/x")
                assert f"{host} is not in scope" in str(e.value), (role, host)
    assert st.state["last_seq"] == seq and st.state["gates"]["open"] == [] and st.state.get("scope_rules", []) == []

    handler = ctx_of("handler")
    for host in ("api.github.com", "raw.githubusercontent.com", "codeload.github.com", "gitlab.com"):
        cmd = f"curl -s https://{host}/x"
        if policy == "allow":
            assert passed(handler, cmd) == ""
        else:
            with pytest.raises(ToolRefused, match="out of scope") as e:
                passed(handler, cmd)
            assert ("a scope gate is open for it" in str(e.value)) == (policy == "gate")
    assert "A vendor advisory host" not in str(st.state["gates"]["open"])


@pytest.mark.parametrize("unknown_hosts", ["refuse", "gate", "allow"])
def test_a_vendor_advisory_host_the_operator_scoped_in_is_reached_and_scope_out_wins(tmp_path, monkeypatch, unknown_hosts):
    """scope.in or an operator allow lets every non-cve role reach a vendor advisory or code-hosting name, and a cve
    session's command line a read-only one; scope.out and an operator deny still win."""
    mode = "auto" if unknown_hosts != "refuse" else "supervised"
    st, ctx_of = _vendor_eng(tmp_path, monkeypatch, mode, unknown_hosts,
                             scope_in=("services.nvd.nist.gov", "cert-portal.siemens.com", "raw.githubusercontent.com"))
    for host, action in (("osv.dev", "allow"), ("www.se.com", "allow"), ("gitlab.com", "allow"),
                         ("www.cisa.gov", "deny"), ("codeload.github.com", "deny")):
        st.apply({"kind": "scope.rule", "host": host, "action": action, "note": "operator"}, actor="operator")
    reached = ("services.nvd.nist.gov", "osv.dev", "cert-portal.siemens.com", "www.se.com", "raw.githubusercontent.com",
               "gitlab.com")
    for role in _NON_CVE:
        ctx = ctx_of(role)
        for host in reached:
            assert passed(ctx, f"curl -s https://{host}/x") == "", (role, host)
        for host in ("www.cisa.gov", "codeload.github.com"):
            with pytest.raises(ToolRefused, match="was denied by the operator"):
                passed(ctx, f"curl -s https://{host}/x")
        with pytest.raises(ToolRefused, match="A vendor advisory host"):
            passed(ctx, "curl -s https://nvd.nist.gov/x")
    cve = ctx_of("cve", "cve-1")
    assert cve.vendor == frozenset() and passed(cve, "curl -s https://nvd.nist.gov/x") == ""
    for host in ("cert-portal.siemens.com", "www.se.com"):                    # read-only, scoped in or allowed
        assert cve.read_only_advisory(host) and passed(cve, f"curl -s https://{host}/x") == "", host


def test_written_and_run_files_naming_a_vendor_advisory_host_are_refused_for_a_handler(tmp_path, monkeypatch):
    """A vendor advisory host in a script or program a handler writes is refused even under `allow`."""
    st, ctx_of = _vendor_eng(tmp_path, monkeypatch, "auto", "allow")
    handler = ctx_of("handler")
    for path, script, vendor in (("grab.sh", "#!/bin/sh\ncurl -s https://{}/x\n", "nvd.nist.gov"),
                                 ("grab.py", "import urllib.request\nurllib.request.urlopen('https://{}/x')\n",
                                  "osv.dev")):
        assert check_content(handler, path, script.format("example.org")) == ""      # `allow` reaches undeclared hosts
        assert OUT_UNDECLARED in refused_reason(check_content, handler, path, script.format(vendor)), path
    assert st.state["gates"]["open"] == [] and st.state.get("scope_rules", []) == []
