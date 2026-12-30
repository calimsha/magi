"""The entries and rules of `ScopeCheck`: login-only, IPv4-mapped, zoned, special, advisory, operator deny and allow,
wildcard and URL entries, and hosts that never qualify for ctf auto-scope."""
import ipaddress

import pytest
from fixtures.engyaml import acme_engagement, engagement_model, new_engagement
from fixtures.frozen import frozen_cfg
from fixtures.profiles import profiles, sides
from fixtures.scope import scope_check
from fixtures.scope_verdicts import CFG
from fixtures.scope_verdicts import blocked as _blocked
from fixtures.scope_verdicts import reason as _reason
from fixtures.scope_verdicts import refusal as _refusal

from magi.addresses import hostname, is_network
from magi.engagement.loader import load_engagement, parse_scope_line
from magi.engagement.models import Scope, ScopeEntry
from magi.exec.scope import ScopeCheck


def test_a_login_only_host_passes_a_workers_scope_check_and_is_no_declared_scope():
    """A `scope.login_only` host passes a worker's check but is `login-only`, not declared scope, to the coordinator;
    scope.out and an operator deny still refuse it."""
    rules: list[dict] = []
    e = engagement_model("client", "c", scope={
        "in": [{"kind": "host", "value": "app.acme.test"}], "out": [{"kind": "host", "value": "admin.idp.test"}],
        "login_only": ["SSO.Acme-IdP.test.", "*.idp.test", "::FFFF:203.0.113.20"]})
    assert e.scope.login_only == ["sso.acme-idp.test", "*.idp.test", "203.0.113.20"]
    worker = ScopeCheck.from_engagement(e, *sides("client"), CFG["pods"], rules={"scope_rules": rules})
    declared = ScopeCheck.from_engagement(e, rules={"scope_rules": rules})
    assert worker is not None
    for cmd in ("curl -s https://sso.acme-idp.test/login", "curl https://login.idp.test/authorize",
                "nc 203.0.113.20 443", "curl http://203.0.113.20/", "curl 'http://[::ffff:203.0.113.20]/'",
                "curl https://app.acme.test/ -H 'Origin: https://sso.acme-idp.test'"):
        assert worker.verdict(cmd) is None, cmd
    for h in ("sso.acme-idp.test", "login.idp.test", "203.0.113.20", "::ffff:203.0.113.20"):
        assert worker.classify(h) == declared.classify(h) == "login-only", h
        assert _refusal(declared.destination_verdict(h)) == (hostname(h).removeprefix("::ffff:"), False), h
    assert declared.classify("app.acme.test") == "in"
    for sc in (worker, declared):                                                  # scope.out wins
        assert _blocked(sc, "curl https://admin.idp.test/") == ("admin.idp.test", True)
        assert sc.classify("admin.idp.test") == "excluded"
    rules.append({"host": "sso.acme-idp.test", "action": "deny"})
    for sc in (worker, declared):                                                  # so does an operator deny
        assert _blocked(sc, "curl https://sso.acme-idp.test/login") == ("sso.acme-idp.test", True)
        assert sc.classify("sso.acme-idp.test") == "excluded"
    assert worker.verdict("curl https://login.idp.test/authorize") is None


def test_classify_answers_excluded_then_login_only_then_in_then_unknown():
    """The order holds against wildcard and CIDR entries and allow rules,
    built here past the loader's refusal of them."""
    e = engagement_model("client", "c", scope={"in": [{"kind": "host", "value": "app.acme.test"}],
                                               "out": [{"kind": "host", "value": "old.idp.test"}],
                                               "login_only": ["*.idp.test", "10.0.0.9"]})
    covered = e.model_copy(update={"scope": Scope.model_construct(
        in_=[ScopeEntry(kind="domain", value="*.idp.test"), ScopeEntry(kind="cidr", value="10.0.0.0/24")],
        out=e.scope.out, login_only=e.scope.login_only, unknown_hosts=None)})
    by_rule = [{"host": "*.idp.test", "action": "allow"}, {"host": "10.0.0.0/24", "action": "allow"}]
    for eng_, rules in ((covered, []), (e, by_rule)):
        sc = ScopeCheck.from_engagement(eng_, rules={"scope_rules": rules})
        assert [sc.classify(h) for h in ("old.idp.test", "sso.idp.test", "10.0.0.9", "10.0.0.9/32", "10.0.0.7",
                                         "10.0.0.0/24", "x.other.test")] == [
            "excluded", "login-only", "login-only", "login-only", "in", "in", "unknown"]
        rules.append({"host": "10.0.0.9", "action": "deny"})
        assert sc.classify("10.0.0.9") == "excluded" and sc.classify("10.0.0.0/24") == "excluded"
    assert ScopeCheck.from_entries(e.scope.in_).classify("sso.idp.test") == "unknown"   # entries alone: none


def test_a_host_a_session_reaches_beside_the_scope_is_tooling_until_an_entry_or_a_rule_covers_it():
    """Egress-profile and `pod.extra_allow` hosts are `tooling` to a worker's check and unknown to the declared one."""
    rules: list[dict] = []
    e = engagement_model("lab", "l", pod={"extra_allow": ["*.tools.test", "203.0.113.9", "198.51.100.0/24"]}, scope={
        "in": [{"kind": "host", "value": "app.acme.test"}, {"kind": "host", "value": "git.tools.test"},
               {"kind": "cidr", "value": "198.51.100.64/28"}],
        "out": [{"kind": "host", "value": "old.tools.test"}], "login_only": ["sso.tools.test"]})
    worker = ScopeCheck.from_engagement(e, *sides("lab"), CFG["pods"], rules={"scope_rules": rules})
    declared = ScopeCheck.from_engagement(e, rules={"scope_rules": rules})
    assert worker is not None
    beside = ["pypi.org", "mirror.tools.test", "203.0.113.9", "198.51.100.7", "198.51.100.0/24"]
    for h in beside:
        assert (worker.classify(h), worker.holds(h), declared.classify(h)) == ("tooling", False, "unknown"), h
        assert worker.verdict(f"nmap {h}") is None, h
    for h, of in (("git.tools.test", "in"), ("198.51.100.65", "in"), ("old.tools.test", "excluded"),
                  ("sso.tools.test", "login-only")):
        assert worker.classify(h) == declared.classify(h) == of and worker.holds(h) is (of == "in"), h
    worker.resolver = lambda h: ({"203.0.113.9"} if h == "corp.lab" else {"192.0.2.1"}, "")
    assert worker.nothing_outside("corp.lab") and not worker.nothing_outside("other.lab")
    rules += [{"host": h, "action": "allow"} for h in beside]
    assert all(worker.holds(h) and declared.holds(h) for h in beside)


@pytest.mark.parametrize("login_only", [[], ["10.0.0.9"]], ids=["plain", "login-only"])
def test_a_scope_entry_or_rule_written_ipv4_mapped_is_its_ipv4_address(login_only):
    """An IPv4-mapped entry or rule operand admits or excludes the IPv4 address in both spellings."""
    scope_in = [{"kind": "host", "value": "10.0.0.5"}]
    out = engagement_model("client", "c", scope={"in": scope_in, "out": [{"kind": "host", "value": "::ffff:10.0.0.9"}],
                                                 "login_only": login_only})
    ruled = engagement_model("client", "c", scope={"in": scope_in, "login_only": login_only})
    for e, rules in ((out, []), (ruled, [{"host": "::ffff:10.0.0.9", "action": "deny"}])):
        for sc in (ScopeCheck.from_engagement(e, *sides("client"), CFG["pods"], rules={"scope_rules": rules}),
                   ScopeCheck.from_engagement(e, rules={"scope_rules": rules})):
            assert sc is not None
            assert sc.classify("10.0.0.9") == sc.classify("::ffff:10.0.0.9") == "excluded"
            for cmd in ("nc 10.0.0.9 443", "curl 'http://[::ffff:10.0.0.9]/'"):
                assert _blocked(sc, cmd) == ("10.0.0.9", True), cmd
            assert "holds 10.0.0.9" in (_reason(sc, "nmap -sn 10.0.0.0/24") or "")
    mapped_in = engagement_model("client", "c", scope={"in": [{"kind": "host", "value": "::ffff:10.0.0.5"},
                                                              {"kind": "cidr", "value": "::ffff:10.0.1.0/120"}]})
    sc = ScopeCheck.from_engagement(mapped_in, *sides("client"), CFG["pods"])
    assert sc is not None
    for cmd in ("nc 10.0.0.5 443", "nmap -sn 10.0.1.0/24", "curl http://10.0.1.7/"):
        assert sc.verdict(cmd) is None, cmd
    assert sc.classify("10.0.1.7") == sc.classify("::ffff:10.0.0.5") == "in"


_V4 = ("10.0.0.0/8", "10.1.0.0/16", "10.0.0.9")
_MAPPED = ("::ffff:10.0.0.0/104", "::ffff:10.1.0.0/112", "::ffff:10.0.0.9")


@pytest.mark.parametrize(("cidr", "narrow", "host"), [_V4, _MAPPED], ids=["ipv4", "ipv4-mapped"])
def test_every_reader_of_a_scope_entry_or_extra_reads_one_written_ipv4_mapped_as_its_ipv4_form(cidr, narrow, host):
    """The readers: the `login_only` overlap, ledger scope, ctf auto-scope, egress allowlist,
    preflight target and extras."""
    from magi.coordinator.preflight import _target
    from magi.engagement.models import egress_net
    from magi.exec.scope import auto_scopable
    from magi.state.fold.scope import names_in_scope

    with pytest.raises(ValueError, match="login_only 10.0.0.5 is in scope.in"):
        Scope.model_validate({"in": [{"kind": "cidr", "value": cidr}], "login_only": ["10.0.0.5"]})
    st = {"coverage": [], "scope": [{"section": "in", "kind": "cidr", "value": cidr},
                                    {"section": "out", "kind": "host", "value": host}]}
    assert (names_in_scope(st, "10.0.0.5"), names_in_scope(st, "10.0.0.9"), names_in_scope(st, "11.0.0.5")) \
        == (True, False, False)
    assert (names_in_scope(st, "::ffff:10.0.0.5"), names_in_scope(st, "::ffff:10.0.0.9")) == (True, False)
    assert (auto_scopable(narrow), auto_scopable(cidr)) == (True, False)
    assert egress_net(cidr) == ipaddress.IPv4Network("10.0.0.0/8")
    assert _target(ScopeEntry(kind="cidr", value=cidr)) == (cidr, "10.0.0.1")
    assert _target(ScopeEntry(kind="host", value=host)) == (host, "10.0.0.9")
    lab = engagement_model("lab", "l", scope={"in": [{"kind": "host", "value": "10.10.11.5"}]},
                           pod={"extra_allow": [host]})
    sc = ScopeCheck.from_engagement(lab, *sides("lab"), CFG["pods"])
    assert sc is not None
    assert sc.classify("10.0.0.9") == "tooling" and sc.verdict("nc 10.0.0.9 443") is None


def test_a_plain_ipv6_scope_entry_or_extra_stays_ipv6_at_every_reader():
    from magi.coordinator.preflight import _target
    from magi.engagement.models import egress_net
    from magi.exec.scope import auto_scopable
    from magi.state.fold.scope import names_in_scope

    st = {"coverage": [], "scope": [{"section": "in", "kind": "cidr", "value": "fd00::/104"}]}
    assert (names_in_scope(st, "fd00::5"), names_in_scope(st, "0.0.0.5")) == (True, False)
    assert (auto_scopable("fd00:1::/112"), auto_scopable("fd00::/8")) == (True, False)
    assert egress_net("fd00::/104") == ipaddress.IPv6Network("fd00::/104")
    assert _target(ScopeEntry(kind="cidr", value="fd00::/104")) == ("fd00::/104", "fd00::1")
    Scope.model_validate({"in": [{"kind": "cidr", "value": "fd00::/104"}], "login_only": ["0.0.0.5"]})
    lab = engagement_model("lab", "l", scope={"in": [{"kind": "host", "value": "10.10.11.5"}]},
                           pod={"extra_allow": ["2001:db8::9"]})
    sc = ScopeCheck.from_engagement(lab, *sides("lab"), CFG["pods"])
    assert sc is not None
    assert (sc.classify("2001:db8::9"), sc.classify("0.0.0.9")) == ("tooling", "unknown")


def test_a_zoned_network_inside_the_ipv4_mapped_range_is_its_ipv4_network():
    """`network` reads a %zone network inside `::ffff:0:0/96` as its IPv4 network wherever it starts, the range's
    first address included; a zoned network outside the range is that IPv6 network without its zone."""
    from magi.addresses import network

    assert network("::ffff:0.0.0.0%a-b") == ipaddress.IPv4Network("0.0.0.0/32")
    assert network("::ffff:0.0.0.0%z/104") == ipaddress.IPv4Network("0.0.0.0/8")
    assert network("::ffff:10.0.0.0%z/104") == ipaddress.IPv4Network("10.0.0.0/8")
    assert network("fe80::1%eth0") == ipaddress.IPv6Network("fe80::1/128")


def test_an_ad_domain_entry_is_a_bare_dns_name():
    """An AD domain entry is the domain's DNS name, held in lower case; a wildcard, an address, a network, a NetBIOS
    name and a URL are refused."""
    assert ScopeEntry(kind="ad_domain", value="Corp.HTB").value == "corp.htb"
    for value in ("*.corp.htb", "10.0.0.5", "10.0.0.0/24", "CORP", "https://corp.htb/"):
        with pytest.raises(ValueError, match="ad_domain"):
            ScopeEntry(kind="ad_domain", value=value)


def test_an_address_or_a_cidr_is_a_network_and_a_name_or_an_impossible_prefix_is_not():
    """`is_network`: an address or a CIDR, host bits, a mask form and an IPv4-mapped spelling included, is a network;
    a name, a wildcard, a blank text, a short form and a prefix past the address's length are not."""
    for v in ("10.0.0.5", "10.0.0.5/24", "10.0.0.0/255.0.0.0", "2001:db8::1/32", "::ffff:10.0.0.0/104", "fe80::1%eth0"):
        assert is_network(v), v
    for v in ("acme.htb", "*.acme.htb", "", " ", "10.1", "10.0.0.0/33", "2001:db8::/129"):
        assert not is_network(v), v


def test_a_network_is_special_when_every_address_of_it_is_and_only_then():
    """An overlap with a special range is not enough, and single addresses read as `special` reads them."""
    from magi.addresses import address, special, special_network

    for v in ("127.0.0.0/8", "127.0.0.0/31", "169.254.0.0/16", "224.0.0.0/4", "224.0.0.0/3", "0.0.0.0", "fe80::/10",
              "fe80::/64", "ff00::/8", "::1", "4000::/2", "::ffff:127.0.0.0/104"):
        assert special_network(v), v
    for v in ("126.0.0.0/7", "169.254.0.0/15", "0.0.0.0/8", "0.0.0.0/0", "::/0", "::/8", "::ffff:0:0/96", "2000::/3",
              "10.0.0.1", "acme.htb"):
        assert not special_network(v), v
    for edge in ("0.0.0.0/32", "127.0.0.0/8", "169.254.0.0/16", "224.0.0.0/3", "fe80::/10", "ff00::/8", "::ffff:0:0/96",
                 "2000::/3", "fc00::/7", "::/8"):
        n = ipaddress.ip_network(edge)
        lo, hi = int(n.network_address), int(n.broadcast_address)
        for x in (lo - 1, lo, hi, hi + 1):
            if 0 <= x < 2 ** n.max_prefixlen:
                a = address(str(type(n.network_address)(x)))
                assert a is not None and special_network(str(a)) == special(a), a
    for mapped, expected in (("::ffff:10.0.0.1", False), ("::ffff:8.8.8.8", False), ("::ffff:127.0.0.1", True),
                             ("::ffff:169.254.169.254", True)):
        a = address(mapped)
        assert a is not None and special_network(mapped) == special(a) == expected, mapped


def test_scope_check_derived_destinations_rules_and_incidental_hosts():
    dns = {"acme.test": ({"203.0.113.10"}, ""), "portal.acme.test": ({"203.0.113.10", "203.0.113.11"}, "edge-7.cdn.test")}
    rules = []
    sc = ScopeCheck.from_engagement(acme_engagement(), *sides("client"), CFG["pods"], rules={"scope_rules": rules})
    assert sc is not None
    sc.resolver = lambda h: dns.get(h, (set(), ""))
    assert sc.verdict("nmap -p 443 203.0.113.10") is None                                   # what an in-scope name resolves to
    assert sc.verdict("curl -sk https://portal.acme.test/ && nmap 203.0.113.11") is None  # resolved once seen
    assert sc.verdict("curl https://edge-7.cdn.test/ -H 'Host: portal.acme.test'") is None   # its CNAME target
    assert sc.verdict("curl http://abc123.oast.fun/x; curl http://probe.example/payload") is None   # incidental, reserved
    assert _blocked(sc, "curl http://example.com/payload") == ("example.com", False)          # IANA's host: public
    assert _blocked(sc, "curl https://api.acme-partner.test/v1") == ("api.acme-partner.test", False)
    assert _blocked(sc, "curl https://legacy.acme.test/") == ("legacy.acme.test", True)   # scope.out stays explicit
    rules.append({"host": "api.acme-partner.test", "action": "allow"})
    assert sc.verdict("curl https://api.acme-partner.test/v1") is None
    rules.append({"host": "*.evil.test", "action": "deny"})
    assert _blocked(sc, "wget https://dl.evil.test/x") == ("dl.evil.test", True)             # an operator deny is explicit


def test_advisory_hosts_pass_only_where_given_and_never_beat_an_exclusion_or_become_scope():
    """A cve session's advisory hosts pass by exact name only, after scope.out and denies, and are never scope, resolved
    or auto-scoped."""
    from magi.config.defaults import PODS
    from magi.exec.scope import auto_scopable
    advisory = PODS["advisory_hosts"]
    assert advisory == CFG["pods"]["advisory_hosts"] and not any(auto_scopable(h) for h in advisory)
    rules: list[dict] = []
    resolved: list[str] = []
    sc = ScopeCheck.from_engagement(acme_engagement(), *sides("client"), CFG["pods"], advisory=advisory,
                                    rules={"scope_rules": rules})
    plain = ScopeCheck.from_engagement(acme_engagement(), *sides("client"), CFG["pods"], rules={"scope_rules": rules})
    assert sc is not None and plain is not None
    sc.resolver = lambda h: resolved.append(h) or (set(), "")
    for h in advisory:
        assert _reason(sc, f"curl -sL -o loot/pocs/x https://{h}/a") is None, h
        assert _blocked(plain, f"curl -sL https://{h}/a") == (h, False), h
        assert sc.classify(h) == plain.classify(h) == "unknown"
    assert _blocked(sc, "curl https://evil.github.com/x") == ("evil.github.com", False)   # exact names only
    assert _blocked(sc, "curl https://pypi.org/simple/x") == ("pypi.org", False)          # no package registry
    assert not set(resolved) & set(advisory)                         # an unknown host resolved scope.in, never these
    out = ScopeCheck.from_engagement(acme_engagement().model_copy(update={"scope": acme_engagement().scope.model_copy(update={
        "out": [ScopeEntry(kind="host", value="www.exploit-db.com")]})}), *sides("client"), CFG["pods"],
        advisory=advisory)
    assert out is not None
    assert _blocked(out, "curl https://www.exploit-db.com/raw/1") == ("www.exploit-db.com", True)
    rules.append({"host": "gitlab.com", "action": "deny"})
    assert _blocked(sc, "curl https://gitlab.com/g/p/-/raw/1/x") == ("gitlab.com", True)
    assert sc.classify("gitlab.com") == "excluded"


def test_advisory_read_hosts_never_enter_a_scope_check():
    """`pods.advisory_read_hosts` pass no scope check, a cve session's included."""
    from magi.config.defaults import PODS
    from magi.exec.scope import auto_scopable
    read = PODS["advisory_read_hosts"]
    assert read == CFG["pods"]["advisory_read_hosts"] and not any(auto_scopable(h) for h in read)
    resolved: list[str] = []
    sc = ScopeCheck.from_engagement(acme_engagement(), *sides("client"), CFG["pods"], advisory=PODS["advisory_hosts"])
    assert sc is not None
    sc.resolver = lambda h: resolved.append(h) or (set(), "")
    for h in read:
        assert _blocked(sc, f"curl -s https://{h}/x") == (h, False), h
        assert sc.classify(h) == "unknown" and h not in sc.advisory, h
    assert not set(resolved) & set(read)


def test_an_operator_deny_beats_scope_in_as_classify_says():
    """The running check refuses it as explicit from the moment it is recorded, the pod's own address included."""
    rules: list[dict] = []
    sc = scope_check("host 10.0.0.5", "domain *.a.htb", "cidr 10.0.1.0/24", rules={"scope_rules": rules})
    sc.self_source = lambda: {"10.10.14.2"}
    for cmd in ("nc 10.0.0.5 80", "curl http://x.a.htb/", "nc 10.0.1.7 80", "nc 10.10.14.2 4444"):
        assert sc.verdict(cmd) is None, cmd
    rules[:] = [{"host": h, "action": "deny"} for h in ("10.0.0.5", "x.a.htb", "10.0.1.7", "10.10.14.2")]
    for cmd, host in (("nc 10.0.0.5 80", "10.0.0.5"), ("curl http://x.a.htb/", "x.a.htb"), ("nc 10.0.1.7 80", "10.0.1.7"),
                      ("nc 10.10.14.2 4444", "10.10.14.2")):
        assert _blocked(sc, cmd) == (host, True), cmd
        assert sc.classify(host) == "excluded"
    assert sc.verdict("curl http://y.a.htb/ http://10.0.1.8/") is None              # the rest of scope.in stays in


def test_an_operator_deny_beats_an_operator_allow_that_covers_the_same_destination():
    """In either order of the two rules; the rest of the allow still passes."""
    rules = [{"host": "*.b.htb", "action": "allow"}, {"host": "x.b.htb", "action": "deny"},
             {"host": "10.9.0.0/16", "action": "allow"}, {"host": "10.9.0.5", "action": "deny"}]
    for order in (rules, rules[::-1]):
        sc = scope_check("host 10.0.0.1", rules={"scope_rules": list(order)})
        assert _blocked(sc, "curl http://x.b.htb/") == ("x.b.htb", True)
        assert _blocked(sc, "nc 10.9.0.5 80") == ("10.9.0.5", True)
        assert sc.verdict("curl http://y.b.htb/ http://10.9.0.6/") is None


def test_a_wildcard_covers_its_own_domain_and_every_name_under_it_never_a_name_ending_in_its_text():
    """`*.a.htb` covers a.htb and every name under it, as a scope.in entry, a scope.out entry or an operator rule;
    xa.htb only ends in its text."""
    rules = [{"host": "*.c.htb", "action": "deny"}, {"host": "*.d.htb", "action": "allow"}]
    sc = scope_check("domain *.a.htb", out=["domain *.b.htb"], rules={"scope_rules": rules})
    for name, verdict in (("a.htb", "in"), ("x.y.a.htb", "in"), ("xa.htb", "unknown"),
                          ("b.htb", "excluded"), ("x.b.htb", "excluded"), ("xb.htb", "unknown"),
                          ("c.htb", "excluded"), ("x.c.htb", "excluded"), ("xc.htb", "unknown"),
                          ("d.htb", "in"), ("x.d.htb", "in"), ("xd.htb", "unknown")):
        assert sc.classify(name) == verdict, name


def test_a_url_entry_puts_its_host_in_scope_on_any_port_or_path_and_no_name_under_it():
    """A scope.in URL or local-instance entry is matched by the host `tracks.hostkey` gives it, its scheme, userinfo,
    port and path dropped: that host is in scope on any port or path, a name under it or beside it is not."""
    sc = scope_check("url https://admin:pw@app.box.htb:8443/x", "local_instance http://10.77.0.5:9000/a")
    for ok in ("curl https://app.box.htb:9999/y", "curl http://app.box.htb/", "nc app.box.htb 22",
               "curl http://10.77.0.5:8080/other"):
        assert sc.verdict(ok) is None, ok
    for bad, host in (("curl https://x.app.box.htb/", "x.app.box.htb"), ("curl https://box.htb/", "box.htb"),
                      ("nc 10.77.0.6 9000", "10.77.0.6")):
        assert _blocked(sc, bad) == (host, False), bad


def test_a_url_entry_with_an_ipv6_literal_puts_that_address_in_scope_and_keeps_its_text(tmp_path):
    """A scope.in URL entry naming an IPv6 literal covers that address on any port or path, no other address, and
    engagement.yaml keeps the entry as written, brackets and port included."""
    d = new_engagement(tmp_path / "v6", "v6", "lab", scope=[parse_scope_line("url http://[2001:db8::1]:8080/")],
                       cfg=CFG)
    text = (d / "engagement.yaml").read_text()
    sc = ScopeCheck.from_engagement(load_engagement(d))
    assert sc.verdict("curl http://[2001:db8::1]:8080/x") is None
    assert _blocked(sc, "curl http://[2001:db8::2]/") == ("2001:db8::2", False)
    assert (d / "engagement.yaml").read_text() == text and "value: http://[2001:db8::1]:8080/" in text


def test_scope_rules_match_only_the_same_address_family():
    """A hostname rule must not abort the scan (ip_network raises ValueError) and a v4 token must never be
    compared to a v6 rule: with [hostname, v6 CIDR deny, v4 CIDR allow] the v4 allow rule is the match."""
    rules = []
    sc = ScopeCheck.from_engagement(acme_engagement(), *sides("client"), CFG["pods"], rules={"scope_rules": rules})
    assert sc is not None
    rules[:] = [{"host": "api.acme-partner.example", "action": "allow"},   # hostname rule: not an IP
                {"host": "2001:db8:ffff::/48", "action": "deny"},          # v6 CIDR deny (other family)
                {"host": "198.51.100.0/24", "action": "allow"}]            # v4 CIDR allow: must match
    assert sc.verdict("nc 198.51.100.7 443") is None            # skipped hostname + v6, reached the v4 allow
    assert _blocked(sc, "curl http://[2001:db8:ffff::7]/") == ("2001:db8:ffff::7", True)
    rules[:] = [{"host": "api.acme-partner.example", "action": "allow"},
                {"host": "198.51.100.0/24", "action": "allow"}]
    assert _blocked(sc, "nmap -6 2001:db8::1") == ("2001:db8::1", False)   # no v4 rule matches a v6 token


def test_a_placeholder_host_never_qualifies_for_ctf_auto_scope():
    from magi.exec.scope import auto_scopable
    assert auto_scopable("dev.lab.htb") and not auto_scopable("fuzz.lab.htb") and not auto_scopable("§sub§.lab.htb")


@pytest.mark.parametrize("host", ["metadata.google.internal", "Metadata.Google.internal", "metadata.azure.internal",
                                  "instance-data.ec2.internal", "instance-data.eu-west-1.compute.internal",
                                  "kubernetes.default.svc.cluster.local", "100.100.100.200", "100.100.0.0/16",
                                  "fd00:ec2::254", "fd00:ec2::/64", "fd20:ce::254", "fd00:c1::a9fe:a9fe"])
def test_a_cloud_metadata_or_cluster_api_host_never_qualifies_for_ctf_auto_scope(host):
    """ctf never adds it, even under a lab TLD or inside an auto-scope network: its gate waits for the operator."""
    from magi.coordinator.policy import open_gate_policy
    from magi.exec.scope import auto_scopable
    ctf = engagement_model("lab", "l", mode="ctf")
    assert not auto_scopable(host)
    assert open_gate_policy(profiles("lab").owner, "remote", ctf, {"kind": "scope", "host": host}) == "block"
    assert auto_scopable("web.google.internal") and auto_scopable("100.100.100.201") and auto_scopable("fd00:ec3::254")


def _new_ctf_lab(tmp_path):
    """A new ctf lab made by `magi new` under `tmp_path/engagements`; returns its directory."""
    from typer.testing import CliRunner

    from magi.cli.main import app
    root = tmp_path / "engagements"
    res = CliRunner().invoke(app, ["new", "box1", "--work", "flag-hunt", "--owner", "lab", "--root", str(root), "--mode", "ctf", "--scope", "host 10.0.0.5"])
    assert res.exit_code == 0, res.output
    return root / "labs" / "box1"


def test_validate_shows_a_ctf_scope_gate_waiting_for_public_hosts(tmp_path):
    """`engagement validate` prints the policy a public host's gate gets, and names the attempt ceiling's approval only
    while a spend ceiling is set."""
    import ast

    from fixtures.engyaml import edit_doc
    from typer.testing import CliRunner

    from magi.cli.main import app
    from magi.coordinator.policy import open_gate_policy
    from magi.engagement.loader import validate_engagement
    runner = CliRunner()
    box = _new_ctf_lab(tmp_path)

    def validated() -> dict:
        res = runner.invoke(app, ["engagement", "validate", "--dir", str(box)])
        return ast.literal_eval(res.output.split("gate policy=", 1)[1].splitlines()[0])
    eng, work, owner, _problems = validate_engagement(box, frozen_cfg())
    public = open_gate_policy(owner, work.contact, eng, {"kind": "scope", "host": "203.0.113.1"})
    policy = validated()
    assert public == "block" and policy["scope"].startswith(public) and policy["checkpoint"] == "auto_log"
    assert policy["budget"] == "block"                                   # no spend ceiling: the operator's
    with edit_doc(box) as doc:
        doc["budgets"] = {"max_cost_usd": 20}
    budget = validated()["budget"]
    assert budget.startswith("block") and "auto_log" in budget and "attempt ceiling" in budget


def test_validate_refuses_while_harness_yaml_does_not_load(tmp_path, monkeypatch):
    from typer.testing import CliRunner

    from magi.cli.main import app
    runner = CliRunner()
    box = _new_ctf_lab(tmp_path)
    (bad := tmp_path / "harness.yaml").write_text("roles: 3\n")
    monkeypatch.setenv("MAGI_HARNESS_YAML", str(bad))
    res = runner.invoke(app, ["engagement", "validate", "--dir", str(box)])
    assert res.exit_code == 2 and str(bad) in res.output and "gate policy=" not in res.output, res.output
