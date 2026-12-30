"""One reading of whether a scope entry covers a host (`magi.addresses.entry_covers`): the predicate's own table, and
the three readers that call it (the scope check, the ledger's scope reads and engagement.yaml's `login_only` overlap)
agreeing on one fixed set of entries and hosts."""
import ipaddress

import pytest
from fixtures.scope import scope_check

from magi.addresses import entry_covers, entry_term, overlaps, pattern_term, unicast
from magi.engagement.models import Scope, ScopeEntry, is_login_only
from magi.exec.service import parse_self_addresses
from magi.state.fold.scope import names_in_scope

# (kind, value, host, covered)
TABLE = [
    # host: its own name or address alone, case and a trailing dot aside
    ("host", "app.acme.test", "app.acme.test", True),
    ("host", "app.acme.test", "APP.Acme.Test.", True),
    ("host", "app.acme.test", "x.app.acme.test", False),
    ("host", "app.acme.test", "acme.test", False),
    ("host", "app.acme.test", "10.0.0.5", False),
    ("host", "10.0.0.5", "10.0.0.5", True),
    ("host", "10.0.0.5", "::ffff:10.0.0.5", True),
    ("host", "::ffff:10.0.0.5", "10.0.0.5", True),
    ("host", "10.0.0.5", "10.0.0.6", False),
    ("host", "10.0.0.5", "10.0.0.5%eth0", False),          # no IPv4 address carries a zone
    ("host", "fd00::5", "FD00:0:0:0:0:0:0:5", True),
    ("host", "fd00::5", "fd00::5%eth0", True),
    ("host", "fd00::5", "fd00::6", False),
    # a wildcard is a domain's: a host entry written `*.x` covers nothing, not even the literal text
    ("host", "*.acme.test", "x.acme.test", False),
    ("host", "*.acme.test", "acme.test", False),
    ("host", "*.acme.test", "*.acme.test", False),
    # domain: the domain and every name under it, written `x` or `*.x`, never a name that only ends in its text
    ("domain", "acme.test", "acme.test", True),
    ("domain", "acme.test", "a.b.acme.test", True),
    ("domain", "acme.test", "A.ACME.TEST.", True),
    ("domain", "acme.test", "notacme.test", False),
    ("domain", "acme.test", "acme.test.evil.com", False),
    ("domain", "*.acme.test", "acme.test", True),
    ("domain", "*.acme.test", "a.b.acme.test", True),
    ("domain", "*.acme.test", "notacme.test", False),
    ("domain", "*.Acme.Test.", "a.acme.test", True),
    ("domain", "acme.test", "10.0.0.5", False),
    ("domain", "10.0.0.5", "10.0.0.5", True),              # a domain that is an address is that address, as the check reads it
    ("domain", "10.0.0.5", "x.10.0.0.5", False),
    ("domain", "*.*.acme.test", "a.acme.test", False),
    # cidr
    ("cidr", "10.0.0.0/24", "10.0.0.5", True),
    ("cidr", "10.0.0.0/24", "10.0.1.5", False),
    ("cidr", "10.0.0.7/24", "10.0.0.200", True),           # host bits allowed
    ("cidr", "10.0.0.0/24", "::ffff:10.0.0.5", True),
    ("cidr", "::ffff:10.0.0.0/120", "10.0.0.5", True),
    ("cidr", "10.0.0.0/24", "app.acme.test", False),
    ("cidr", "10.0.0.0/24", "10.0.0.5:80", False),         # ports are the caller's to strip
    ("cidr", "fd00::/64", "fd00::beef", True),
    ("cidr", "fd00::/64", "FD00::BEEF", True),
    ("cidr", "fd00::/64", "fd00:0:0:1::1", False),
    ("cidr", "fd00::/64", "10.0.0.5", False),
    ("cidr", "fe80::/10", "fe80::1%eth0", True),
    ("cidr", "not a network", "10.0.0.5", False),
    # what is no host entry
    ("url", "https://app.acme.test", "app.acme.test", False),
    ("repo", "github.com/acme/app", "github.com", False),
    ("asn", "AS64496", "10.0.0.5", False),
    # a host as written: userinfo and ports are the caller's to strip
    ("host", "app.acme.test", "app.acme.test:8080", False),
    ("host", "app.acme.test", "root@app.acme.test", False),
    ("domain", "acme.test", "www.acme.test:443", False),
]
TABLE += [("ad_domain", *case[1:]) for case in TABLE if case[0] == "domain"]    # an AD domain covers what a domain covers


@pytest.mark.parametrize(("kind", "value", "host", "covered"), TABLE)
def test_a_scope_entry_covers_a_host_as_the_scope_check_reads_it(kind, value, host, covered):
    assert entry_covers(kind, value, host) is covered


ENTRIES = [("host", "app.acme.test"), ("host", "10.0.0.5"), ("host", "::ffff:10.0.0.9"), ("host", "fd00::5"),
           ("domain", "acme.test"), ("domain", "*.corp.test"), ("domain", "ACME.idp.test"), ("domain", "10.0.0.7"),
           ("ad_domain", "corp.test"),
           ("cidr", "10.0.1.0/24"), ("cidr", "fd00:1::/64"), ("cidr", "::ffff:10.2.0.0/112"), ("cidr", "10.0.0.130/25")]
HOSTS = ["app.acme.test", "APP.ACME.TEST.", "acme.test", "x.y.acme.test", "notacme.test", "acme.test.evil.com",
         "corp.test", "a.corp.test", "x.acme.idp.test", "acme.idp.test", "idp.test",
         "10.0.0.5", "10.0.0.6", "10.0.0.7", "10.0.0.9", "::ffff:10.0.0.5", "::ffff:10.0.0.9", "10.0.0.200", "10.0.0.129",
         "10.0.1.77", "::ffff:10.0.1.77", "10.2.0.9", "10.3.0.9", "fd00::5", "FD00:0:0:0:0:0:0:5", "fd00::6",
         "fd00:1::beef", "fd00:2::beef", "fe80::5", "127.0.0.1", "0.0.0.0", "172.16.5.4"]


def _fold_state(kind: str, value: str) -> dict:
    return {"coverage": [], "scope": [{"section": "in", "kind": kind, "value": value}]}


@pytest.mark.parametrize(("kind", "value"), ENTRIES)
def test_the_scope_check_the_ledger_and_the_login_only_overlap_agree_on_what_an_entry_covers(kind, value):
    """The predicate, `ScopeCheck.classify`, `names_in_scope` and the load-time refusal of a `login_only` host that
    `scope.in` covers answer alike for every entry and host of one fixed set."""
    entry = ScopeEntry(kind=kind, value=value)
    check = scope_check(f"{kind} {value}")
    state = _fold_state(kind, value)
    for host in HOSTS:
        covered = entry_covers(kind, value, host)
        assert (check.classify(host) == "in") is covered, (kind, value, host)
        assert names_in_scope(state, host) is covered, (kind, value, host)
        try:
            Scope.model_validate({"in": [entry.model_dump(exclude_none=True)], "login_only": [host]})
            refused = False
        except ValueError:
            refused = True
        assert refused is covered, (kind, value, host)
        assert is_login_only(host, [host]) and not is_login_only(host, ["unrelated.test"])


def test_a_login_only_wildcard_overlaps_exactly_the_entries_that_share_a_host_with_it():
    cases = [("domain", "acme.test", True), ("domain", "a.acme.test", True), ("host", "a.acme.test", True),
             ("host", "acme.test", True), ("domain", "test", True), ("host", "acme.test.evil.com", False),
             ("domain", "notacme.test", False), ("cidr", "10.0.0.0/24", False)]
    for kind, value, overlap in cases:
        assert overlaps(entry_term(kind, value), pattern_term("*.acme.test")) is overlap, (kind, value)
        try:
            Scope.model_validate({"in": [{"kind": kind, "value": value}], "login_only": ["*.acme.test"]})
            refused = False
        except ValueError:
            refused = True
        assert refused is overlap, (kind, value)


def test_a_host_entry_written_as_a_wildcard_is_refused_and_a_domain_entry_covers_it():
    """`kind: host` `*.x` is no wildcard at run time (no host name holds a `*`), so engagement.yaml refuses it and
    names the domain entry that means it, in place of a validated entry that covers nothing."""
    with pytest.raises(ValueError, match=r"write a wildcard as `domain: \*\.acme\.test`"):
        ScopeEntry(kind="host", value="*.acme.test")
    with pytest.raises(ValueError, match="a url names one host, not a wildcard"):
        ScopeEntry(kind="url", value="https://*.acme.test/")
    check = scope_check("domain *.acme.test")
    assert check.classify("a.acme.test") == check.classify("acme.test") == "in"


def test_a_url_entry_is_its_host_to_every_reader():
    check = scope_check("url https://app.acme.test:8443/x")
    assert check.classify("app.acme.test") == "in" and check.classify("x.app.acme.test") != "in"
    with pytest.raises(ValueError, match="login_only app.acme.test is in scope.in"):
        Scope.model_validate({"in": [{"kind": "url", "value": "https://app.acme.test:8443/x"}],
                              "login_only": ["app.acme.test"]})


def test_the_ports_and_userinfo_a_command_names_are_stripped_before_the_entry_is_compared():
    check = scope_check("host app.acme.test", "cidr 10.0.0.0/24")
    assert check.verdict("curl http://admin:pw@app.acme.test:8080/x") is None
    assert check.verdict("curl http://10.0.0.5:8080/") is None
    assert check.verdict("curl http://evil.test:8080/@app.acme.test") is not None


@pytest.mark.parametrize(("addr", "expected"), [
    ("10.0.0.5", True), ("172.17.0.2", True), ("fd00::5", True), ("2001:db8::1", True), ("::ffff:10.0.0.5", True),
    ("127.0.0.1", False), ("::1", False), ("0.0.0.0", False), ("::", False), ("169.254.169.254", False),
    ("fe80::1", False), ("fe80::1%eth0", False), ("224.0.0.1", False), ("ff02::1", False),
    ("240.0.0.5", False), ("255.255.255.255", False), ("::ffff:127.0.0.1", False), ("not an address", False)])
def test_a_unicast_address_is_none_of_the_special_ones(addr, expected):
    assert unicast(addr) is expected


def test_a_unicast_address_object_is_read_as_its_ipv4_form_when_mapped():
    assert unicast(ipaddress.ip_address("::ffff:127.0.0.1")) is False
    assert unicast(ipaddress.ip_address("::ffff:10.0.0.5")) is True
    assert unicast(ipaddress.ip_address("240.0.0.1")) is False


def test_the_pod_self_filter_drops_every_special_address_a_reserved_one_included():
    out = "10.10.15.246 240.0.0.5 224.0.0.9 169.254.1.1 127.0.0.1 ::ffff:10.1.1.1 fd00::5"
    assert parse_self_addresses(out) == {"10.10.15.246", "10.1.1.1", "fd00::5"}
    gw = "10.10.15.246 ::ffff:10.1.1.1\n__MAGI_GW__\ndefault via ::ffff:10.1.1.1 dev eth0\n"
    assert parse_self_addresses(gw) == {"10.10.15.246"}
