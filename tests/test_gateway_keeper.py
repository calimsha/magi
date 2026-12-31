"""What a pod's gateway decides (`docker/gateway/keeper.py`, a program of the standard library in a container of its
own): the reading of a rules file, the names table, the kernel's rules as a packet meets them, the judge of what Squid
asks, and the record. The container itself is tried by `tests/integration/gateway/try.sh`."""
from __future__ import annotations

import contextlib
import ipaddress
import json
import re
import time

import pytest
from fixtures.gateway_keeper import keeper, told

from magi.addresses import PRIVATE_NETS

DOC = {
    "v": 1, "time": 1767000000.0, "position": 1234, "mode": "record", "policy": "gate",
    "deny": ["203.0.113.0/24"], "deny_names": ["pay.example.com", "*.bank.example"],
    "whole": ["198.51.100.7", "10.10.0.0/16"],
    "names": {"*.example.com": "whole", "www.example.com": "web", "pypi.org": "web"}, "shared": ["104.16.1.1"],
    "paths": {"shop.example.com": ["/checkout/*"]}, "bump": False,
    "unopened": [], "listeners": [4444], "ports": [[8443, 8443, "tcp"]], "vpn": "lab.ovpn", "vpn_auth": None,
    "resolvers": ["1.1.1.1"], "inside": ["*.corp.acme.com", "*.local", "*.10.in-addr.arpa"], "both": ["*.acme.com"],
}
NET = keeper.Net("10.213.0.3", "10.213.0.2", "eth1", "eth0")
SHOWN = keeper.Net("10.213.0.3", "10.213.0.2", "eth1", "eth0", ("172.30.0.1", 16384))      # of a pod with a desktop


def rules(**changed):
    return keeper.read_rules(json.dumps({**DOC, **changed}))


# --- the rules file

@pytest.mark.parametrize(("field", "value"), [
    ("v", 2), ("v", True), ("time", "now"), ("time", float("nan")), ("position", -1), ("position", 1.5),
    ("mode", "off"), ("policy", None), ("deny", ["203.0.113.0/33"]), ("deny", [3405803776]), ("deny", "203.0.113.0/24"),
    ("deny_names", ["pay example.com"]), ("deny_names", ["a.*.example"]), ("whole", ["10.0.0.1 }; flush ruleset"]),
    ("names", {"www.example.com": "open"}), ("names", {"www.example.com\n": "web"}), ("names", {"198.51.100.7": "web"}),
    ("names", ["www.example.com"]), ("shared", ["104.16.0.0/12"]), ("paths", {"shop.example.com": "/checkout/*"}),
    ("paths", {"shop.example.com": ["checkout"]}), ("bump", 1), ("unopened", None), ("unopened", ["mtls example.com"]),
    ("listeners", [0]), ("listeners", [70000]),
    ("listeners", ["4444"]), ("ports", [[8443, 8443]]), ("ports", [[8443, 8443, "icmp"]]), ("vpn", "../lab.ovpn"),
    ("vpn", "lab.sh"), ("vpn", "-lab.ovpn"), ("vpn_auth", "a/b"), ("resolvers", ["1.1.1.1\nserver=9.9.9.9"]),
    ("resolvers", ["2606:4700::1111"]), ("inside", ["corp acme.com"]), ("both", None),
])
def test_a_file_with_one_malformed_field_is_refused_whole(field, value):
    with pytest.raises(ValueError):
        rules(**{field: value})


@pytest.mark.parametrize("field", DOC)
def test_a_file_without_one_of_its_fields_is_refused(field):
    with pytest.raises(ValueError):
        keeper.read_rules(json.dumps({k: v for k, v in DOC.items() if k != field}))


def test_an_unknown_field_refuses_the_file():
    with pytest.raises(ValueError):
        rules(more=1)
    with pytest.raises(ValueError):
        keeper.read_rules("[]")


def test_an_ipv6_entry_is_well_formed_and_opens_nothing():
    assert rules(whole=["2001:db8::/32"], shared=["2001:db8::1"]).whole == ()


def test_the_exact_name_wins_then_the_longer_wildcard():
    r = rules(names={"*.example.com": "whole", "*.api.example.com": "web", "v1.api.example.com": "whole"})
    assert keeper.admitted(r, "a.example.com") == "whole"
    assert keeper.admitted(r, "v2.api.example.com") == "web"
    assert keeper.admitted(r, "v1.api.example.com") == "whole"
    assert keeper.admitted(r, "example.com") == "whole"               # as `*.x` reads in the scope
    assert keeper.admitted(r, "notexample.com") is None
    assert keeper.admitted(rules(), "pay.example.com") is None        # excluded over admitted


# --- the names table

def table(*answers, cap=keeper.NAMES, **changed):
    t = keeper.Table(rules(**changed), cap=cap)
    for name, address, at in answers:
        t.answer(name, address, at)
    return t


def test_an_answer_opens_the_address_of_an_admitted_name_alone():
    t = table(("api.example.com", "192.0.2.1", 0), ("evil.test", "192.0.2.2", 0))
    assert t.open == {"192.0.2.1"}
    assert t.read == {"104.16.1.1"}


def test_a_web_name_or_a_shared_mark_keeps_an_address_out_of_open():
    t = table(("api.example.com", "192.0.2.1", 0), ("api.example.com", "104.16.1.1", 0))
    assert t.open == {"192.0.2.1"}
    t.answer("www.example.com", "192.0.2.1", 1)
    assert (t.open, t.read) == (set(), {"104.16.1.1", "192.0.2.1"})
    t.expire(600)                                                     # the whole name is gone, the web name stays
    assert (t.open, t.read) == (set(), {"104.16.1.1", "192.0.2.1"})


def test_the_addresses_of_excluded_and_path_bound_names_are_read():
    t = table(("pay.example.com", "192.0.2.3", 0), ("shop.example.com", "192.0.2.4", 0))
    assert t.read >= {"192.0.2.3", "192.0.2.4"}
    assert t.open == {"192.0.2.4"}


def test_a_withdrawn_name_takes_its_addresses_out_at_once():
    t = table(("api.example.com", "192.0.2.1", 0), ("pypi.org", "192.0.2.2", 0))
    after = keeper.Table(rules(names={"pypi.org": "web"}), t.names)
    assert after.open == set()
    assert after.read == {"104.16.1.1", "192.0.2.2"}
    assert "api.example.com" not in after.to_ask()


def test_an_address_leaves_600_s_after_its_last_answer():
    t = table(("api.example.com", "192.0.2.1", 0), ("api.example.com", "192.0.2.2", 0))
    t.answer("api.example.com", "192.0.2.2", 300)
    t.expire(599)
    assert t.open == {"192.0.2.1", "192.0.2.2"}
    t.expire(600)
    assert t.open == {"192.0.2.2"}
    t.expire(900)
    assert t.open == set()


def test_the_cap_drops_the_least_recently_answered_name():
    t = table(("a.example.com", "192.0.2.1", 0), ("b.example.com", "192.0.2.2", 1), cap=2,
              names={"*.example.com": "whole"}, deny_names=[], paths={})
    t.answer("a.example.com", "192.0.2.1", 2)
    assert not t.capped
    t.answer("c.example.com", "192.0.2.3", 3)
    assert t.capped
    assert set(t.names) == {"a.example.com", "c.example.com"}
    assert t.open == {"192.0.2.1", "192.0.2.3"}


def test_a_flood_of_names_leaves_an_excluded_ones_address_read():
    t = table(("pay.example.com", "192.0.2.3", 0), cap=5)
    for n in range(50):
        t.answer(f"n{n}.example.com", "192.0.2.3", n + 1)
    assert t.capped
    assert "192.0.2.3" in t.read
    assert "pay.example.com" in t.names


def test_every_exact_name_of_the_rules_and_every_learnt_one_is_asked_again():
    assert set(table(("new.example.com", "192.0.2.1", 0)).to_ask()) == {
        "www.example.com", "pypi.org", "pay.example.com", "shop.example.com", "new.example.com"}


def test_the_table_comes_back_from_its_file_as_far_as_the_rules_name_it():
    kept = json.loads(json.dumps(table(("api.example.com", "192.0.2.1", 5), ("pypi.org", "192.0.2.2", 6)).dump()))
    assert kept["192.0.2.1"] == {"names": ["api.example.com"], "last": 5, "read": False, "open": True}
    t = table(names={"*.example.com": "whole"})
    t.restore(kept)
    assert t.names == {"api.example.com": {"192.0.2.1": 5.0}}


def kernel(t, sets):
    """The two sets after the table's changes, as nft applies them: a deletion of what is not there fails."""
    for line in t.changes().splitlines():
        m = re.fullmatch(r"(add|delete) element inet gw (\w+) \{ (.*) \}", line)
        assert m
        verb, name, elements = m.groups()
        for element in elements.split(", "):
            sets[name].add(element) if verb == "add" else sets[name].remove(element)
    return sets


def test_the_changes_bring_the_kernels_sets_to_the_table():
    t, sets = table(), {"read": set(), "open": set()}
    for now, name, address in ((0, "api.example.com", "192.0.2.1"), (1, "www.example.com", "192.0.2.1"),
                               (2, "api.example.com", "192.0.2.2"), (700, "pypi.org", "192.0.2.2")):
        t.answer(name, address, now)
        t.expire(now)
        assert kernel(t, sets) == {"read": t.read, "open": t.open}
    assert t.changes() == ""


LOG = """\
dnsmasq[7]: 1 127.0.0.1/4000 query[A] alias.example.com from 127.0.0.1
dnsmasq[7]: 1 127.0.0.1/4000 forwarded alias.example.com to 127.0.0.11
dnsmasq[7]: 2 127.0.0.1/4000 query[TXT] api.example.com from 127.0.0.1
dnsmasq[7]: 1 127.0.0.1/4000 reply alias.example.com is <CNAME>
dnsmasq[7]: 2 127.0.0.1/4000 reply api.example.com is 192.0.2.66
dnsmasq[7]: 1 127.0.0.1/4000 reply cdn.test is 192.0.2.1
dnsmasq[7]: 3 127.0.0.1/4000 query[A] WWW.example.com from 127.0.0.1
dnsmasq[7]: 3 127.0.0.1/4000 cached www.example.com is 192.0.2.2
dnsmasq[7]: 4 127.0.0.1/4000 query[A] gone.example.com from 127.0.0.1
dnsmasq[7]: 4 127.0.0.1/4000 reply gone.example.com is NXDOMAIN
"""


@pytest.mark.parametrize("size", [len(LOG), 1, 50])
def test_the_resolvers_log_is_read_for_addresses_asked_for_as_such(size):
    t, answers = table(), keeper.Answers()
    for at in range(0, len(LOG), size):
        answers.read(LOG[at:at + size], t, 9)
    # an alias stands on the address its chain ends at; the text of a TXT answer opens nothing
    assert t.names == {"alias.example.com": {"192.0.2.1": 9}, "www.example.com": {"192.0.2.2": 9}}


def test_a_name_the_rules_say_nothing_of_names_its_address_for_the_record_alone():
    log = LOG.replace("reply alias.example.com", "reply tracker.test").replace("query[A] alias.example.com", "query[A] tracker.test")
    t = table()
    keeper.Answers().read(log, t, 9)
    assert t.named("192.0.2.1") == ["tracker.test"]                # as it was asked for, and not by its alias `cdn.test`
    assert not {"192.0.2.1"} & {*t.read, *t.open, *t.dump(), *t.changes()} and "tracker.test" not in t.to_ask()


def test_a_name_that_leaves_the_rules_still_names_its_address_and_one_that_joins_them_is_told_once():
    t = table(("www.example.com", "192.0.2.1", 5), ("new.test", "192.0.2.2", 5))
    after = keeper.Table(rules(names={"new.test": "whole"}), t.names, unlisted=t.unlisted)
    assert after.named("192.0.2.1") == ["www.example.com"] and not after.open
    after.answer("new.test", "192.0.2.2", 6)
    assert after.named("192.0.2.2") == ["new.test"] and after.open == {"192.0.2.2"}


def test_the_record_keeps_the_newest_answers_of_the_names_the_rules_say_nothing_of():
    held = keeper.Unlisted(cap=2)
    for name, address in (("a.test", "192.0.2.1"), ("b.test", "192.0.2.1"), ("a.test", "192.0.2.1"), ("c.test", "192.0.2.2")):
        held.add(name, address)
    assert {a: [*names] for a, names in held.at.items()} == {"192.0.2.1": ["a.test"], "192.0.2.2": ["c.test"]}
    held.add("d.test", "192.0.2.3")
    assert [*held.at] == ["192.0.2.2", "192.0.2.3"]


# --- the kernel's rules

SETS = {"alive": [], "deny": ["203.0.113.5", "10.10.9.9"], "whole": ["198.51.100.7", "10.10.9.9", "10.10.0.53", "10.213.0.2"],
        "read": ["104.16.1.1", "198.51.100.7"], "open": ["192.0.2.1", "104.16.1.1"]}


def chain(text, name):
    return re.findall(rf"^add rule inet gw {name} (.*)$", text, re.MULTILINE)


def meets(text, address, proto="tcp", port=0, name="out", dev="eth1", sets=SETS, way="eth0", known=False):
    """What a packet meets in a chain and those it leads to: `(chain it goes to, reason)`, or the service or the place it is
    turned to. `way`: the interface the routes give for `address`; `known`: it is of a connection already open. In `in`,
    `aside` and `through` it is a packet from `address`, in the last one turned to the pod."""
    inward = name in ("in", "aside", "through")
    ends = {"ip daddr": NET.pod if inward else address, "ip saddr": address if inward else NET.pod}
    for line in chain(text, name):
        rest, mark = line, None
        while rest:
            if m := re.match(r"(ip [sd]addr) (!= )?@(\w+) ?", rest):
                held = (ends[m[1]] in sets[m[3]]) != bool(m[2])
            elif m := re.match(r"(ip [sd]addr) (!= )?(?:\{ (.*?) \}|(\d[\d./]*)) ?", rest):
                nets = map(ipaddress.ip_network, (m[3] or m[4]).split(", "))
                held = any(ipaddress.ip_address(ends[m[1]]) in net for net in nets) != bool(m[2])
            elif m := re.match(r'(?:fib daddr )?oifname "(\w+)" ?', rest):
                held = m[1] == way
            elif m := re.match(r"ct state established,related ?", rest):
                held = known
            elif m := re.match(r"meta skuid proxy ?", rest):
                held = True
            elif m := re.match(r"(tcp|udp) dport (\d+) ?", rest):
                held = (proto, port) == (m[1], int(m[2]))
            elif m := re.match(r"meta l4proto \. th dport (!= )?\{ (.*?) \} ?", rest):
                held = (f"{proto} . {port}" in m[2].split(", ")) != bool(m[1])
            elif m := re.match(r"meta l4proto \{ tcp, udp \} ?", rest):
                held = proto in ("tcp", "udp")
            elif m := re.match(r"th dport (?:\{ (.*?) \}|(\d+)) ?", rest):
                held = str(port) in (m[1] or m[2]).split(", ")
            elif m := re.match(r'iifname (!= )?(?:"(\w+)"|\{ (.*?) \}) ?', rest):
                held = (dev in (m[2] or m[3].replace('"', "")).split(", ")) != bool(m[1])
            elif m := re.match(r'iifname \. ip saddr != \{ "(\w+)" \. (\S+) \} ?', rest):
                held = (dev, ends["ip saddr"]) != (m[1], m[2])
            elif m := re.match(r"meta mark \d+ ?", rest):
                held = False
            elif m := re.match(r"ct status dnat ?", rest):
                held = True
            elif m := re.match(r"meta mark set (\d+) ?", rest):
                held, mark = True, int(m[1])
            elif rest == "return":
                return None
            elif m := re.fullmatch(r"dnat ip to (\S+)|(reject) with icmpx admin-prohibited", rest):
                return m[1] or m[2]
            elif mark is None and (m := re.fullmatch(r"(jump|goto) (\w+)", rest)):
                if (met := meets(text, address, proto, port, m[2], dev, sets, way, known)) or m[1] == "goto":
                    return met
                break
            elif m := re.fullmatch(r"accept|goto (\w+)", rest):
                turned = {keeper.TO_DNS: "resolver", keeper.TO_WEB: "web", keeper.TO_TLS: "tls", None: "accept"}
                return (m[1], keeper.REASONS[mark & ~keeper.INWARD]) if m[1] else turned[mark]
            else:
                pytest.fail(f"unread: {rest}")
            if not held:
                break
            rest = rest[m.end():]
    return None


@pytest.mark.security
@pytest.mark.parametrize(("address", "proto", "port", "met"), [
    ("203.0.113.5", "tcp", 443, ("refuse_out", "excluded")),
    ("10.10.9.9", "tcp", 22, ("refuse_out", "excluded")),                     # excluded before whole
    ("203.0.113.5", "udp", 53, ("refuse_out", "excluded")),                   # and before the resolver
    ("9.9.9.9", "udp", 53, "resolver"), ("9.9.9.9", "tcp", 53, "resolver"),
    ("104.16.1.1", "udp", 53, "resolver"),
    ("10.10.0.53", "udp", 53, ("open_out", "")),                              # a target's own DNS server
    (NET.inner, "udp", 53, "resolver"),                                       # the gateway's, though a range in scope holds it
    ("104.16.1.1", "tcp", 80, "web"), ("104.16.1.1", "tcp", 443, "tls"),
    ("198.51.100.7", "tcp", 443, "tls"),                                      # the web ports before whole
    ("198.51.100.7", "udp", 443, ("refuse_out", "web over UDP")),
    ("198.51.100.7", "tcp", 22, ("open_out", "")), ("198.51.100.7", "icmp", 0, ("open_out", "")),
    ("192.0.2.1", "tcp", 443, ("open_out", "")), ("192.0.2.1", "udp", 443, ("open_out", "")),
    ("104.16.1.1", "tcp", 22, ("open_out", "")),                              # open before the rest of read
    ("192.0.2.9", "tcp", 443, ("refuse_out", "not in scope")), ("192.0.2.9", "icmp", 0, ("refuse_out", "not in scope")),
])
def test_a_new_connection_meets_the_steps_in_their_order(address, proto, port, met):
    text = keeper.ruleset(rules(), NET)
    assert meets(text, address, proto, port) == met


@pytest.mark.security
def test_a_read_address_that_is_not_open_gives_the_web_alone():
    sets = {**SETS, "open": []}
    assert meets(keeper.ruleset(rules(), NET), "104.16.1.1", port=22, sets=sets) == (
        "refuse_out", "shared address, not the web")


def test_bump_reads_every_web_port_and_allow_opens_the_rest():
    text = keeper.ruleset(rules(bump=True, policy="allow"), NET)
    assert meets(text, "192.0.2.9", port=443) == "tls"
    assert meets(text, "192.0.2.9", "udp", 443) == ("refuse_out", "web over UDP")
    assert meets(text, "192.0.2.9", port=22) == ("open_out", "")
    assert meets(text, "203.0.113.5", port=80) == ("refuse_out", "excluded")


@pytest.mark.security
def test_enforce_asks_first_whether_the_rules_are_fresh():
    text = keeper.ruleset(rules(mode="enforce"), NET)
    for address, port in (("198.51.100.7", 22), ("9.9.9.9", 53)):
        assert meets(text, address, port=port) == ("refuse_out", "rules older than a minute")
    alive = {**SETS, "alive": [NET.pod]}
    assert meets(text, "198.51.100.7", port=22, sets=alive) == ("open_out", "")
    for name, step in (("arriving", "goto out"), ("through", "accept")):       # an open connection never comes to the step
        first, then = (next(i for i, line in enumerate(chain(text, name)) if word in line)
                       for word in ("ct state established,related accept", f"ip saddr {NET.pod}"))
        assert first < then and step in chain(text, name)[then]


def test_record_and_enforce_open_the_same_but_for_the_freshness_step():
    record, enforce = ([line for line in keeper.ruleset(rules(mode=mode), NET, ["104.16.1.1"], ["192.0.2.1"]).splitlines()
                        if not line.startswith("add rule inet gw refuse_")] for mode in ("record", "enforce"))
    assert [line for line in enforce if "!= @alive" not in line] == record and len(enforce) == len(record) + 1


@pytest.mark.security
@pytest.mark.parametrize("mode", ["record", "enforce"])
def test_every_way_through_a_refusal_ends_in_the_verdict(mode):
    text = keeper.ruleset(rules(mode=mode), NET)
    verdict = {"record": "accept", "enforce": "reject with icmpx admin-prohibited"}[mode]
    for side in ("out", "in"):
        lines = chain(text, f"refuse_{side}")
        assert lines[-1] == verdict                      # a set that is full ends its own rule, never the chain
        assert all(line.endswith(verdict) or line == "counter name missed" for line in lines)
        assert all(line.endswith("accept") for line in chain(text, f"open_{side}"))


@pytest.mark.security
def test_without_a_file_record_notes_everything_and_enforce_lets_nothing_out():
    record, enforce = (keeper.ruleset(keeper.no_rules(mode), NET) for mode in ("record", "enforce"))
    empty = {name: [] for name in SETS}
    assert meets(record, "192.0.2.9", port=443, sets=empty) == ("refuse_out", "no rules")
    assert chain(record, "refuse_out")[-1] == "accept"
    assert meets(enforce, "9.9.9.9", "udp", 53, sets=empty) == ("refuse_out", "no rules")


@pytest.mark.security
@pytest.mark.parametrize("mode", ["record", "enforce"])
def test_s6_with_a_vpn_a_private_address_is_reached_by_a_tunnel_or_not_at_all(mode):
    """Caught: while the tunnel is down, a machine of the operator's own network is taken for the client's."""
    sets = {**SETS, "alive": [NET.pod]}
    vpn, none = (keeper.ruleset(rules(mode=mode, vpn=name), NET) for name in ("lab.ovpn", None))
    astray = ("refuse_astray", "no way but the VPN")

    def arrives(text, address, way, port=22, **how):
        return meets(text, address, port=port, name="arriving", sets=sets, way=way, **how)
    for address in ("10.10.0.9", "172.31.255.9", "192.168.1.9", "100.127.0.9", "10.10.9.9"):            # one is excluded
        for port, proto in ((22, "tcp"), (443, "tcp"), (161, "udp"), (0, "icmp")):
            assert arrives(vpn, address, "eth0", port, proto=proto) == astray
            assert arrives(vpn, address, "eth0", port, proto=proto, known=True) == astray                # and one already open
            assert arrives(vpn, address, "tun0", port, proto=proto) == meets(vpn, address, proto, port, sets=sets) != astray
            assert arrives(none, address, "eth0", port, proto=proto) == meets(none, address, proto, port, sets=sets) != astray
        assert arrives(vpn, address, "tun0", known=True) == arrives(none, address, "eth0", known=True) == "accept"
        assert [meets(text, address, port=443, name="dialled", way=way)                                  # what Squid asks for the pod
                for text, way in ((vpn, "eth0"), (vpn, "tun0"), (none, "eth0"))] == [astray, None, None]
    for address in ("198.51.100.7", "172.32.0.1", "100.128.0.1", "192.0.2.1"):
        assert arrives(vpn, address, "eth0") == arrives(vpn, address, "tun0") == meets(vpn, address, port=22, sets=sets)
        assert meets(vpn, address, port=443, name="dialled", way="eth0") is None
    lines = chain(vpn, "refuse_astray")
    assert lines[-1] == "reject with icmpx admin-prohibited"
    assert all(line.endswith(lines[-1]) or line == "counter name missed" for line in lines)
    assert keeper.PRIVATE.split(", ") == [str(n) for n in PRIVATE_NETS if n.version == 4]


def test_the_gateway_answers_for_a_private_dns_server_whatever_way_leads_there():
    text = keeper.ruleset(rules(), NET)
    assert meets(text, "192.168.1.1", "udp", 53, name="arriving") == "resolver"
    assert meets(text, "10.10.0.53", "udp", 53, name="arriving") == ("refuse_astray", "no way but the VPN")      # a target's own


@pytest.mark.security
@pytest.mark.parametrize(("vpn", "met"), [("up", ("refuse_astray", "no way but the VPN")), ("down", ("refuse_astray", "no way but the VPN")),
                                          ("none", ("refuse_out", "no rules"))])
def test_s6_a_gateway_that_starts_again_sends_nothing_astray_before_it_has_read_its_rules(monkeypatch, tmp_path, vpn, met):
    for key, value in {"GW_UID": "0", "GW_GID": "0", "GW_POD": NET.pod, "GW_INNER": NET.inner}.items():
        monkeypatch.setenv(key, value)
    monkeypatch.setattr(keeper, "OUT", tmp_path)
    monkeypatch.setattr(keeper, "interfaces", lambda: {NET.inner_dev: [NET.inner], NET.outer_dev: ["172.30.0.2"]})
    monkeypatch.setattr(keeper, "ip", lambda *_: [{"gateway": "172.30.0.1", "dev": NET.outer_dev}])
    monkeypatch.setattr(keeper.Keeper, "owner", lambda _: contextlib.nullcontext())
    (tmp_path / "state.json").write_text(json.dumps(told(vpn=vpn)))
    k = keeper.Keeper()
    assert (k.rules.mode, k.net, k.vpn["state"]) == ("record", NET, "none" if vpn == "none" else "down")
    assert meets(keeper.ruleset(k.rules, k.net), "10.10.0.9", port=22, name="arriving") == met
    monkeypatch.setenv("GW_DESKTOP", "16384")
    assert keeper.Keeper().net == SHOWN


@pytest.mark.parametrize(("address", "port", "dev", "met"), [
    ("10.10.10.5", 4444, "tun0", ("open_in", "")), ("10.10.10.5", 8443, "tun0", ("open_in", "")),
    ("10.10.10.5", 5555, "tun0", ("refuse_in", "inward, not booked")),
    ("203.0.113.5", 4444, "tun0", ("refuse_in", "excluded")),
    ("172.30.0.1", 8443, "eth0", ("open_in", "")), ("203.0.113.5", 8443, "eth0", ("refuse_in", "excluded")),
    ("172.30.0.1", 4444, "eth0", "accept"),              # left to the gateway's own input, which takes nothing
])
def test_inward_the_booked_ports_alone_are_open(address, port, dev, met):
    assert meets(keeper.ruleset(rules(), NET), address, port=port, name="in", dev=dev) == met


def lands(text, address, dev, port):
    """Where in the pod a new connection from `address` to `port` of the gateway arrives, None where it does not."""
    met = meets(text, address, port=port, name="in", dev=dev, sets={**SETS, "deny": []})
    if met != "accept" and not chain(text, met[0])[-1].endswith("accept"):
        return None
    at, _, to = (meets(text, address, port=port, name="aside", dev=dev) or "").partition(":")
    end = int(to or port)
    return end if at == NET.pod and meets(text, address, port=end, name="through", dev=dev) == "accept" else None


@pytest.mark.security
@pytest.mark.parametrize("vpn", [None, "lab.ovpn"])
@pytest.mark.parametrize("mode", ["record", "enforce"])
def test_s6_a_pods_desktop_is_reached_from_the_hosts_own_address_on_the_outer_network_and_from_nowhere_else(mode, vpn):
    """Caught: under `record` a tunnel leads to every port of the pod, and `pod.ports` or a booked listener may name the desktop's."""
    host, port = SHOWN.desktop
    given = {"mode": mode, "vpn": vpn, "listeners": [4444, keeper.DESKTOP], "ports": [[8443, 8443, "tcp"], [9000, keeper.DESKTOP, "tcp"]]}
    text, bare = (keeper.ruleset(rules(**given), net) for net in (SHOWN, NET))
    assert lands(text, host, "eth0", port) == keeper.DESKTOP
    for address, dev in (("172.30.0.3", "eth0"), ("198.51.100.7", "eth0"), ("10.10.10.5", "tun0"), (host, "tun0")):
        assert keeper.DESKTOP not in [lands(text, address, dev, at) for at in (port, keeper.DESKTOP, 9000)]
        assert lands(text, address, dev, 8443) == 8443
    # the way out of the pod is the same with it and without, and so is every chain but the two that lead in
    assert {line for line in text.splitlines() if line not in bare.splitlines()} == {
        line for line in text.splitlines() if line.startswith("add rule") and str(keeper.DESKTOP) in line and host in line}
    assert lands(bare, host, "eth0", port) is None


@pytest.mark.security
@pytest.mark.parametrize("mode", ["record", "enforce"])
def test_s6_without_a_rules_file_a_desktop_is_as_closed_as_a_published_port(mode):
    text = keeper.ruleset(keeper.no_rules(mode), SHOWN)
    host, port = SHOWN.desktop
    assert lands(text, host, "eth0", port) is lands(text, host, "eth0", 8443) is lands(text, "10.10.10.5", "tun0", keeper.DESKTOP) is None


@pytest.mark.security
def test_the_way_is_open_until_the_rules_are_a_minute_old():
    def left(age):
        return re.findall(r"timeout (\d+)s", keeper.alive(NET, rules(), DOC["time"] + age))
    assert [left(age) for age in (0, 20, 59, 60, 61, -30)] == [["60"], ["40"], ["1"], [], [], ["60"]]


# --- the judge

ADDRESSES = (("www.example.com", "104.16.1.1", 0), ("shop.example.com", "192.0.2.4", 0))


@pytest.mark.security
@pytest.mark.parametrize(("name", "address", "path", "reason"), [
    ("www.example.com", "104.16.1.1", None, ""), ("pypi.org", "104.16.1.1", "/simple", ""),
    ("pay.example.com", "104.16.1.1", None, "excluded"), ("pay.example.com", "198.51.100.7", "/", "excluded"),
    ("a.bank.example", "198.51.100.7", None, "excluded"),
    ("other.test", "104.16.1.1", None, "name not admitted"), ("", "104.16.1.1", None, "name not admitted"),
    ("", "198.51.100.7", None, ""), ("other.test", "10.10.3.4", "/", ""),     # any name or none toward whole
    ("shop.example.com", "192.0.2.4", "/cart", ""), ("shop.example.com", "192.0.2.4", None, ""),
    ("shop.example.com", "192.0.2.4", "/checkout/1", "forbidden path"),
    ("www.example.com", "192.0.2.4", "/checkout/1", "forbidden path"),        # under another name
    ("", "192.0.2.4", "/checkout/1", "forbidden path"),                       # and under none
    ("shop.example.com", "198.51.100.7", "/checkout/1", "forbidden path"),    # and at an address not yet answered
    ("shop.example.com", "192.0.2.4", "", "forbidden path"),                  # a session whose paths nobody will read
])
def test_the_judge_weighs_exclusion_then_path_then_name(name, address, path, reason):
    refused = ("refused", reason) if reason else ("open", "")
    would = ("would refuse", reason) if reason else ("open", "")
    assert table(*ADDRESSES, mode="enforce").judge(name, address, path) == refused
    assert table(*ADDRESSES, mode="record").judge(name, address, path) == would


@pytest.mark.security
@pytest.mark.parametrize("path", ["/checkout/1?x=/cart", "//checkout/1", "/a/../checkout/1", "/%63heckout/1",
                                  "/%2563heckout/1", "/checkout;v=1/1", "/CHECKOUT/1", "/checkout\\1", "/./checkout/"])
def test_a_forbidden_path_is_known_however_it_is_written(path):
    assert table(*ADDRESSES).judge("shop.example.com", "192.0.2.4", path)[1] == "forbidden path"


@pytest.mark.security
def test_a_path_may_be_forbidden_on_an_address_that_bears_no_name():
    t = table(whole=["10.10.0.0/16"], paths={"10.10.0.5": ["/admin/*"]})
    assert "10.10.0.5" in t.read and "10.10.0.5" not in t.to_ask()
    for name in ("", "10.10.0.5", "other.test"):
        assert t.judge(name, "10.10.0.5", "/admin/users")[1] == "forbidden path"
        assert t.judge(name, "10.10.0.5", "/") == ("open", "")
        assert t.opened(name, "10.10.0.5")
    assert t.judge("", "10.10.0.6", "/admin/users") == ("open", "")
    t.answer("new.example.com", "10.10.0.5", 0)
    t.expire(10_000)
    assert "10.10.0.5" in t.read


@pytest.mark.security
@pytest.mark.parametrize("bump", [False, True])
def test_an_admitted_name_opens_no_address_but_those_it_is_answered_with(bump):
    t = table(*ADDRESSES, ("api.example.com", "192.0.2.9", 0), bump=bump, mode="enforce")
    for path in (None, "/"):
        assert t.judge("www.example.com", "192.0.2.77", path) == ("refused", "not in scope")
        assert t.judge("www.example.com", "104.16.1.1", path) == ("open", "")
        for name in ("api.example.com", "", "other.test"):              # an address open whole, whatever the session bears
            assert t.judge(name, "192.0.2.9", path) == ("open", "")


@pytest.mark.security
@pytest.mark.parametrize("address", ["169.254.169.254", "127.0.0.1", "224.0.0.1", "0.0.0.0", "255.255.255.255"])
def test_a_name_leads_to_no_address_that_is_no_hosts_unless_the_scope_names_it(address):
    assert not table(("api.example.com", address, 0)).open
    assert table(("api.example.com", address, 0), whole=[f"{address}/32"]).open == {address}


@pytest.mark.parametrize("said", ["a b.example.com", "x\n.example.com", "é.example.com", "a" * 64 + ".example.com"])
def test_what_is_no_name_is_none(said):
    assert keeper.said_name("CONNECT", said, None) == "" == keeper.said_name("GET", None, said)


def test_allow_passes_an_unlisted_name_but_at_a_read_address():
    t = table(*ADDRESSES, policy="allow", bump=True)
    assert t.judge("other.test", "192.0.2.9", "/") == ("open", "")
    assert t.judge("other.test", "104.16.1.1", "/")[1] == "name not admitted"
    assert t.judge("pay.example.com", "192.0.2.9", "/")[1] == "excluded"


def test_a_session_is_opened_toward_a_path_bound_address_or_under_bump():
    t = table(*ADDRESSES)
    assert t.opened("www.example.com", "192.0.2.4")
    assert t.opened("", "192.0.2.4")
    assert not t.opened("www.example.com", "104.16.1.1")
    assert table(bump=True).opened("www.example.com", "104.16.1.1")


UNOPENED = {"unopened": ["shop.example.com", "*.corp.example.com"], "bump": True}


@pytest.mark.parametrize(("name", "address", "opened"), [
    ("shop.example.com", "192.0.2.4", False),               # though it has paths, and under bump
    ("corp.example.com", "192.0.2.9", False), ("a.corp.example.com", "192.0.2.9", False),
    ("", "192.0.2.4", False),                               # the table holds an unopened name for the address
    ("", "104.16.1.1", True), ("www.example.com", "192.0.2.4", True), ("www.example.com", "104.16.1.1", True),
])
def test_an_unopened_name_keeps_its_sessions_closed(name, address, opened):
    assert table(*ADDRESSES, **UNOPENED).opened(name, address) == opened


def test_an_unopened_name_changes_nothing_else():
    t = table(*ADDRESSES, **{**UNOPENED, "unopened": ["shop.example.com", "pay.example.com", "other.test"]})
    assert t.judge("shop.example.com", "192.0.2.4", None) == ("open", "")
    assert t.judge("shop.example.com", "192.0.2.4", "/checkout/1")[1] == "forbidden path"      # in the clear
    assert t.judge("pay.example.com", "192.0.2.4", None)[1] == "excluded"
    assert t.judge("other.test", "192.0.2.4", None)[1] == "name not admitted"
    assert t.judge("", "192.0.2.4", None)[1] == "name not admitted"


# --- the record

def test_a_contacts_line_bears_its_direction_verdict_and_names():
    marks = keeper.REASONS.index
    out, inward = keeper.Record().lines(
        [(marks("not in scope"), "192.0.2.9", "tcp", 8443), (keeper.INWARD, "10.10.10.5", "tcp", 4444)],
        0, "record", 7.0, {"192.0.2.9": {"b.test", "a.test"}})
    assert out == {"t": 7.0, "dir": "out", "verdict": "would refuse", "reason": "not in scope", "dst": "192.0.2.9",
                   "proto": "tcp", "port": 8443, "names": ["a.test", "b.test"]}
    assert (inward["dir"], inward["verdict"], inward["reason"]) == ("in", "open", "")
    [astray] = keeper.Record().lines([(marks("no way but the VPN"), "10.10.0.9", "tcp", 22)], 0, "record", 7.0, {})
    assert astray["verdict"] == "refused"                # in either mode


def test_a_refused_contact_is_noted_at_every_reading_and_one_let_through_after_thirty_seconds():
    """Caught: a run that meets a refusal an earlier one met moments ago, and is not told."""
    for side, name in ((side, name) for side in ("out", "in") for name in ("refused", "refused_addresses")):
        record, enforce = (keeper.ruleset(rules(mode=mode), NET) for mode in ("record", "enforce"))
        assert re.search(rf"^add set inet gw {name} \{{ .*flags dynamic,timeout; timeout 30s;", record, re.MULTILINE)
        first, *_ = chain(enforce, f"refuse_{side}")
        assert first.startswith("meta l4proto { tcp, udp } add @news {") and " @refused " in chain(record, f"refuse_{side}")[0]


def test_the_contacts_file_is_dated_by_its_reading_of_the_kernel_and_turned_by_size(tmp_path, monkeypatch):
    k = object.__new__(keeper.Keeper)
    k.owner, k.record, k.table = contextlib.nullcontext, keeper.Record(), table(("tracker.test", "192.0.2.9", 5))
    news = [{"concat": [keeper.REASONS.index("not in scope"), "192.0.2.9", "tcp", 443]}]
    asked, file = [], tmp_path / "contacts.jsonl"

    def nft(text):
        asked.append((text, time.time()))
        return "\n".join(json.dumps({"nftables": [part]}) for part in ({"set": {"elem": news}}, {"counter": {"packets": 0}}))
    monkeypatch.setattr(keeper, "nft", nft)
    monkeypatch.setattr(keeper, "OUT", tmp_path)
    before = time.time()
    k.noted()
    [line] = file.read_text().splitlines()
    assert json.loads(line)["names"] == ["tracker.test"] and before <= file.stat().st_mtime <= asked[0][1] < asked[1][1]
    news.clear()
    k.noted()
    assert file.read_text() == line + "\n" and file.stat().st_mtime > asked[1][1]      # dated anew with nothing to add
    monkeypatch.setattr(keeper, "CONTACTS_BYTES", 10)
    for _ in range(2):
        news[:] = [{"concat": [0, "192.0.2.10", "tcp", 443]}]
        k.noted()
    assert file.read_text() == "" and {p.name for p in tmp_path.iterdir()} == {"contacts.jsonl", "contacts.jsonl.1"}


def test_a_cap_met_leaves_the_record_incomplete_since_then():
    record = keeper.Record()
    record.lines([], 0, "enforce", 1.0, {})
    assert record.state == {"complete": True, "since": None, "missed": 0}
    past_the_cap = [(keeper.REASONS.index("not in scope"), "192.0.2.9", "tcp", 0)]
    line, = record.lines(past_the_cap, 3, "enforce", 2.0, {})
    assert (line["dst"], line["port"], line["verdict"]) == ("192.0.2.9", 0, "refused")
    record.lines([], 5, "enforce", 3.0, {})
    assert record.state == {"complete": False, "since": 2.0, "missed": 5}
    again = keeper.Record(record.state)                  # the kernel counts from nought after a restart
    again.lines([], 1, "enforce", 9.0, {})
    assert again.state == {"complete": False, "since": 2.0, "missed": 6}


def squid(method="GET", port=443, host="shop.example.com", sni="shop.example.com", path="/a%2520b?token=1",
          note="open", outcome="TCP_MISS", kind="text/html", status=200):
    return "\t".join(map(str, ("1767000000-55", "1767000001.432", 42, 40112, "192.0.2.4", port, method, status, 94, 291,
                               kind, host, sni, path, note, outcome))) + "\n"


def row_of(line):
    return keeper.web_line(line, table(*ADDRESSES).judge)


def test_an_opened_requests_line_keeps_the_path_as_sent_and_no_query():
    assert row_of(squid()) == {
        "id": "1767000000-55", "t": 1767000001.432, "ms": 42, "verdict": "open", "reason": "", "how": "bump",
        "method": "GET", "status": 200, "sent": 94, "got": 291, "type": "text/html", "name": "shop.example.com",
        "addr": "192.0.2.4", "port": 443, "sport": 40112, "path": "/a%20b?"}


def test_a_request_whose_server_refused_the_session_has_its_line():
    row = row_of(squid(note="-", outcome="NONE_NONE", status=503))
    assert (row["status"], row["how"], row["verdict"]) == (503, "bump", "open")
    row = row_of(squid(note="-", outcome="NONE_NONE", status=503, path="/checkout/1"))
    assert (row["verdict"], row["reason"]) == ("would refuse", "forbidden path")


def test_a_spliced_session_says_nothing_of_a_request():
    row = row_of(squid("CONNECT", path="-", outcome="TCP_TUNNEL", kind="-",
                                note="would%20refuse:%20name%20not%20admitted"))
    assert row.keys() == row_of(squid()).keys()
    assert (row["how"], row["method"], row["status"], row["path"], row["type"]) == ("splice", "", 0, "", "")
    assert (row["verdict"], row["reason"]) == ("would refuse", "name not admitted")


def test_a_request_without_a_name_bears_none():
    assert row_of(squid(port=80, host="192.0.2.4", sni="-"))["name"] == ""


@pytest.mark.parametrize("line", [squid("CONNECT", outcome="NONE_NONE"), squid(note="refused:%20excluded"),
                                  squid("-", note="-", outcome="NONE_NONE"),
                                  squid(note="-", outcome="NONE_NONE_ABORTED", status=0)])
def test_the_reading_of_a_hello_and_what_the_keeper_wrote_are_no_second_line(line):
    assert row_of(line) is None
