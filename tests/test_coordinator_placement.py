"""Target placement: new-host gates, mapped hosts becoming rows, the addresses a host's facts claim, and AD domains,
recognised from the map or declared."""
import asyncio

import pytest
from fixtures.coordinator import (
    CLEAN,
    FakePlanner,
    FakeRuntime,
    calls_of,
    coordinator,
    decide,
    drive_ticks,
    handback,
    handler_script,
    idle_runtime,
    lab,
    open_gates,
    run_to_end,
    scope_values,
    scout_answer,
    scout_script,
)
from fixtures.engyaml import edit_doc, scoped, text_of
from fixtures.ledger_seed import came_of, journal_of, mk, promoted, row, rows_of, seed
from fixtures.scope_rig import operator

from magi.coordinator import seeding as SD
from magi.coordinator import targets as T
from magi.exec.scope import ScopeCheck
from magi.state import EventStore
from magi.state import facets as FC
from magi.state import placement as PL
from magi.state.fold.map import fact_row


@pytest.mark.parametrize("host,deny", [("172.16.5.10", True), ("203.0.113.7", False)])
def test_in_ctf_the_operators_approval_places_a_host_no_deny_names(tmp_path, host, deny):
    d = lab(tmp_path, mode="ctf")
    if deny:
        EventStore(d).apply({"kind": "scope.rule", "host": host, "action": "deny"}, actor="operator")
    rules = EventStore(d).state.get("scope_rules", [])
    script, _ = handler_script({"status": "parked", "gate": ("new-host", "found it", host)}, CLEAN)
    c = coordinator(d, FakeRuntime(script), wait_for_operator=False)
    asyncio.run(drive_ticks(c, 12))
    assert scope_values(d) == ["10.0.0.5"] and host not in _rows(d)                    # the policy approves neither
    decide(d, "10.0.0.5", "approved")
    asyncio.run(drive_ticks(c, 12))
    assert (scope_values(d) == ["10.0.0.5"]) is deny is (host not in _rows(d))
    assert EventStore(d).state.get("scope_rules", []) == rules


def test_operator_approved_new_host_joins_bugbounty_scope(tmp_path):
    d = lab(tmp_path, hosts=("app.target.example",), mode="supervised", type_="bugbounty")
    script, _ = handler_script({"status": "parked", "gate": ("new-host", "api host in JS bundle", "api.target.example")},
                               CLEAN)
    rt = FakeRuntime(script)
    c = coordinator(d, rt, wait_for_operator=False)
    asyncio.run(drive_ticks(c, 12))
    g = open_gates(d, None)
    assert [(x["kind"], x["status"], x["host"]) for x in g] == [("new-host", "pending", "api.target.example")]
    assert scope_values(d) == ["app.target.example"]                                  # nothing before the decision
    # a name that resolves nowhere would be a vhost of the reporter's target: the operator splits it off explicitly
    decide(d, "app.target.example", "approved", note="a separate API", choice="target")
    c.close()
    asyncio.run(drive_ticks(coordinator(d, rt, wait_for_operator=False), 12))
    assert "api.target.example" in scope_values(d)
    assert "api.target.example" in _rows(d)
    assert "api.target.example" in calls_of(rt, "handler", "scope_item")


def test_a_mapped_host_no_target_owns_is_asked_about_once_and_the_run_goes_on(tmp_path):
    """Outside a self-scoping mode: once denied, the host mapped again is not asked about, and the run ends."""
    host = "10.0.0.9"
    d = lab(tmp_path, mode="supervised")
    EventStore(d).apply({"kind": "scope.rule", "host": host, "action": "allow"}, actor="operator")

    def mapped(port: str) -> dict:
        return handback("mapped", next_objective=f"look at {port}", next_stop_condition="looked at", emit=[
            {"kind": "map.upsert_host", "host": host, "source": "nmap", "ports": [port]}])
    script, calls = handler_script(mapped("80/tcp:http"), CLEAN)
    assert run_to_end(d, script, wait_for_operator=False) == "paused"
    [g] = open_gates(d, "new-host")
    assert (g["host"], g["status"], host in _rows(d)) == (host, "pending", False) and calls
    decide(d, g["handler"], "denied", g["next_step"])
    script, calls = handler_script(mapped("443/tcp:https"), CLEAN)
    assert run_to_end(d, script, wait_for_operator=False) == "done"
    assert len(calls) == 2 and host not in _rows(d)
    assert [len(EventStore(d).log.events(kinds=(k,))) for k in ("gate.open", "gate.decide")] == [1, 1]


def _rows(d) -> set[str]:
    return set(rows_of(d))


def test_a_url_a_host_fact_holds_claims_no_address_and_an_interface_fact_still_does(tmp_path):
    """Only facts about an interface or address name a host's addresses: a URL the target served claims none."""
    s = mk(tmp_path)
    seed(s, "10.0.0.5", "app.box.htb")
    s.apply({"kind": "map.upsert_host", "host": "10.0.0.5", "facts": [
        "http://10.0.0.5/=status 302, length 0, redirect http://10.0.0.99/1/login|ffuf",
        "interfaces=eth0 10.0.0.5/24, eth1 172.16.1.5/24|ip addr", "inet=172.16.2.5|ip addr"]})
    s.apply({"kind": "map.upsert_host", "host": "app.box.htb",
             "facts": ["http://app.box.htb/=status 301, length 0, redirect http://10.0.0.98/2/|ffuf"]})
    st, mp = s.snapshot()
    owners = T.address_owners(st, mp)
    assert {a: owners.get(a) for a in ("172.16.1.5", "172.16.2.5", "10.0.0.99", "10.0.0.98")} == {
        "172.16.1.5": "10.0.0.5", "172.16.2.5": "10.0.0.5", "10.0.0.99": None, "10.0.0.98": None}
    assert T.map_addresses(mp, "app.box.htb") == []
    # a fuzzing hit whose URL holds an address word or an interface name, redirected to an address written with a
    # prefix-like path: the URL a target served is no interface fact
    redirect = "status 302, length 0, redirect http://10.0.0.99/1/login"
    for url in ("http://10.0.0.5/ip", "http://10.0.0.5/interfaces", "http://10.0.0.5/eth0",
                "http://app.box.htb/api/address"):
        host = "app.box.htb" if "app.box.htb" in url else "10.0.0.5"
        s.apply({"kind": "map.upsert_host", "host": host, "facts": [f"{url}={redirect}|ffuf"]})
        st, mp = s.snapshot()
        assert "10.0.0.99" not in T.address_owners(st, mp), url
        assert T.map_addresses(mp, "app.box.htb") == [], url
    # every interface-fact form still claims its address, a fact a worker read through curl or a web shell too
    s.apply({"kind": "map.upsert_host", "host": "10.0.0.5", "facts": [
        "interface eth1=10.0.0.9|probe", "wlan2-ip=10.13.37.182/24 (DHCP), gateway 10.13.37.1|nmcli",
        "internal interface=eth0@if11 10.159.143.45/24|ip -br a", "interface eth2=10.0.0.97/24|ssh root@curl ip -br a",
        "interfaces=eth3 172.16.5.5/24|curl http://t/shell.php?cmd=ip+a",
        "local-ipv4=10.0.1.5|curl http://169.254.169.254/latest/meta-data/local-ipv4"]})
    st, mp = s.snapshot()
    owners = T.address_owners(st, mp)
    own = ("172.16.1.5", "172.16.2.5", "10.0.0.9", "10.13.37.182", "10.159.143.45", "10.0.0.97", "172.16.5.5",
           "10.0.1.5")
    assert {a: owners.get(a) for a in own} == dict.fromkeys(own, "10.0.0.5")
    assert "10.0.0.99" not in owners


_REDIRECT = "status 302, length 0, redirect http://10.0.0.99/1/login"


@pytest.mark.parametrize("fact", [
    f"share ip={_REDIRECT}|nxc", "10.0.0.5/ip=10.0.0.99/24|reported", "//h/ip=10.0.0.99/24|reported",
    "host/interfaces=10.0.0.99/24|reported", "10.0.0.5/ip=10.0.0.99/24", "http://h/ip=10.0.0.99",
    "share ip=see //10.0.0.99/1/x|smbclient", "share ip=user@10.0.0.99/1|reported",
    "share ip=10.0.0.99/1/login|reported", "h/1/ip=10.0.0.99/24|reported",
    "interface eth1=http://h/?ip=10.0.0.99/24|reported", "interface eth1=http://h/#ip=10.0.0.99/24",
    "interface eth1=http:\\\\10.0.0.99/24", "interface eth1=\\\\10.0.0.99/24"])
def test_an_address_in_a_url_label_or_value_is_no_interface_address_of_the_host(fact):
    """Holds with or without the URL's scheme, under any label and method."""
    assert PL.own_addresses({"facts": [fact_row(fact, None, "medium")]}) == []


@pytest.mark.parametrize(("fact", "own"), [
    ("wlan2-ip=10.13.37.182/24|nmcli", ["10.13.37.182"]),
    ("wlan2=wlan2 10.13.37.182/24 brd 10.13.37.255|ip a", ["10.13.37.182"]),
    ("eth1 addr=inet 10.0.0.9/24 scope global|ip a", ["10.0.0.9"]),
    ("interfaces=eth0 10.0.0.5/24, eth1 172.16.1.5/24|ip addr", ["10.0.0.5", "172.16.1.5"]),
    ("ip=10.0.0.9|reported", ["10.0.0.9"]),
    ("interface eth1=10.0.0.99/24|ssh root@curl ip -br a", ["10.0.0.99"]),
    ("interfaces=eth1 172.16.5.5/24|curl http://t/shell.php?cmd=ip+a", ["172.16.5.5"]),
    ("local-ipv4=10.0.1.5|curl http://169.254.169.254/latest/meta-data/local-ipv4", ["10.0.1.5"]),
    ("wlan2 address: 10.13.37.182/24 (dhcp); routes: 10.13.37.0/24 dev wlan2|ip -4 addr/ip r/resolvectl",
     ["10.13.37.182"]),
    ("interface GigabitEthernet0/1=10.0.0.99/24|show ip interface brief", ["10.0.0.99"]),
    ("interface ge-0/0/0=10.0.0.99/24|show interfaces terse", ["10.0.0.99"]),
    ("interface Te1/0/1=10.0.0.99/24", ["10.0.0.99"]),
    ("interface Eth1/1=10.0.0.99/24", ["10.0.0.99"]),
    ("interface Gi0/1.100=10.0.0.99/24", ["10.0.0.99"]),
    ("eth1=inet 10.0.0.9/24", ["10.0.0.9"]),
    ("eth1=addr:10.0.0.9/24", ["10.0.0.9"]),
    ("ip=eth0:10.0.0.9/24", ["10.0.0.9"]),
    ("ip=(10.0.0.9/24)", ["10.0.0.9"]),
    ("ip=10.0.0.9/24.", ["10.0.0.9"]),
    ("ip=10.0.0.9/24;", ["10.0.0.9"]),
    ("interfaces=eth0@if11 10.0.0.9/24", ["10.0.0.9"]),
    ("ip=10.0.0.9/24,10.0.1.9/24", ["10.0.0.9", "10.0.1.9"]),
    ("ip=10.0.0.9/24\tup", ["10.0.0.9"]),
    ("ip=10.0.0.9/24\nup", ["10.0.0.9"]),
    ("eth1=eth1 10.0.0.9/24 gw http://10.0.0.1/", ["10.0.0.9"])])
def test_an_interface_fact_places_its_address_whatever_tool_it_was_read_through(fact, own):
    """A port index in an interface name (`Gi0/1.100`) is no path; text after `|` without `=` is the method."""
    assert PL.own_addresses({"facts": [fact_row(fact, None, "medium")]}) == own


def test_the_empty_host_key_of_a_url_entry_with_no_host_is_no_name():
    assert [T.is_name(h) for h in ("", None, "10.0.0.5", "10.0.0.0/24", "box.lab")] == [False, False, False, False, True]


SPECIAL_IN = [("host", "127.0.0.1"), ("cidr", "127.0.0.2/32"), ("host", " 169.254.169.254 "), ("cidr", " 127.0.0.3/32 "),
              ("domain", "127.0.0.4")]
SPECIAL_RANGES = [("cidr", "127.0.0.0/8"), ("cidr", "169.254.0.0/16"), ("cidr", "224.0.0.0/4"), ("cidr", "fe80::/10"),
                  ("cidr", "fe80::/64"), ("cidr", "127.0.0.0/31"), ("cidr", "::ffff:127.0.0.0/104")]


def test_a_scope_in_of_special_addresses_only_starts_with_no_row_says_so_once_and_pauses_with_no_model_call(tmp_path):
    """The only model call is the run start's brief intake."""
    entries = [e for e in [*SPECIAL_IN, *SPECIAL_RANGES] if e[1] == e[1].strip()]
    d = scoped(tmp_path, entries)
    rt, fp = FakeRuntime(scout_script()[0]), FakePlanner()
    assert run_to_end(d, rt, planner=fp, wait_for_operator=False) == "paused"
    assert not rows_of(d) and not rt.calls and fp.calls == ["intake"]
    [entry] = journal_of(d, "target")
    assert all(v in entry["text"] for _, v in entries)


# ---------------------------------------------------------------- an AD domain

MEMBER, CONTROLLER, DOM = "10.0.0.5", "10.0.0.6", "corp.lab"


def _hosts(c, host: str, **observed) -> None:
    c.store.apply({"kind": "map.upsert_host", "host": host, **observed})


def _pass(c) -> None:
    c.place_map()
    c.scan_checklists()


def _domains(c) -> list[str]:
    return sorted(d["domain"] for d in c.store.state.get("directory") or ())


def _of_domain(c, si: str) -> set[str]:
    """The domains row `si`'s declared steps are for."""
    return {f["subject"]["key"] for f in FC.of(row(c.store, si)) if FC.declared(f) and f["subject"]["per"] == "domain"}


def _on_domain(tmp_path, type_: str = "lab", mode: str = "ctf", *, out=(), **sections):
    """A coordinator over an engagement scoping MEMBER and CONTROLLER by address, with its kind of work's own
    method."""
    d = scoped(tmp_path, [("host", MEMBER), ("host", CONTROLLER)], type_=type_, mode=mode, out=out)
    with edit_doc(d) as doc:
        del doc["checklists"]
        doc.update(sections)
    c = coordinator(d, idle_runtime())
    SD.seed(c)
    if sections.get("admission") == "inventory":
        promoted(c.store, c.eng, MEMBER, CONTROLLER)
    _pass(c)
    return d, c


@pytest.mark.parametrize(("type_", "mode", "sections", "steps"), [
    ("lab", "ctf", {}, True), ("client", "supervised", {}, True), ("red-team/client", "supervised", {}, False),
    ("client", "supervised", {"admission": "inventory"}, True),
], ids=("a lab", "a pentest", "a red team", "a pentest that admits by its inventory"))
def test_a_domain_a_member_names_is_recognised_and_its_controller_gets_its_method_with_nothing_joining_the_scope(
        tmp_path, type_, mode, sections, steps):
    """The controller gets the domain's method, and its steps once an account of the domain works; engagement.yaml,
    the scope and the targets stay as they were."""
    d, c = _on_domain(tmp_path, type_, mode, **sections)
    before = text_of(d), c.store.state["scope"], [r["scope_item"] for r in c.store.state["coverage"]]
    _hosts(c, MEMBER, facts=["domain=CORP.LAB (NetBIOS CORP)|reported"])
    _pass(c)
    assert _domains(c) == [DOM]
    _hosts(c, CONTROLLER, hostnames=[f"dc01.{DOM}"], ports=["88/tcp:kerberos-sec", "636/tcp:ldapssl"], run="int-ports")
    c.store.apply({"kind": "cred.set", "cred": "evidence/bob.pw", "type": "password", "found_on": MEMBER,
                   "username": "CORP\\bob"})
    c.store.apply(came_of("evidence/bob.pw", MEMBER))
    _pass(c)
    assert [(s["scope_item"], s["trigger"]) for s in c.store.state["steers"] if s.get("skill") == "ad-methodology"] == [
        (CONTROLLER, f"domain={DOM}")]
    assert (_of_domain(c, CONTROLLER), _of_domain(c, MEMBER)) == ({DOM} if steps else set(), set())
    assert (text_of(d), c.store.state["scope"], [r["scope_item"] for r in c.store.state["coverage"]]) == before
    check = ScopeCheck.from_engagement(c.eng, rules=c.store.state)
    assert [check.classify(n) for n in (DOM, f"hr.{DOM}")] == ["unknown", "unknown"]


def test_a_domain_is_recognised_once_and_a_child_beside_its_parent(tmp_path):
    """Two hosts that name the domain in one pass, and one of them again at a later one, make one record of it."""
    d, c = _on_domain(tmp_path)
    for host in (MEMBER, CONTROLLER):
        _hosts(c, host, facts=[f"domain={DOM}"])
    _pass(c)
    _hosts(c, CONTROLLER, run="int-ldap", facts=[f"domain={DOM.upper()}|nxc"])
    _pass(c)
    assert _domains(c) == [DOM] and len([j for j in journal_of(d, "target") if DOM in j["text"]]) == 1
    _hosts(c, MEMBER, facts=[f"domain=child.{DOM}"])
    _pass(c)
    assert _domains(c) == [f"child.{DOM}", DOM]


@pytest.mark.parametrize(("host", "value", "out"), [
    (MEMBER, "CORP", ()), (MEMBER, "true", ()), (MEMBER, DOM, (("domain", DOM),)), ("203.0.113.9", DOM, ()),
], ids=("a NetBIOS name", "no name", "a domain scope.out names", "a host out of scope"))
def test_what_names_no_domain_the_engagement_works_is_recognised_as_none(tmp_path, host, value, out):
    d, c = _on_domain(tmp_path, "client", "supervised", out=out)
    _hosts(c, host, facts=[f"domain={value}"])
    _pass(c)
    assert _domains(c) == [] and not [j for j in journal_of(d, "target") if "AD domain" in j["text"]]


def test_a_declared_ad_domain_is_no_row_and_no_scouts_work_at_the_seed_and_when_it_is_added(tmp_path):
    """Declared before the run or during it, an AD domain is no target; the same name declared as a web domain too is
    the target that entry makes."""
    d = scoped(tmp_path, [("host", MEMBER), ("ad_domain", DOM), ("ad_domain", "shop.lab"), ("domain", "shop.lab")],
               mode="ctf")
    script, scouts = scout_script()
    c = coordinator(d, FakeRuntime(script))

    async def run():
        await drive_ticks(c, 4)
        seen = _rows(d), {x["scope_item"] for x in scouts}
        for entry in (f"ad_domain:Child.{DOM}", f"domain:{DOM}", "host:10.0.0.7"):
            operator(d, "scope add", section="in", entry=entry)
        await drive_ticks(c, 4)
        return seen
    assert asyncio.run(run()) == ({MEMBER, "shop.lab"}, {"shop.lab"})
    assert (_rows(d), {x["scope_item"] for x in scouts}) == ({MEMBER, "shop.lab", DOM, "10.0.0.7"}, {"shop.lab", DOM})


def test_the_address_of_a_declared_ad_domain_becomes_a_row_and_its_name_never(tmp_path):
    """Two names on free addresses in scope, on a lab: a machine's name is the row, the domain's own name leaves its
    address to be the row."""
    d = scoped(tmp_path, [("host", MEMBER), ("ad_domain", DOM)], mode="ctf")
    c = coordinator(d, idle_runtime())
    SD.seed(c)
    for a in ("10.0.0.9", "10.0.0.10"):
        c.store.apply({"kind": "scope.rule", "host": a, "action": "allow"}, actor="operator")
    _hosts(c, DOM, facts=["ip=10.0.0.9|dig"])
    _hosts(c, f"web.{DOM}", facts=["ip=10.0.0.10|dig"])
    for _ in range(3):
        c.place_map()
    assert _rows(d) == {MEMBER, "10.0.0.9", f"web.{DOM}"}


def test_a_wildcard_split_makes_no_row_of_a_declared_ad_domains_own_name(tmp_path):
    d = scoped(tmp_path, [("domain", "*.acme.test"), ("ad_domain", "corp.acme.test")], mode="ctf")
    script, _ = scout_script(scout_answer(
        {"host": "corp.acme.test", "facts": ["ip=10.0.0.9|dig"], "ports": ["389/tcp:ldap"]},
        {"host": "web.corp.acme.test", "facts": ["ip=10.0.0.10|dig"], "ports": ["80/tcp:http"]}))
    asyncio.run(drive_ticks(coordinator(d, FakeRuntime(script)), 4))
    assert _rows(d) == {"*.acme.test", "web.corp.acme.test"}
