"""Target placement: new-host gates, mapped hosts becoming rows, the addresses recorded for a host, and AD domains,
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
from fixtures.engyaml import amend_engagement, edit_doc, scoped, text_of
from fixtures.ledger_seed import came_of, journal_of, promoted, row, rows_of, scope_promoted
from fixtures.scope_rig import operator

from magi.coordinator import gate_kinds as GK
from magi.coordinator import seeding as SD
from magi.coordinator import targets as T
from magi.exec.scope import ScopeCheck
from magi.state import EventStore
from magi.state import facets as FC
from magi.state import gate_ask as GA
from magi.state import gates as GT
from magi.state import lifecycle as LC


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
    _hosts(c, DOM, addresses=["10.0.0.9"])
    _hosts(c, f"web.{DOM}", addresses=["10.0.0.10"])
    for _ in range(3):
        c.place_map()
    assert _rows(d) == {MEMBER, "10.0.0.9", f"web.{DOM}"}


def test_a_wildcard_split_makes_no_row_of_a_declared_ad_domains_own_name(tmp_path):
    d = scoped(tmp_path, [("domain", "*.acme.test"), ("ad_domain", "corp.acme.test")], mode="ctf")
    script, _ = scout_script(scout_answer(
        {"host": "corp.acme.test", "addresses": ["10.0.0.9"], "ports": ["389/tcp:ldap"]},
        {"host": "web.corp.acme.test", "addresses": ["10.0.0.10"], "ports": ["80/tcp:http"]}))
    asyncio.run(drive_ticks(coordinator(d, FakeRuntime(script)), 4))
    assert _rows(d) == {"*.acme.test", "web.corp.acme.test"}


def test_a_host_found_on_two_networks_is_one_row_and_a_held_range_keeps_its_hold(tmp_path):
    """The narrowest network's row takes the host, and the address that host holds elsewhere makes no second one."""
    wide, narrow, other = "10.1.0.0/16", "10.1.2.0/24", "10.2.0.0/24"
    c = coordinator(lab(tmp_path, hosts=(wide, narrow, other)), idle_runtime())
    SD.seed(c)
    assert GK.hold(c, GK.fault_gate(narrow, "work", "its scout failed"))
    for h in ({"host": "10.1.2.7", "addresses": ["10.2.0.7"]}, {"host": "10.2.0.7"}, {"host": "10.1.9.9"}):
        c.store.apply({"kind": "map.upsert_host", **h}, actor="coordinator")
    asyncio.run(drive_ticks(c, 2))
    rows = {r["scope_item"]: r.get("parent") for r in c.store.state["coverage"]}
    assert rows == {wide: None, narrow: None, other: None, "10.1.2.7": narrow, "10.1.9.9": wide}
    assert GT.hold_of(c.store.state, narrow) is not None and c.store.verify()
    c.close()



# ---------------------------------------------------------------- an address a host holds

FIRST, SECOND = "172.16.5.10", "172.16.6.10"
HOLDS = {"host": FIRST, "addresses": [SECOND]}


def _recorded(c, *hosts: dict) -> None:
    for h in hosts:
        c.store.apply({"kind": "map.upsert_host", **h}, actor="coordinator")


def _allowed(tmp_path, *hosts: str, mode: str = "ctf", **scope):
    """A coordinator of an engagement on 10.0.0.5 whose operator allowed `hosts`, and its engagement's directory."""
    d = amend_engagement(lab(tmp_path, mode=mode), scope=lambda was: {**was, **scope})
    c = coordinator(d, idle_runtime())
    SD.seed(c)
    for h in hosts:
        c.store.apply({"kind": "scope.rule", "host": h, "action": "allow"}, actor="operator")
    return c, d


@pytest.mark.parametrize("hosts", [({"host": SECOND}, HOLDS), (HOLDS, {"host": SECOND})], ids=["second-first", "holder-first"])
def test_a_host_and_its_second_address_mapped_in_one_pass_are_one_target(tmp_path, hosts):
    """In a self-scoping mode, whichever was recorded first. The journal says it once, on whose word and how to undo it."""
    c, d = _allowed(tmp_path, FIRST, SECOND)
    _recorded(c, *hosts)
    for _ in range(2):
        _pass(c)
        _recorded(c, {"host": SECOND, "ports": ["22/tcp:ssh"]})
    assert _rows(d) == {"10.0.0.5", FIRST} and not open_gates(d, "new-host")
    assert [e["text"] for e in journal_of(d, "target") if SECOND in e["text"]] == [
        (f"{SECOND} is an address of {FIRST} (recorded by coordinator): no target of its own; the operator can make it "
         f"one (`magi scope promote {SECOND}`)")]
    scope_promoted(c.store, c.eng, SECOND)
    _pass(c)
    assert _rows(d) == {"10.0.0.5", FIRST, SECOND} and c.store.verify()
    c.close()


def test_the_second_address_of_a_target_is_not_asked_about_and_is_the_first_hosts_that_listed_it(tmp_path):
    """Outside a self-scoping mode. `other` stands first on the map and lists the address second."""
    other, unknown = "172.16.7.9", "172.16.6.11"
    c, d = _allowed(tmp_path, SECOND, other, unknown, mode="supervised")
    _recorded(c, {"host": other}, {"host": "10.0.0.5", "addresses": [SECOND]}, {"host": other, "addresses": [SECOND]},
              {"host": SECOND}, {"host": unknown})
    _pass(c)
    assert {g["host"] for g in open_gates(d, "new-host")} == {other, unknown}
    c.store.apply({"kind": "coverage.seed", "items": [other]}, actor="coordinator")
    assert T.address_owners(c.store.state, c.store.map)[SECOND] == "10.0.0.5"
    c.close()


@pytest.mark.parametrize("mode", ["ctf", "supervised"])
@pytest.mark.parametrize("holder", ["out of scope", "login-only", "set aside"])
def test_an_address_whose_holder_can_have_no_row_is_placed_by_itself(tmp_path, mode, holder):
    ranged = "172.16.5.0/24"
    hosts = [{"kind": "host", "value": "10.0.0.5"}]
    scope = {"out of scope": {}, "login-only": {"login_only": [FIRST]},
             "set aside": {"in": [*hosts, {"kind": "cidr", "value": ranged}]}}[holder]
    c, d = _allowed(tmp_path, SECOND, mode=mode, **scope)
    if holder == "set aside":
        c.store.apply(LC.by_operator(LC.defer_event(ranged, "not now")), actor="operator")
    _recorded(c, HOLDS, {"host": SECOND})
    _pass(c)
    assert FIRST not in _rows(d) and (SECOND in _rows(d)) is (mode == "ctf")
    assert [g["host"] for g in open_gates(d, "new-host")] == ([] if mode == "ctf" else [SECOND])
    c.close()


@pytest.mark.parametrize("by", ["policy", "operator"])
def test_the_policys_approval_makes_no_target_of_a_hosts_second_address_and_the_operators_does(tmp_path, by):
    """A worker reports the address, which joins the scope either way. The session is told whose address it is."""
    c, d = _allowed(tmp_path, mode="ctf" if by == "policy" else "supervised")
    _recorded(c, {"host": "10.0.0.5", "addresses": [SECOND]})
    c.store.apply({"kind": "gate.open", "scope_item": "10.0.0.5", "gate_kind": "new-host", "next_step": "found it", "host": SECOND,
                   "facts": {GA.TAKEN: "a record of 10.0.0.5 names it"}}, actor="coordinator")
    if by == "operator":
        decide(d, "10.0.0.5", "approved")
    asyncio.run(drive_ticks(c, 2))
    [told] = c.store.log.events(kinds=("gate.decide",))
    assert SECOND in scope_values(d) and (SECOND in _rows(d)) is (by == "operator")
    assert (f"{SECOND} is an address of 10.0.0.5 (recorded by coordinator): no target of its own. Record what you saw "
            "there with record_map" in told["outcome"]) is (by == "policy")
    c.close()


@pytest.mark.parametrize("entry", [("url", f"http://{FIRST}:8080/"), ("host", "app.box.test")], ids=["a URL", "a name with a map host of its own"])
def test_a_lead_of_a_range_on_an_address_of_a_target_written_otherwise_gets_its_row_below_that_target(tmp_path, entry):
    """The address is no target of its own, so the lead is worked with the host that holds it."""
    net, target = "172.16.6.0/24", entry[1]
    c = coordinator(scoped(tmp_path, [("cidr", net), entry], mode="ctf"), idle_runtime())
    SD.seed(c)
    _recorded(c, {"host": FIRST if entry[0] == "url" else target, "addresses": [SECOND]}, {"host": SECOND})
    _pass(c)
    assert SECOND not in {r["scope_item"] for r in c.store.state["coverage"]}
    c.store.apply({"kind": "lead.add", "scope_item": net, "host": SECOND, "topic": "login", "claim": "its login takes a quote",
                   "saw": "a 500 on a quote"}, actor="operator")
    SD.lead_rows(c)
    assert [r["scope_item"] for r in c.store.state["coverage"] if r.get("track")] == [f"{target}#f-001"] and c.store.verify()
    c.close()
