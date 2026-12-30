"""Promotion of a cluster of the inventory list (ADR-0032): by its key, what the promoted row's brief says of why and
of its siblings, and the planner's `promote` ask. Real ledger, registry and gate pass; a scripted backend, no
Docker."""

import pytest
from fixtures.assistant import ScriptedRt, called
from fixtures.commands import operator_ctx
from fixtures.coordinator import SI, open_gates
from fixtures.engyaml import amend_engagement, scoped
from fixtures.frozen import frozen_cfg
from fixtures.ledger_seed import (
    on_a_line,
    promoted,
    rows_of,
    scope_promoted,
    seed,
)
from fixtures.planner_session import _direct, _turn
from fixtures.runtime import fake_hub  # noqa: F401  (autouse: an in-memory hub serves the tools)
from typer.testing import CliRunner

from magi.cli.main import app
from magi.commands import REGISTRY
from magi.engagement.loader import sync_ledger, validate_engagement
from magi.ingest import web as W
from magi.state import rank as RK
from magi.state.refusal import Refused
from magi.state.views import viewed

SCOPE = [("host", SI), ("domain", "acme.test")]
FLEET = ("a.acme.test", "b.acme.test", "c.acme.test", "d.acme.test")      # one application seen four times
ODD = "odd.acme.test"                                                      # another, alone
REASON = "a fleet of one login page"


def _reply(url: str, title: str) -> tuple[str, str]:
    """The `httpx` fact of `url`, as its parser encodes it."""
    return W.what_text(url), f"status 200, length 10, title {W.value_text(title)}, server nginx"


def _map(s, *, odd_title: str = "Wiki") -> None:
    """FLEET hosts answering alike on 443 and ODD answering otherwise, as a census leaves them."""
    for host, title in [*((h, "Login") for h in FLEET), (ODD, odd_title)]:
        what, value = _reply(f"https://{host}/", title)
        s.apply({"kind": "map.upsert_host", "host": host, "ports": ["443/tcp:https:nginx"],
                 "run": "ext-web", "facts": [{"what": what, "value": value, "method": "httpx"}]})


def _ledger(tmp_path, mode: str = "auto", type_: str = "client", **sections):
    """(engagement dir scoping SCOPE, its open ledger): row SI seeded, the map holding FLEET and ODD."""
    d = amend_engagement(scoped(tmp_path, SCOPE, mode=mode, type_=type_), **sections)
    store = seed(d, SI)
    _map(store)
    return d, store


def _fleet_cluster(store):
    """The cluster of FLEET, as the list holds it."""
    [found] = [c for c in store.ranking().clusters if set(FLEET) <= set(c.members)]
    return found


def _magi(d, *words: str):
    return CliRunner().invoke(app, [*words, "--dir", str(d)])


def test_a_cluster_key_promotes_its_first_host_as_one_target_and_the_scope_still_decides(tmp_path):
    """The row is the first host's and the siblings become no targets. `scope promote` takes a host by name, never a
    cluster key."""
    d, store = _ledger(tmp_path, scope=lambda s: s | {"out": [{"kind": "host", "value": ODD}]})
    store.apply({"kind": "map.upsert_host", "host": FLEET[2], "run": "int-smb",
                 "facts": [{"what": "smbv1", "value": "enabled", "method": "nxc"}]})
    cluster = _fleet_cluster(store)
    assert cluster.members == (FLEET[2], FLEET[0], FLEET[1], FLEET[3])      # the one that shows a sign, then by name
    by_name = _magi(d, "scope", "promote", cluster.key)
    assert by_name.exit_code == 2 and "inventory promote" in by_name.output and list(rows_of(d)) == [SI]
    out = _magi(d, "inventory", "promote", cluster.key, "the fleet")
    assert out.exit_code == 0, out.output
    assert list(rows_of(d)) == [SI, FLEET[2]] and rows_of(d)[FLEET[2]]["origin"] == "inventory"
    assert _magi(d, "inventory", "promote", cluster.key).exit_code == 2             # its first host is a row now
    assert [w.first.host for w in RK.waiting(store)] == [ODD]                       # nor does the cluster await one
    offered, said = REGISTRY["inventory-promote"].available(operator_ctx(d, store))
    assert offered and on_a_line(said, "1 host(s) or cluster(s)", "3 more host(s)")                 # its siblings
    assert _magi(d, "inventory", "promote", "ext:000000000000").exit_code == 2     # no cluster goes by it
    odd = next(c for c in store.ranking().clusters if c.members == (ODD,))
    refused = _magi(d, "inventory", "promote", odd.key)
    assert refused.exit_code == 2 and "scope" in refused.output.lower() and list(rows_of(d)) == [SI, FLEET[2]]
    assert _magi(d, "inventory", "promote", FLEET[1]).exit_code == 0


def test_the_command_promotes_a_host_the_census_mapped_that_no_inventory_entry_holds(tmp_path):
    """A host of the list that holds no inventory entry (a census found it) is promoted by its name; once a row
    goes by it, naming it again is refused."""
    d, store = _ledger(tmp_path)
    assert store.inventory.by_host(FLEET[1]) == [] and store.ranking().get(FLEET[1]) is not None
    out = _magi(d, "inventory", "promote", FLEET[1])
    assert out.exit_code == 0, out.output
    assert list(rows_of(d)) == [SI, FLEET[1]]
    again = _magi(d, "inventory", "promote", FLEET[1])
    assert again.exit_code == 2 and "awaits a promotion" in again.output


def test_the_handler_of_a_clusters_first_host_is_briefed_on_its_siblings_and_the_rule_to_confirm_on_them(tmp_path):
    """A sibling promoted since is a row and listed no more."""
    d, store = _ledger(tmp_path)
    eng = validate_engagement(d, frozen_cfg())[0]
    [key] = [c.key for c in store.ranking().clusters if set(FLEET) <= set(c.members)]
    promoted(store, eng, FLEET[0])
    brief = viewed(store, "spawn-brief", FLEET[0])
    assert on_a_line(brief, f"cluster {key}", "4 hosts")
    assert on_a_line(brief, "siblings", *FLEET[1:]) and FLEET[0] not in next(ln for ln in brief.splitlines() if "siblings of" in ln).split(":", 1)[1]
    rule = next(ln for ln in brief.splitlines() if "siblings rule" in ln)
    assert on_a_line(rule, "same deterministic, non-destructive check", "its `affected` is ",
                     "its `hosts` names each confirmed sibling", "Record no finding for a sibling") and "instance" not in rule
    scope_promoted(store, eng, FLEET[1])
    assert FLEET[1] not in next(ln for ln in viewed(store, "spawn-brief", FLEET[0]).splitlines() if "siblings of" in ln)
    for host in FLEET[2:]:
        scope_promoted(store, eng, host)
    assert "siblings" not in viewed(store, "spawn-brief", FLEET[0])
    scope_promoted(store, eng, ODD)
    assert "siblings" not in viewed(store, "spawn-brief", ODD)


def test_a_member_that_is_not_the_first_host_lists_the_others_and_names_the_first(tmp_path):
    d, store = _ledger(tmp_path)
    scope_promoted(store, validate_engagement(d, frozen_cfg())[0], FLEET[2])
    brief = viewed(store, "spawn-brief", FLEET[2])
    assert on_a_line(brief, "its first host is", FLEET[0]) and on_a_line(brief, "siblings of", FLEET[0], FLEET[1], FLEET[3])


def _why(store, host: str) -> str | None:
    """The line of row `host`'s spawn brief that says why it was promoted, None when it has none."""
    return next((ln for ln in viewed(store, "spawn-brief", host).splitlines() if ln.startswith("what the scans saw of")), None)


def test_a_promoted_hosts_brief_says_why_it_stands_where_it_does_whatever_its_cluster_holds(tmp_path):
    """The line says what the scans saw, never what a session recorded; a row of another origin has none."""
    d, store = _ledger(tmp_path, scope=lambda s: s | {"in": [*s["in"], {"kind": "host", "value": "named.acme.test"}]})
    eng = validate_engagement(d, frozen_cfg())[0]
    alone, silent, named = "sso.acme.test", "silent.acme.test", "named.acme.test"
    for host, title in ((alone, "Sign in"), (named, "Orders")):
        what, value = _reply(f"https://{host}:8443/", title)
        store.apply({"kind": "map.upsert_host", "host": host, "ports": ["8443/tcp:https:Jenkins:2.4", "6379/tcp:redis"],
                     "run": "ext-ports", "facts": [{"what": what, "value": value, "method": "httpx"}]})
    store.apply({"kind": "map.upsert_host", "host": silent, "ports": ["6379/tcp:redis"]})
    promoted(store, eng, alone, FLEET[0], silent)
    told = {h.host: h.told for h in store.ranking().hosts}
    line = _why(store, alone) or ""
    assert line.endswith(f": {told[alone]}")
    assert "siblings" not in viewed(store, "spawn-brief", alone)
    fleet = viewed(store, "spawn-brief", FLEET[0])
    assert (_why(store, FLEET[0]) or "").endswith(told[FLEET[0]]) and on_a_line(fleet, "siblings of", *FLEET[1:])
    assert (_why(store, silent) or "").endswith(told[silent])
    assert store.log.events(kinds=("facet.open",)) == []
    scope_promoted(store, eng, named)
    assert _why(store, named) is None


@pytest.mark.parametrize("admission", ["map", "inventory"])
def test_a_finding_names_a_host_the_scope_names_as_a_sibling_only_where_naming_it_makes_no_target(tmp_path, admission):
    """By the map a `/32` entry's host is a target of its own, no sibling of another row's finding; by the inventory
    it is a sibling like any address until it is promoted."""
    d = amend_engagement(scoped(tmp_path, [("cidr", "10.0.0.0/24"), ("cidr", "10.0.0.7/32")], type_="client"),
                         admission=admission)
    store = seed(d, SI)
    sync_ledger(d, store, cfg=frozen_cfg())
    for host in ("10.0.0.7", "10.0.0.8"):
        store.apply({"kind": "map.upsert_host", "host": host})
    found = {"kind": "finding.add", "title": "SMB signing is not required", "severity": "medium", "scope_item": SI,
             "draft": f"findings/{SI}-smb.md", "artifact": f"findings/{SI}-smb.md"}
    if admission == "map":
        with pytest.raises(Refused, match="10.0.0.7 is a target of its own"):
            store.apply({**found, "hosts": ["10.0.0.7", "10.0.0.8"]})
    else:
        store.apply({**found, "hosts": ["10.0.0.7", "10.0.0.8"]})
    assert store.verify()


def test_the_planners_promotion_of_a_cluster_is_one_ask_and_is_refused_for_a_key_that_awaits_none(tmp_path):
    """Under `direct` a cluster key opens one gate. A key no cluster goes by, or whose first host is a target already,
    is refused in the turn."""
    d, store = _ledger(tmp_path)
    key, taken = _fleet_cluster(store).key, next(c.key for c in store.ranking().clusters if c.members == (ODD,))
    scope_promoted(store, validate_engagement(d, frozen_cfg())[0], ODD)
    seen: list[str] = []
    asks = [["ext:ffffffffffff"], [taken], [key]]
    rt = _direct(ScriptedRt({"opus": called(*(("promote", {"assets": a, "reason": REASON}) for a in asks), seen=seen)}),
                 "promote")
    _turn(rt, d, store)
    assert all(said.startswith("REFUSED:") for said in seen[:2])
    [gate] = open_gates(d, "promote")
    assert gate["facts"] == {"assets": [key]}
