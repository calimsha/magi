"""The projections `host_place` and `cves` (`state/fold/map.py`, ADR-0034): what a placement pass reads of the map,
whole or around some hosts, equals what the whole map's rows give; and which worker's session recorded a CVE on a
host."""
import random
from collections.abc import Iterable, Mapping

import pytest
from fixtures.ledger_random import pooled_host
from fixtures.ledger_seed import as_worker, cve_fact, helper_session, mk, seed
from fixtures.projections import holds

from magi.state import EventStore
from magi.state import placement as PL
from magi.state import rows as RW
from magi.state.fold.map import CVES


def _joined(whole: Mapping, seeds: Iterable[str]) -> PL.Placement:
    """The placement of the hosts joined to map hosts `seeds` through the values they mention (key, names, own
    addresses), computed over the whole map: the reference for `placement_around`."""
    placing = RW.placement(whole)
    mentions = {h["host"]: {*RW.called(h), *placing.own.get(h["host"], ())} for h in placing.hosts}
    parent: dict[str, str] = {}

    def root(value: str) -> str:
        parent.setdefault(value, value)
        while parent[value] != value:
            parent[value] = parent[parent[value]]
            value = parent[value]
        return value
    for values in mentions.values():
        first, *rest = values
        for value in rest:
            parent[root(value)] = root(first)
    joined = {root(v) for k in seeds for v in mentions.get(k, ())}
    kept = {k for k, values in mentions.items() if any(root(v) in joined for v in values)}
    mentioned = set().union(*(mentions[k] for k in kept))
    return PL.placement([h for h in placing.hosts if h["host"] in kept],
                        {k: own for k, own in placing.own.items() if k in kept}, placing.routes & mentioned)


def _component_as_defined(s: EventStore, rnd: random.Random) -> None:
    """For random sets of map hosts, the component the store serves equals `_joined`'s, and a limit under its size
    refuses it."""
    with s.borrowed() as (_, mp):
        whole = RW.materialised(mp)
        keys = [h["host"] for h in RW.hosts(whole)]
        for _ in range(4):
            seeds = [*rnd.sample(keys, min(len(keys), rnd.randrange(1, 4))), "10.0.9.250"]
            got = RW.placement_around(mp, seeds)
            assert got is not None and got == _joined(whole, seeds) == RW.placement_around(whole, seeds)
            if got.hosts:
                assert RW.placement_around(mp, seeds, limit=len(got.hosts)) == got
                assert RW.placement_around(mp, seeds, limit=len(got.hosts) - 1) is None
                assert RW.placement_around(whole, seeds, limit=len(got.hosts) - 1) is None


_ADDRESSES = [f"10.30.{i // 20}.{i % 20 + 1}" for i in range(80)]      # wide pools: most hosts join none or a few
_NAMES = [f"n{i}.lab.test" for i in range(60)]


@pytest.mark.parametrize("seed_", (1, 2, 3))
def test_a_component_the_store_serves_is_the_hosts_joined_by_what_they_mention_on_a_map_of_small_ones(tmp_path, seed_):
    """On a map whose hosts mostly join few others, after each record the component of random hosts is what the
    whole map's rows give, and the components a run meets are of several sizes, a host alone among them."""
    s = mk(tmp_path)
    rnd = random.Random(seed_)
    sizes: set[int] = set()
    for _ in range(90):
        s.apply(pooled_host(rnd, _ADDRESSES, _NAMES), actor="coordinator")
        _component_as_defined(s, rnd)
        with s.borrowed() as (_, mp):
            sizes |= {len(c.hosts) for k in rnd.sample(_ADDRESSES, 3) if (c := RW.placement_around(mp, [k])) is not None}
    assert {1, 2} <= sizes and max(sizes) > 2
    s.close()


def test_the_hosts_a_pass_decides_for_are_the_seeds_and_the_hosts_their_own_addresses_relate_them_to(tmp_path):
    """A host of the component joined to a seed by a name alone is not decided for; it only answers a lookup."""
    s = mk(tmp_path)
    for ev in ({"kind": "map.upsert_host", "host": "10.0.5.1", "hostnames": ["a.corp.test"]},
               {"kind": "map.upsert_host", "host": "a.corp.test", "facts": ["interface eth1=10.0.5.2/24|ip a"]},
               {"kind": "map.upsert_host", "host": "10.0.5.2", "hostnames": ["b.corp.test"]},
               {"kind": "map.upsert_host", "host": "10.0.5.7", "hostnames": ["a.corp.test"]}):
        s.apply(ev, actor="coordinator")
    found = RW.placement_around(s.map, ["10.0.5.1"])
    assert found is not None and {h["host"] for h in found.hosts} == {"10.0.5.1", "a.corp.test", "10.0.5.2", "10.0.5.7"}
    assert PL.examined(found, ["10.0.5.1"]) == {"10.0.5.1"}
    assert PL.examined(found, ["a.corp.test"]) == {"a.corp.test", "10.0.5.2"}
    assert PL.examined(found, ["10.0.5.2"]) == {"10.0.5.2", "a.corp.test"}
    assert PL.examined(found, ["10.0.5.1", "10.0.5.7", "no.such.host"]) == {"10.0.5.1", "10.0.5.7"}
    s.close()


def test_a_cve_is_kept_with_the_session_that_recorded_it_on_a_host_and_no_other_record_of_one_is(tmp_path):
    """The coordinator's record of a CVE and one about a component belong to no session, and a rebuild keeps the
    rest."""
    s = mk(tmp_path)
    seed(s, "10.0.5.1")
    for n in (1, 2):
        helper_session(s, "cve", "10.0.5.1", f"cve-{n}")
    first, second, third = "CVE-2026-0001", "CVE-2026-0002", "CVE-2026-0003"
    two = cve_fact("10.0.5.1", first)
    two["facts"] += ["os=linux|banner", *cve_fact("10.0.5.1", second, "none")["facts"]]
    as_worker(s, two, "worker:cve-1")
    as_worker(s, cve_fact("10.0.5.1", first, "weaponized"), "worker:cve-2")
    of_component = {**cve_fact("10.0.5.1", third), "kind": "map.upsert_component", "component": "src/app"}
    del of_component["host"]
    as_worker(s, of_component, "worker:cve-2")
    s.apply(cve_fact("10.0.5.1", third), actor="coordinator")

    def kept() -> dict:
        got = s.projected(CVES).by_session(["cve-1", "cve-2", "cve-9"])
        return {w: [(x["host"], x["what"], x["value"].split("exploit: ")[1]) for x in facts] for w, facts in got.items()}
    said = {"cve-1": [("10.0.5.1", first, "poc"), ("10.0.5.1", second, "none")],
            "cve-2": [("10.0.5.1", first, "weaponized")]}
    assert kept() == said
    holds(s)
    assert s.verify()
    s.rebuild()
    assert kept() == said and s.verify()
    s.close()
