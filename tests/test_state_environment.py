"""The environment facts: a business object type's map fact, its state, and how the lenses show it."""
import pytest
from fixtures.ledger_seed import mk, on_a_line, refused, seed

from magi.state import environment as EN
from magi.state import rows as RW
from magi.state.fold.map import fact_row
from magi.state.views import viewed

HOST, REPO, LIVE = "10.0.0.5", "/workspace/app", "https://app.example/demo/"


def _fact(host, *specs, **kw):
    return {"kind": "map.upsert_host", "host": host, "facts": list(specs), **kw}


def _history(*specs):
    """A map host's fact history, oldest first, as the fold records `specs`."""
    return [fact_row(s, None, "medium") for s in specs]


@pytest.mark.parametrize("spec, match", [
    ("object:Invoice Template=named", "one slug"),
    ("object:=named", "one slug"),
    (f"object:{'a' * (EN.TYPE_MAX + 1)}=named", "one slug"),
    ("object:invoice=created by alice", "one of named, created, refused, impossible"),
    ("object:invoice=", "one of named"),
])
def test_an_environment_fact_names_one_slug_and_one_of_four_states_or_is_refused(tmp_path, spec, match):
    s = mk(tmp_path)
    seed(s, HOST)
    refused(s, _fact(HOST, spec), match=match)
    refused(s, {"kind": "map.upsert_component", "component": "src", "facts": [spec]}, match=match)
    assert not RW.hosts(s.map) and not RW.components(s.map)


def test_a_types_state_is_its_newest_result_and_naming_it_again_takes_no_result_back(tmp_path):
    s = mk(tmp_path)
    seed(s, HOST)
    s.apply(_fact(HOST, EN.fact("invoice", EN.NAMED, "the menu"), "object:pack=named", "os=linux"))
    assert EN.types(s.state, s.map, HOST) == {"invoice": EN.NAMED, "pack": EN.NAMED}
    s.apply(_fact(HOST, EN.fact("pack", EN.REFUSED, "POST /packs as alice (editor): 403")))
    s.apply(_fact(HOST, "object:pack=named|seen again", "object:invoice=created|POST /invoices as alice"))
    assert EN.types(s.state, s.map, HOST) == {"invoice": EN.CREATED, "pack": EN.REFUSED}
    assert s.verify()


def test_a_fact_that_does_not_follow_the_convention_is_no_type():
    """It folds as it was recorded: read past, never refused."""
    facts = _history("object:Old Name=created", "object:pack=perhaps", "objects=3", "object:member=impossible",
                     "object:role=named", "object:role=unsettled")
    assert EN.recorded(facts) == {"member": EN.IMPOSSIBLE, "role": EN.NAMED}


def test_a_live_row_reads_the_types_its_source_code_names_and_a_repository_row_has_none():
    st = {"scope": [{"section": "in", "kind": "repo", "value": REPO},
                    {"section": "in", "kind": "url", "value": LIVE, "code": REPO}]}
    mp = {"hosts": [{"host": "app.example", "hostnames": [], "scope_item": LIVE,
                     "facts": _history("object:pack=impossible|no template loads")}],
          "components": [{"path": "src/models", "scope_item": REPO,
                          "facts": _history("object:pack=named|models/pack.py", "object:member=named")}]}
    assert EN.types(st, mp, LIVE) == EN.types(st, mp, f"{LIVE}#authz") == {"pack": EN.IMPOSSIBLE, "member": EN.NAMED}
    assert EN.types(st, mp, REPO) == EN.types(st, mp, f"{REPO}#file-acl") == {}       # code is read, nothing is created
    assert EN.types(st, {"hosts": [], "components": []}, LIVE) == {}


def test_a_type_whose_slug_looks_like_a_secret_never_reaches_the_planner(tmp_path):
    digest = "d41d8cd98f00b204e9800998ecf8427e"                       # a slug by its shape, a 32-hex hash to the detector
    s = mk(tmp_path)
    seed(s, HOST)
    s.apply(_fact(HOST, f"object:{digest}=named", "object:invoice=named"))
    assert EN.types(s.state, s.map, HOST) == {digest: EN.NAMED, "invoice": EN.NAMED}
    chain, summary = viewed(s, "planner-chain"), viewed(s, "seed-summary")
    assert f"  {HOST}: invoice named" in chain and on_a_line(summary, HOST, "invoice named")
    assert digest not in chain and digest not in summary


def test_a_row_whose_map_names_no_type_has_no_environment_lines(tmp_path):
    s = mk(tmp_path)
    seed(s, HOST)
    s.apply(_fact(HOST, "os=linux"))
    assert "environment" not in viewed(s, "planner-chain") and "ENVIRONMENT" not in viewed(s, "spawn-brief", HOST)
    assert "business object types" not in viewed(s, "seed-summary")
