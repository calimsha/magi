"""Fact names (`state/facts.py`): one key per name, registered names with shapes and aliases, parsers and readers
keyed alike."""
from fixtures.ledger_seed import mk
from fixtures.worker import build_worker_mcp, text_caller, worker_ctx

from magi.state import facts as FT
from magi.state import rows as RW


def test_the_parsers_and_a_scouts_spellings_are_one_fact_the_list_of_hosts_reads(tmp_path):
    s = mk(tmp_path)
    s.apply({"kind": "map.upsert_host", "host": "h1", "run": "int-smb", "facts": ["smb signing=not required|nxc"]},
            actor="coordinator")
    s.apply({"kind": "map.upsert_host", "host": "h1", "facts": ["SMB_Signing=not required|scout"]},
            actor="coordinator")
    s.apply({"kind": "map.upsert_host", "host": "h1", "facts": ["os-build=19045.2965|reported"]}, actor="coordinator")
    host = RW.hosts(s.map)[0]
    assert [f["what"] for f in host["facts"]] == [FT.key("smb-signing"), FT.key("smb-signing"), "os-build"]
    ranked = s.ranking().get("h1")
    assert ranked is not None and [x.id for x in ranked.signals] == ["signing"]
    assert s.verify()


def test_a_registered_fact_name_is_admitted_only_in_its_shape_and_foothold_names_one_check_and_account(tmp_path):
    ctx = worker_ctx(tmp_path, "handler")
    call = text_caller(build_worker_mcp(ctx))
    assert "REFUSED" not in call("record_map", hosts=[{"host": "h1", "facts": ["os-build=19045.2965|reported"]}])
    why = call("record_map", hosts=[{"host": "h1", "facts": ["os-build=latest"]}])
    assert why.startswith("REFUSED") and "dotted number" in why
    why = call("record_map", hosts=[{"host": "h1", "facts": ["smb-signing=maybe"]}])
    assert why.startswith("REFUSED") and "required" in why
    why = call("record_map", hosts=[{"host": "h1", "facts": ["domain="]}])
    assert why.startswith("REFUSED") and "non-empty text" in why
    assert "REFUSED" not in call("record_map", hosts=[{"host": "h1", "facts": ["foothold.privileges=bob|checked"]}])
    why = call("record_map", hosts=[{"host": "h1", "facts": ["foothold.nope=bob|checked"]}])
    assert why.startswith("REFUSED") and "privileges" in why
    why = call("record_map", hosts=[{"host": "h1", "facts": ["foothold.privileges=a@b@c|checked"]}])
    assert why.startswith("REFUSED") and "account" in why
    why = call("record_map", hosts=[{"host": "h1", "facts": ["foothold.privileges=bob"]}])
    assert why.startswith("REFUSED") and "after `|`" in why
    assert [f["what"] for f in RW.hosts(ctx.store.map)[0]["facts"]] == ["os-build", "foothold.privileges"]
