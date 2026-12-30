"""The inventory: the `inventory.upsert` fold and its admission, the reader every layer shares (`state/inventory.py`:
the entries not promoted), the `record_inventory` tool and the status lens's counts."""
import json

import pytest
from fixtures.engyaml import engagement_model
from fixtures.ledger_seed import mk, on_a_line, refused, seed
from fixtures.worker import caller, helper_ctx, mcp_over, refused_text, tool_text, worker_ctx
from typer.testing import CliRunner

from magi.cli.main import app
from magi.cli.state_cmd import export
from magi.exec.scope import ScopeCheck
from magi.state import Refused
from magi.state import rank as RK
from magi.state import rows as RW
from magi.state.models import INVENTORY_ENTRIES_MAX
from magi.state.views import viewed

FOUND = RK.table().bands[RK.FOUND].says              # the band of a host no scope entry names and no scan recorded anything on
OWNED = {"cls": "owned", "evidence": "the registrant is Acme Ltd"}


def upsert(asset: str, **fields) -> dict:
    return {"kind": "inventory.upsert", "asset": asset, **fields}


def assets(s) -> list[str]:
    return [e["asset"] for e in s.inventory.entries()]


def test_an_asset_recorded_again_merges_into_the_one_entry_its_key_names(tmp_path):
    """Lists grow and every other field is the newest record's that names it; `learned` keeps each class, liveness and
    bucket the entry held, and a class given alone rests on the evidence held."""
    s = mk(tmp_path)
    s.apply(upsert("WWW.Acme.Test.", sources=["ct"], resolves_to=["Edge.CDN.Test.", "::FFFF:198.51.100.7"],
                   mx=["MX1.Acme.Test."]))
    s.apply(upsert("www.acme.test", sources=["dnsx", "ct"], resolves_to=["198.51.100.7", "198.51.100.8"],
                   mx=["mx1.acme.test", "aspmx.l.google.test"], provider="ExampleCDN", **OWNED))
    s.apply(upsert(" www.acme.test ", live=True, services=["web"], cls="in", scope_item="*.acme.test"))
    s.apply(upsert("::FFFF:198.51.100.7", sources=["naabu"], confidence="high"))
    s.apply(upsert("HTTPS://App.Acme.Test:8443/", services=["devops"]))
    s.apply(upsert("https://app.acme.test:8443", services=["web"], live=False))
    address, url, name = ({k: v for k, v in e.items() if k != "last_updated"} for e in s.inventory.entries())
    assert name == {"asset": "www.acme.test", "kind": "name", "sources": ["ct", "dnsx"],
                    "resolves_to": ["198.51.100.7", "198.51.100.8", "edge.cdn.test"],
                    "mx": ["aspmx.l.google.test", "mx1.acme.test"], "provider": "ExampleCDN",
                    "cls": "in", "evidence": OWNED["evidence"], "live": True, "services": ["web"],
                    "learned": ["cls=in", "cls=owned", "live=true"], "scope_item": "*.acme.test",
                    "confidence": "medium"}
    assert address == {"asset": "198.51.100.7", "kind": "address", "sources": ["naabu"], "resolves_to": [], "mx": [],
                       "cls": "unknown", "evidence": "", "services": [], "learned": [], "confidence": "high"}
    assert url == {"asset": "https://app.acme.test:8443", "kind": "url", "sources": [], "resolves_to": [], "mx": [],
                   "cls": "unknown", "evidence": "", "live": False, "services": ["devops", "web"],
                   "learned": ["live=false"], "confidence": "medium"}
    refused(s, upsert("bare.acme.test", cls="owned"))                    # a class with no evidence given or held
    assert s.inventory.count() == 3 and s.verify()
    s.close()
    assert CliRunner().invoke(app, ["state", "verify", "-d", str(tmp_path)]).exit_code == 0


@pytest.mark.parametrize("fields", [
    {"asset": "*.acme.test"}, {"asset": "www.acme.test:8443"}, {"asset": "10.0.0.0/24"}, {"asset": "www acme.test"},
    {"asset": "https://www.acme.test/?id=1"}, {"asset": "https://www.acme.test/#top"}, {"asset": "https:///path"},
    {"asset": "www.acme.test", "resolves_to": ["198.51.100.7", "edge.cdn.test:443"]},
    {"asset": "acme.test", "mx": ["mx1.acme.test", "198.51.100.7"]}, {"asset": "acme.test", "mx": ["*.acme.test"]}])
def test_what_is_no_asset_is_refused_and_nothing_is_recorded(tmp_path, fields):
    s = mk(tmp_path)
    refused(s, {"kind": "inventory.upsert", **fields})
    assert assets(s) == []


def test_a_url_with_a_password_is_refused_without_repeating_it(tmp_path):
    s = mk(tmp_path)
    with pytest.raises(Refused) as r:
        s.apply(upsert("https://admin:hunter2-of-the-vault@www.acme.test/"))
    assert "hunter2" not in str(r.value) and assets(s) == []


@pytest.mark.parametrize("asset", ["127.0.0.1", "0.0.0.0", "169.254.169.254", "::1", "::ffff:127.0.0.1", "224.0.0.251",
                                   "http://[fe80::1]/admin", "https://127.0.0.1:8443/"])
def test_no_inventory_entry_names_a_special_address(tmp_path, asset):
    """A loopback, unspecified, link-local, multicast or reserved address is never a target, so no inventory entry
    names one, as an address or as the host of a URL; a private or public address is recorded."""
    s = mk(tmp_path)
    refused(s, upsert(asset))
    s.apply(upsert("10.0.0.5"))
    s.apply(upsert("http://[2001:db8::1]/admin"))
    assert assets(s) == ["10.0.0.5", "http://[2001:db8::1]/admin"]


@pytest.mark.parametrize("type_", ["client", "lab"])
def test_an_inventory_entry_holds_no_credential_value_on_any_type(tmp_path, type_):
    """An `evidence` or a URL path that reads as a secret is refused; a hostname or CNAME target that reads as a hash
    or token is an identifier and is recorded."""
    s = mk(tmp_path, type_=type_, mode="supervised")
    key = "AKIA" + "Q7" * 8
    refused(s, upsert("www.acme.test", evidence=f"the bucket policy names {key}"))
    refused(s, upsert("https://www.acme.test/reset/Zm9vYmFyYmF6cXV4MTIzNDU2Nzg5MA"))
    assert assets(s) == []
    tenant, balancer = "0123456789abcdef0123456789abcdef.acme.test", "k8s-ingressn-3f2a9c7b1d-8e4f6a2b9c1d7e3f.elb.test"
    s.apply(upsert(tenant, resolves_to=[balancer], evidence="a CNAME under the scoped domain"))
    assert [(e["asset"], e["resolves_to"]) for e in s.inventory.entries()] == [(tenant, [balancer])]


@pytest.mark.parametrize("type_", ["client", "lab"])
def test_an_entrys_mx_host_whose_label_reads_as_a_token_is_recorded_on_any_type(tmp_path, type_):
    """An entry's MX host is an identifier, as a hostname and a CNAME target are: one whose label reads as a hash or a
    token is recorded on a secret-gated engagement and on a lab alike."""
    s = mk(tmp_path, type_=type_, mode="supervised")
    mail = "0123456789abcdef0123456789abcdef.mail.protection.test"
    s.apply(upsert("acme.test", mx=[mail]))
    assert {e["asset"]: e["mx"] for e in s.inventory.entries()}["acme.test"] == [mail]


def scout(tmp_path, **scope):
    """A scout session's context on the row `*.acme.test` of a client engagement, its scope check over `scope`."""
    ctx = helper_ctx(tmp_path, "scout", "*.acme.test", type_="client", mode="supervised")
    eng = engagement_model("client", "c", scope={"in": [{"kind": "domain", "value": "*.acme.test"}], **scope})
    ctx.scope = ScopeCheck.from_engagement(eng, rules=ctx.store)
    return ctx


def test_record_inventory_refuses_a_login_only_host_and_records_the_other_entries(tmp_path):
    """A login-only host is named in any spelling, under its `*.suffix`, by address or in a URL; a call naming only
    such hosts is a refusal."""
    ctx = scout(tmp_path, login_only=["sso.idp.test", "*.idp2.test", "203.0.113.20"])
    call = caller(mcp_over(ctx))
    text = tool_text(call("record_inventory", entries=[
        {"asset": "SSO.IdP.Test."}, {"asset": "www.acme.test", "sources": ["ct"]}, {"asset": "login.idp2.test"},
        {"asset": "::ffff:203.0.113.20"}, {"asset": "https://sso.idp.test/adfs/ls"}, {"asset": "127.0.0.1"},
        {"asset": "idp.acme.test"}]))
    assert assets(ctx.store) == ["idp.acme.test", "www.acme.test"]
    assert [n for n in range(1, 8) if f"entry {n}:" in text] == [1, 3, 4, 5, 6]
    refused_text(call("record_inventory", entries=[{"asset": "sso.idp.test"}, {"asset": "https://x.idp2.test"}]))
    assert assets(ctx.store) == ["idp.acme.test", "www.acme.test"]


def test_record_inventory_takes_two_hundred_entries_a_call_for_the_sessions_row(tmp_path):
    ctx = helper_ctx(tmp_path, "scout", "*.acme.test")
    call = caller(mcp_over(ctx))
    entries = [{"asset": f"h{n}.acme.test", "sources": ["ct"]} for n in range(INVENTORY_ENTRIES_MAX + 1)]
    refused_text(call("record_inventory", entries=entries))
    assert assets(ctx.store) == []
    assert not tool_text(call("record_inventory", entries=entries[:-1])).startswith("REFUSED")
    rows = ctx.store.inventory.entries()
    assert len(rows) == INVENTORY_ENTRIES_MAX and {r["scope_item"] for r in rows} == {"*.acme.test"}


def test_a_handler_records_any_asset_stamped_with_its_own_row(tmp_path):
    ctx = worker_ctx(tmp_path, "handler")
    text = tool_text(caller(mcp_over(ctx))("record_inventory", entries=[{"asset": "h1"}, {"asset": "h2.acme.test"}]))
    assert not text.startswith("REFUSED")
    rows = ctx.store.inventory.entries()
    assert [r["asset"] for r in rows] == ["h1", "h2.acme.test"] and {r["scope_item"] for r in rows} == {"h1"}


def test_an_entry_is_promoted_once_a_row_goes_by_its_host_and_the_brief_counts_the_rest_by_band_and_bucket(tmp_path):
    """The count per band ignores the class, liveness, bucket and services an entry states; the count per bucket takes
    every entry."""
    s = mk(tmp_path)
    seed(s, "app.acme.test", "198.51.100.9")
    ours, first = {"live": True, "cls": "in", "evidence": "under the scoped domain"}, {"bucket": "unmanaged"}
    for asset, fields in {
            "www.acme.test": {**ours, "services": ["web"], "bucket": "managed"},
            "vpn.acme.test": {**ours, "services": ["web", "vpn"]},
            "shadow.acme.test": {"live": True, **OWNED, **first, "services": ["web"]},
            "https://shop.acme.test/cart": {**ours, "services": ["devops"]},
            "mail.acme.test": {**ours, "services": ["mail"]},
            "edge.cdn.test": {**ours, **first, "cls": "third-party", "services": ["mgmt"]},
            "guess.acme.test": {"live": True, **first, "services": ["mgmt"]},
            "old.acme.test": {**ours, **first, "live": None, "services": ["mgmt"]},
            "down.acme.test": {**ours, "live": False, "services": ["web"]},
            "app.acme.test": {**ours, **first},
            "https://app.acme.test/admin": {**ours, **first},
            "198.51.100.9": {**ours, **first}}.items():
        s.apply(upsert(asset, **fields))
    named = RW.own_names(s.state)
    assert s.inventory.tally(named).awaiting == 9
    brief = viewed(s, "planner-brief")
    assert on_a_line(brief, "INVENTORY 12", "promoted=3") and on_a_line(brief, "await a promotion", f"9 [{FOUND}]")
    assert on_a_line(brief, " managed=1", "unpatched=0", "unmanaged=7", "stale=0", "unset=4")


def test_the_snapshot_holds_no_inventory_while_its_export_and_a_replay_hold_every_entry(tmp_path):
    """The inventory grows with what a run finds, so no state read copies it: a write loads the entry it names, and
    the export, a rebuild and the replay `verify` compares read the whole table."""
    s = mk(tmp_path)
    s.apply_many([upsert(f"h{n}.acme.test", sources=["dnsx"]) for n in range(3)])
    s.apply(upsert("h1.acme.test", sources=["ct"]))
    assert "inventory" not in s.state and s.inventory.count() == 3 and s.verify()
    assert s.inventory.get_many(["h1.acme.test"])["h1.acme.test"]["sources"] == ["ct", "dnsx"]
    state_json, _map_json = export(s)
    assert [e["asset"] for e in json.loads(state_json.read_text())["inventory"]] == [
        "h0.acme.test", "h1.acme.test", "h2.acme.test"]
    s.rebuild()
    assert "inventory" not in s.state and assets(s) == ["h0.acme.test", "h1.acme.test", "h2.acme.test"]
    s.close()
