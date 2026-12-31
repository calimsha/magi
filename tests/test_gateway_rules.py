"""The rules a pod's gateway follows (docs/architecture/scope.md, "The gateway's rules"): what `rules.json` opens
against what the scope check admits, the shared addresses, the keeper of the file and the readers of what the
gateway says."""
import json
import os
import random
import re
import time
from typing import get_args

import pytest
import yaml
from fixtures.content import own_content
from fixtures.coordinator import FakeRuntime, coordinator
from fixtures.engyaml import amend_engagement, doc_of, engagement_model, scoped, text_of
from fixtures.frozen import frozen_cfg
from fixtures.gateway_keeper import keeper
from fixtures.gateway_says import judges, refuses, says
from fixtures.pipelines import answered, inventory
from fixtures.web import BrowserClient, signed_in
from typer.testing import CliRunner

from magi.addresses import network
from magi.cli.main import app
from magi.coordinator import startup
from magi.engagement.layout import magi_process
from magi.engagement.loader import EngagementError, engagement_from, load_engagement, load_owner, sync_ledger
from magi.engagement.models import ScopeEntry
from magi.engagement.settings import change_settings
from magi.exec import gateway as G
from magi.exec.scope import ScopeCheck
from magi.mcp.worker import make_exec
from magi.state import EventStore
from magi.state import scanned as SC
from magi.state.fold.control import recorded_settings
from magi.state.modes import Owner

CDN, CLOUD, PLAIN = "status 200, cdn cloudflare", "status 200, cloud hetzner", "status 200, title Shop"


def kept_rules(d, cfg=None) -> dict:
    """The rules, which the gateway's own reader takes: it refuses a file whole for one field it does not know."""
    with EventStore(d, readonly=True) as store:
        r = G.rules(store, cfg or frozen_cfg())
    keeper.read_rules(json.dumps({**r, "time": 0.0}))
    return r


def gated(tmp_path, *entries, type_="client", out=(), pod=None, mode="supervised", **sections):
    """A scoped engagement whose pod has a gateway, its ledger holding what its file says."""
    d = amend_engagement(scoped(tmp_path, entries, type_=type_, out=out, mode=mode), pod={"gateway": "record", **(pod or {})}, **sections)
    with EventStore(d) as store:
        sync_ledger(d, store, cfg=frozen_cfg())
    return d


# ---------------------------------------------------------------- the settings

@pytest.mark.parametrize(("pod", "ok"), [({"gateway": "record"}, True), ({"gateway": "record", "network": "nat"}, True),
                                         ({"network": "host"}, True), ({"gateway": "record", "network": "host"}, False),
                                         ({"gateway": "enforce"}, True), ({"gateway": "enforce", "network": "host"}, False),
                                         ({"gateway": "off"}, True), ({"gateway": False, "network": "host"}, True),
                                         ({"gateway": "none"}, False), ({"gateway_tls": "none"}, False)])
def test_a_gateway_needs_a_network_of_the_pods_own(pod, ok):
    doc = {"slug": "x", "work": "pentest", "owner": "client", "pod": pod}
    if ok:
        assert engagement_from(doc).pod.gateway == (pod.get("gateway") or ("off" if "gateway" in pod else None))     # a bare `off` is YAML's false
    else:
        with pytest.raises(EngagementError, match="pod"):
            engagement_from(doc)


# what each kind of work is given to work on: a web application, an outside surface, an address, code, a name
WORKED = {"bug-bounty": "url https://shop.example.com/", "external-surface": "domain *.example.com", "pentest": "host 10.0.0.5",
          "code-audit": "repo github.com/org/app", "osint": "domain example.com"}


@pytest.mark.security
@pytest.mark.parametrize("surface", ["cli", "web"])
@pytest.mark.parametrize("owner", get_args(Owner))
def test_s6_an_engagement_is_created_behind_an_enforcing_gateway_where_its_owner_asks_and_one_can_stand(tmp_path, owner, surface):
    """S6, KL-7, KL-10: a client's and a program's, on work that contacts a remote target. Where none is written for them the
    answer says why in one line; a lab's and the operator's own hold no such setting and are told nothing."""
    web = signed_in(tmp_path, client=BrowserClient)
    asks = owner in ("client", "program")
    for work, on in (*((w, None) for w in WORKED), ("pentest", "nat"), ("pentest", "host"), ("osint", "host")):
        slug = f"{work}-{on or 'plain'}"
        if surface == "web":
            r = web.post("/api/commands/new", json={"work": work, "owner": owner, "slug": slug, "scope": WORKED[work], "mode": "supervised",
                                                    **({"network": on} if on else {})})
            assert r.status_code == 200, r.text
            said = r.json()["message"]
        else:
            done = CliRunner().invoke(app, ["new", slug, "--work", work, "--owner", owner, "--scope", WORKED[work], "--mode", "supervised",
                                            "--root", str(tmp_path), *(("--network", on) if on else ())])
            assert done.exit_code == 0, done.output
            said = done.output
        d = tmp_path / load_owner(owner).directory / slug
        stands = asks and work not in ("code-audit", "osint") and on != "host"
        assert doc_of(d).get("pod", {}) == {**({"network": on} if on else {}), **({"gateway": "enforce"} if stands else {})}, slug
        assert sum("no gateway stands" in x for x in said.splitlines()) == (asks and not stands), (slug, said)
        with EventStore(d) as store:
            assert recorded_settings(store).get("pod.gateway") == ("enforce" if stands else None)
        if stands:            # a page the client forbids is taken at once
            done = CliRunner().invoke(app, ["set", "roe.forbidden_paths", "shop.example.com/checkout/*", "--dir", str(d)])
            assert done.exit_code == 0, done.output


def test_a_gateway_set_off_stays_off_through_other_changes_and_nothing_asks_for_one(tmp_path, harness_yaml):
    d = amend_engagement(scoped(tmp_path / "clients", [("host", "10.0.0.5")], type_="client"), pod={"gateway": "enforce"})
    for words in (["pod.gateway", "off"], ["roe.rate_limit_rps", "5"], ["pod.network", "host"]):
        done = CliRunner().invoke(app, ["set", *words, "--dir", str(d)])
        assert done.exit_code == 0, done.output
        assert load_engagement(d).pod.gateway == "off"
    G.Keeper(tmp_path, lambda why: pytest.fail(why)).step(0.0)
    assert not (d / "gateway").exists() and not G.follows(d, load_engagement(d).pod)
    with EventStore(d) as store:
        ex = make_exec(store, "exegol-e", gateway=load_engagement(d).pod.gateway)
    assert (ex.gateway, ex.enforce) == (None, "")


def test_a_forbidden_path_is_one_host_and_a_pattern_of_a_path():
    given = ["Shop.example.com/checkout/*", "shop.example.com/checkout/*", "10.0.0.5/"]
    assert engagement_model("client", roe={"forbidden_paths": given}).roe.forbidden_paths == ["shop.example.com/checkout/*", "10.0.0.5/"]
    for bad in ("shop.example.com", "/checkout", "https://shop.example.com/a", "*.example.com/a", "shop.example.com/a?b=1", "a.example.com/x y"):
        with pytest.raises(ValueError, match="forbidden_paths"):
            engagement_model("client", roe={"forbidden_paths": [bad]})


@pytest.mark.parametrize("unopened", ["shop.example.com", "*.example.com", "*.shop.example.com"])
def test_a_host_whose_tls_stays_closed_has_no_forbidden_path(unopened):
    """Nothing would read the path: the file is refused, never kept with a path that nobody holds."""
    with pytest.raises(ValueError, match="nothing would hold those paths"):
        engagement_model("client", roe={"forbidden_paths": ["shop.example.com/checkout/*"]}, pod={"gateway_unopened": [unopened]})


@pytest.mark.security
@pytest.mark.parametrize("gateway", [None, "record"])
def test_s6_a_forbidden_path_starts_no_run_without_a_gateway_that_refuses(tmp_path, gateway):
    """S6: a file naming a forbidden path without a gateway that refuses loads and starts no run, the refusal saying
    what to set; every edit that keeps it so is refused, and none leads back to it once mended."""
    d = amend_engagement(scoped(tmp_path, [("host", "10.0.0.5")], type_="client"), **({"pod": {"gateway": gateway}} if gateway else {}),
                         roe={"forbidden_paths": ["shop.example.com/pay"]})
    was, api = text_of(d), f"/api/e/{'/'.join(d.parts[-2:])}"
    web = signed_in(d.parents[1], client=BrowserClient)

    def magi(*words: str) -> tuple[int, str]:
        said = CliRunner().invoke(app, [*words, "--dir", str(d)])
        return said.exit_code, " ".join(said.output.split())

    def edited(**pod: str) -> int:
        doc = {**doc_of(d), "pod": pod}
        return web.post(f"{api}/edit/engagement", json={"base": text_of(d), "text": yaml.safe_dump(doc)}).status_code

    def refused() -> str:
        why = startup.refusal(d, frozen_cfg()) or ""
        assert ("set pod.gateway to enforce" in why) == any("set pod.gateway to enforce" in x for x in web.get(
            f"{api}/settings").json()["problems"])
        return why
    assert load_engagement(d).roe.forbidden_paths == ["shop.example.com/pay"]
    assert f"pod.gateway is {gateway or 'unset'}" in refused() and "reset roe.forbidden_paths" in refused()
    with pytest.raises(ValueError, match="set pod.gateway to enforce"):
        coordinator(d, FakeRuntime([]))
    for words in (("set", "pod.gateway", "record"), ("set", "roe.forbidden_paths", "shop.example.com/cart")):
        code, said = magi(*words)
        assert code == 2 and "set pod.gateway to enforce" in said, words
    assert edited(gateway="record", desktop="true") == 422 and text_of(d) == was

    assert magi("set", "pod.gateway", "enforce")[0] == 0 and refused() == ""
    assert magi("reset", "pod.gateway")[0] == magi("set", "pod.gateway", "record")[0] == 2
    assert edited(gateway="record") == 422 and refused() == ""
    assert magi("reset", "roe.forbidden_paths")[0] == magi("reset", "pod.gateway")[0] == 0
    assert magi("set", "roe.forbidden_paths", "shop.example.com/pay")[0] == 2 and refused() == ""
    with EventStore(d) as store:
        change_settings(d, store, {"roe.forbidden_paths": "shop.example.com/pay", "pod.gateway": "enforce"}, cfg=frozen_cfg())
    assert refused() == ""


def test_hosts_whose_tls_stays_closed_are_names():
    kept = engagement_model("client", roe={"forbidden_paths": ["shop.example.com/a"]}, pod={"gateway_unopened": ["mtls.example.com"]})
    assert kept.pod.gateway_unopened == ["mtls.example.com"]
    for bad in ("10.0.0.5", "https://mtls.example.com", "example.com/a"):
        with pytest.raises(ValueError, match="gateway_unopened"):
            engagement_model("client", pod={"gateway_unopened": [bad]})


# ---------------------------------------------------------------- what is open is what some session is let through to

NAMES = ("ex.test", "a.ex.test", "b.a.ex.test", "pay.ex.test", "other.test", "x.other.test", "tool.test", "m.tool.test", "adv.test")
NETS = ("10.0.0.0/24", "10.0.0.5", "10.0.0.128/25", "10.0.1.0/24", "10.0.0.0/8", "192.0.2.9", "169.254.169.254", "169.254.0.0/16",
        "0.0.0.0/0", "128.0.0.0/2", "2001:db8::/32", "2001:db8::7", "fe80::1", "::/0")


def _entry(rng: random.Random) -> ScopeEntry:
    if rng.random() < 0.5:
        return ScopeEntry(kind=rng.choice(("host", "domain")), value=rng.choice(NAMES))
    value = rng.choice(NETS)
    return ScopeEntry(kind="cidr" if "/" in value else "host", value=value)


def _pattern(rng: random.Random) -> str:
    return rng.choice((rng.choice(NETS), rng.choice(NAMES), "*." + rng.choice(NAMES)))


def _named(name: str, patterns) -> bool:
    return any(name == p or p.startswith("*.") and (name == p[2:] or name.endswith(p[1:])) for p in patterns)


def _open(o: dict, tok: str) -> bool:
    """The reference: what a reader of the file makes of `tok`, a deny above everything."""
    if (net := network(tok)) is None:
        return _named(tok, o["names"]) and not _named(tok, o["deny_names"])
    alike = lambda texts: [n for n in map(network, texts) if n is not None and n.version == net.version]
    return any(net.subnet_of(n) for n in alike(o["whole"])) and not any(net.overlaps(n) for n in alike(o["deny"]))  # pyright: ignore[reportArgumentType]


@pytest.mark.security
@pytest.mark.parametrize("seed", range(150))
def test_the_rules_open_exactly_what_the_scope_check_admits_for_some_session(seed):
    rng = random.Random(seed)
    some = lambda make, most: [make(rng) for _ in range(rng.randint(0, most))]
    inside, out, extras = some(_entry, 4), some(_entry, 2), some(_pattern, 2)
    state = {"scope_rules": [{"host": h, "action": rng.choice(("allow", "allow", "deny"))} for h in some(_pattern, 4)]}
    counted = [h for h in some(_pattern, 1) if not h.startswith("*.")]
    held = [e for e in inside if rng.random() < 0.3]
    sessions = [ScopeCheck(inside, out, extras, advisory, state, held=behind)
                for advisory, behind in (((), ()), ((), held), (("adv.test",), ()))]
    opened = G.destinations(ScopeCheck(inside, out, extras, ("adv.test",), state), counted)
    for tok in (*NAMES, *NETS, "10.0.0.6", "10.0.0.200", "172.16.0.1", "ex.test.evil.test", "unex.test"):
        net = network(tok)
        where = ([], [tok]) if net is None else ([(tok, net)], [])
        admitted = any(s.decide(*where, counted) is None for s in sessions)
        assert _open(opened, tok) == admitted, (tok, opened)


def test_a_scope_name_is_whole_and_a_tooling_name_is_web_unless_the_scope_covers_it(tmp_path):
    d = gated(tmp_path, ("domain", "example.com"), ("host", "www.other.example.org"), ("cidr", "10.10.0.0/16"), out=[("host", "pay.example.com")],
              pod={"extra_allow": ["mirror.example.net", "tools.example.com", "*.cdn.example.net", "198.51.100.7"]})
    with EventStore(d) as store:
        store.apply({"kind": "scope.rule", "host": "api.partner.example.org", "action": "allow", "note": ""}, actor="operator")
        store.apply({"kind": "scope.rule", "host": "203.0.113.0/24", "action": "deny", "note": ""}, actor="operator")
    r = kept_rules(d)
    assert {n: how for n, how in r["names"].items() if ".example." in n or n == "*.example.com"} == {
        "*.example.com": "whole", "www.other.example.org": "whole", "api.partner.example.org": "whole",
        "mirror.example.net": "web", "*.cdn.example.net": "web"}
    assert r["names"]["nvd.nist.gov"] == r["names"]["access.redhat.com"] == "web"
    assert r["whole"] == ["10.10.0.0/16", "198.51.100.7"]
    assert (r["deny"], r["deny_names"]) == (["203.0.113.0/24"], ["pay.example.com"])


def test_the_rules_hold_every_field_and_the_settings_as_the_gateway_reads_them(tmp_path):
    d = gated(tmp_path, ("host", "10.0.0.5"), pod={"gateway_tls": "all", "gateway_unopened": ["*.Corp.example.com", "mtls.example.com"], "ports": ["8443", "9000-9001:9100-9101:udp"], "vpn": "vpn/lab (2).ovpn"},
              roe={"forbidden_paths": ["shop.example.com/checkout/*", "shop.example.com/pay", "10.0.0.5/admin/*"]})
    with EventStore(d) as store:
        store.apply({"kind": "listener.alloc", "port": 4445, "handler": "10.0.0.5", "purpose": "shell"}, actor="coordinator")
        at = store.state["last_seq"]
    r = kept_rules(d)
    assert {k: r[k] for k in r.keys() - {"whole", "names", "deny", "deny_names", "shared", "resolvers", "inside", "both"}} == {
        "v": 1, "position": at, "mode": "record", "policy": "gate", "bump": True, "listeners": [4445],
        "unopened": ["*.corp.example.com", "mtls.example.com"],
        "paths": {"shop.example.com": ["/checkout/*", "/pay"], "10.0.0.5": ["/admin/*"]},
        "ports": [[8443, 8443, "tcp"], [9000, 9100, "udp"], [9001, 9101, "udp"]], "vpn": "lab (2).ovpn", "vpn_auth": None}


@pytest.mark.security
@pytest.mark.parametrize("names", [None, "public", "internal"])
def test_s7_the_domains_known_to_be_the_insides_are_asked_there_and_one_the_world_has_too_there_first(tmp_path, names):
    """S7: a directory row, the `domain` fact of a member server and an `ad_domain` make a domain known; a Windows
    domain named like the site is the world's too, and one below it is not. `scope.names` adds the scope's own names
    where it is set to `internal`, and an engagement that leaves it unset, though its network is private, adds none."""
    d = gated(tmp_path, ("domain", "*.acme.com"), ("domain", "*.int.example.org"), ("host", "www.partner.org"), ("cidr", "10.20.0.0/16"), ("ad_domain", "ad.partner.org"),
              pod={"vpn": "vpn/lab.ovpn"}, scope=lambda was: {**was, **({"names": names} if names else {})})
    with EventStore(d) as store:
        for domain in ("acme.com", "corp.acme.com", "acme.local"):
            store.apply({"kind": "directory.upsert", "domain": domain, "hosts": ["10.20.0.5"]})
        for host, domain in (("10.20.0.7", "emea.example.net"), ("10.20.0.8", "WORKGROUP"), ("10.20.0.9", f"{'x' * 64}.acme.com")):
            store.apply({"kind": "map.upsert_host", "host": host, "facts": [{"what": "domain", "value": domain}]})
    r = kept_rules(d)
    ours = {f"*.{x}" for x in ("corp.acme.com", "acme.local", "emea.example.net", "ad.partner.org")}
    assert {*r["inside"]} - {*G.ALWAYS_INSIDE} == ours | ({"*.www.partner.org", "*.int.example.org"} if names == "internal" else set())
    assert r["both"] == ["*.acme.com"] and r["resolvers"] == G.PL.RESOLVERS.split(",")
    given = keeper.read_rules(json.dumps({**r, "time": 0.0}))
    for name in ("fs01.corp.local", "dc01", "9.1.20.10.in-addr.arpa", "1.31.172.in-addr.arpa", "1.0.127.100.in-addr.arpa", "8.b.d.0.1.0.0.2.d.f.ip6.arpa"):
        assert keeper.whom(given, name) == (keeper.CLIENT,), name
    for name in ("8.8.8.8.in-addr.arpa", "1.32.172.in-addr.arpa", "1.0.128.100.in-addr.arpa", "pypi.org", "example.net"):
        assert keeper.whom(given, name) == (keeper.PUBLIC, keeper.CLIENT), name


@pytest.mark.security
def test_s7_an_ad_domain_is_known_before_the_first_run_and_names_are_asked_apart_with_a_vpn_alone(tmp_path):
    d = amend_engagement(scoped(tmp_path, [("ad_domain", "Corp.acme.com")], type_="client"), pod={"gateway": "record", "vpn": "vpn/lab.ovpn"})
    assert kept_rules(d)["inside"] == [*G.ALWAYS_INSIDE, "*.corp.acme.com"]
    amend_engagement(d, pod={"gateway": "record"})
    assert [kept_rules(d)[key] for key in ("resolvers", "inside", "both")] == [[], [], []]


def test_the_rules_say_the_mode_the_engagement_sets(tmp_path):
    d = gated(tmp_path, ("host", "10.0.0.5"))
    assert kept_rules(d)["mode"] == "record"
    amend_engagement(d, pod={"gateway": "enforce"})
    assert kept_rules(d)["mode"] == "enforce"


@pytest.mark.parametrize("policy", ["refuse", "gate", "allow"])
def test_the_unknown_host_policy_is_written_as_in_force(tmp_path, policy):
    d = gated(tmp_path, ("host", "10.0.0.5"), scope={"in": [{"kind": "host", "value": "10.0.0.5"}], "unknown_hosts": policy})
    assert kept_rules(d)["policy"] == policy


def test_a_kind_of_work_with_no_scope_check_opens_its_tooling_alone(tmp_path):
    d = gated(tmp_path, ("domain", "subject.example.com"), type_="osint", out=[("host", "no.example.com")],
              pod={"extra_allow": ["mirror.example.net"]})
    with EventStore(d) as store:
        store.apply({"kind": "scope.rule", "host": "allowed.example.com", "action": "allow", "note": ""}, actor="operator")
    r = kept_rules(d)
    assert "mirror.example.net" in r["names"] and "whole" not in r["names"].values() and r["whole"] == []
    assert not any(n.endswith("example.com") for n in r["names"]) and r["deny_names"] == ["no.example.com"]


def test_a_host_a_lab_took_in_is_open_until_a_rule_rules_on_it(tmp_path):
    d = gated(tmp_path, ("host", "10.0.0.5"), type_="lab", mode="ctf")
    with EventStore(d) as store:
        store.apply({"kind": "scope.counted", "hosts": ["10.9.0.7", "dc.box.htb"]}, actor="coordinator")
    r = kept_rules(d)
    assert r["policy"] == "add" and "10.9.0.7" in r["whole"] and r["names"]["dc.box.htb"] == "whole"
    with EventStore(d) as store:
        store.apply({"kind": "scope.rule", "host": "10.9.0.7", "action": "deny", "note": ""}, actor="operator")
    r = kept_rules(d)
    assert "10.9.0.7" not in r["whole"] and "10.9.0.7" in r["deny"]


@pytest.mark.security
def test_s6_the_third_parties_of_the_harnesss_scans_are_open_on_the_web_alone_and_none_an_exclusion_covers(tmp_path):
    """S6: on every kind of work, whatever its scope, as the shipped pipelines name them."""
    asked = {h for p in G.PL.load_pipelines().values() for h in p.reaches}
    assert {"web.archive.org", "login.microsoftonline.com", "crt.sh"} <= asked
    for n, entry in enumerate((("domain", "*.example.com"), ("url", "https://shop.example.com/"), ("host", "10.0.0.5"))):
        (home := tmp_path / str(n)).mkdir()
        r = kept_rules(gated(home, entry, out=[("host", "login.microsoftonline.com"), ("domain", "*.archive.org")], pod={"gateway": "enforce"}))
        assert {h for h in asked if not _open(r, h)} == {"login.microsoftonline.com", "web.archive.org"}
        assert {r["names"][h] for h in asked if _open(r, h)} == {"web"}


def test_the_hosts_a_pipeline_reaches_are_web(tmp_path, monkeypatch):
    content = own_content(monkeypatch, tmp_path / "content", "pipelines")
    file = content / "pipelines" / "ext-web.yaml"
    file.write_text(file.read_text() + "\nreaches: [crt.example.net, '*.archive.example.net', www.example.com]\n")
    G.PL.reread()
    names = kept_rules(gated(tmp_path, ("domain", "example.com")))["names"]
    G.PL.reread()
    assert names["crt.example.net"] == names["*.archive.example.net"] == "web" and "www.example.com" not in names


# ---------------------------------------------------------------- shared addresses

def test_the_latest_fact_naming_a_cdn_makes_a_name_and_its_addresses_shared(tmp_path):
    d = gated(tmp_path, ("domain", "example.com"), out=[("host", "out.example.com")])
    with EventStore(d) as store:
        for name, address in (("www", "104.16.1.1"), ("vps", "198.51.100.8"), ("plain", "198.51.100.9"), ("left", "104.16.1.2"),
                              ("joined", "104.16.1.3"), ("unseen", "104.16.1.4"), ("out", "104.16.1.5")):
            inventory(store, f"{name}.example.com", resolves_to=[address])
        for name, replies in (("www", [CDN]), ("vps", [CLOUD]), ("plain", [PLAIN]), ("left", [CDN, PLAIN]), ("joined", [CLOUD, CDN]), ("out", [CDN])):
            for reply in replies:
                answered(store, f"{name}.example.com", f"https://{name}.example.com", reply=reply)
        answered(store, "104.16.9.9", "https://104.16.9.9", reply=CDN)
        answered(store, "cdn.stranger.example.org", "https://cdn.stranger.example.org", reply=CDN)
        assert SC.shared(store.map) == {"www.example.com", "104.16.1.1", "joined.example.com", "104.16.1.3", "out.example.com", "104.16.1.5",
                                        "104.16.9.9", "cdn.stranger.example.org"}
    r = kept_rules(d)
    assert {n: how for n, how in r["names"].items() if "example" in n} == {
        "*.example.com": "whole", "www.example.com": "web", "joined.example.com": "web"}
    assert r["shared"] == ["104.16.1.1", "104.16.1.3", "104.16.1.5", "104.16.9.9"]


# ---------------------------------------------------------------- the keeper

def _root(tmp_path):
    (home := tmp_path / "root" / "clients").mkdir(parents=True)
    return home


def _file(d) -> dict:
    return json.loads((d / "gateway/in/rules.json").read_text())


def test_the_file_follows_the_ledger_and_is_written_again_at_twenty_seconds(tmp_path, harness_yaml):
    home = _root(tmp_path)
    d, said = gated(home, ("host", "10.0.0.5")), []
    keeper = G.Keeper(home.parent, said.append)
    keeper.step(1000.0)
    first = _file(d)
    assert first["time"] == 1000.0 and first["whole"] == ["10.0.0.5"]
    keeper.step(1019.0)
    assert _file(d) == first
    keeper.step(1020.0)
    assert _file(d) == {**first, "time": 1020.0}
    with EventStore(d) as store:
        store.apply({"kind": "scope.add", "section": "in", "entry_kind": "host", "value": "10.0.0.6", "source": "operator"}, actor="operator")
        at = store.state["last_seq"]
    keeper.step(1021.0)              # the ledger decides, as it does for a session, though the file has yet to be written
    assert (_file(d)["position"], _file(d)["time"], _file(d)["whole"]) == (at, 1021.0, ["10.0.0.5", "10.0.0.6"])
    assert [p.name for p in (d / "gateway/in").iterdir()] == ["rules.json"] and said == []


def test_a_change_of_the_settings_files_reaches_the_rules(tmp_path, monkeypatch, harness_yaml):
    content = own_content(monkeypatch, tmp_path / "content", "pipelines", "owners")
    home = _root(tmp_path)
    d = gated(home, ("host", "10.0.0.5"))
    keeper = G.Keeper(home.parent, lambda why: pytest.fail(why))
    keeper.step(0.0)

    def edited(path, old, new):
        text = path.read_text()
        assert old in text
        path.write_text(text.replace(old, new))
        os.utime(path, ns=(later := time.time_ns() + 10**9, later))
        keeper.step(1.0)
        return _file(d)
    try:
        assert "pypi.org" not in _file(d)["names"]
        assert edited(content / "owners/client.yaml", "egress_profile: client", "egress_profile: lab")["names"]["pypi.org"] == "web"
        assert "new.example.net" in edited(harness_yaml, '"*.oast.fun"', '"*.oast.fun", new.example.net')["names"]
        assert "crt.example.net" in edited(content / "pipelines/ext-web.yaml", "stage:", "reaches: [crt.example.net]\nstage:")["names"]
        amend_engagement(d, pod={"gateway": "record", "gateway_tls": "all"})
        assert edited(d / "engagement.yaml", "gateway_tls", "gateway_tls")["bump"] is True
    finally:
        load_owner.cache_clear()
        G.PL.reread()


def test_an_engagement_that_does_not_load_keeps_its_last_file_and_the_others_go_on(tmp_path, harness_yaml):
    home = _root(tmp_path)
    (tmp_path / "b").mkdir()
    broken, sound = gated(home, ("host", "10.0.0.5")), home / "sound"
    gated(tmp_path / "b", ("host", "10.0.0.6")).rename(sound)
    said: list[str] = []
    keeper = G.Keeper(home.parent, said.append)
    keeper.step(0.0)
    last, good = _file(broken), (broken / "engagement.yaml").read_text()
    for n, text in enumerate(("scope: [", good.replace("host", "hostess")), 1):
        (broken / "engagement.yaml").write_text(text)
        for now in (25.0 * n, 25.0 * n + 1):
            keeper.step(now)
        assert _file(broken) == last and _file(sound)["time"] == 25.0 * n and len(said) == n, said
    (broken / "engagement.yaml").write_text(good)
    keeper.step(90.0)
    assert _file(broken) == {**last, "time": 90.0}


def test_an_engagement_with_no_gateway_gets_no_file(tmp_path, harness_yaml):
    home = _root(tmp_path)
    d = scoped(home, [("host", "10.0.0.5")], type_="client")
    G.Keeper(home.parent, lambda why: pytest.fail(why)).step(0.0)
    assert not (d / "gateway").exists()


def test_the_keepers_process_is_no_run():
    for args in ("sh -c while :; do magi gateway keep; sleep 2; done", "/magi/.venv/bin/python /usr/local/bin/magi gateway keep"):
        assert magi_process(1, 1, args) is None


# ---------------------------------------------------------------- what the gateway says

def test_the_gateways_state_is_read_while_it_is_fresh_and_waited_for(tmp_path):
    assert G.state(tmp_path) is None and not G.wait_applied(tmp_path, 0, timeout=0)
    says(tmp_path, "state.json", json.dumps({"v": 1, "time": time.time(), "applied": 12}))
    assert G.wait_applied(tmp_path, 12) and not G.wait_applied(tmp_path, 13, timeout=0.05)
    for text in (json.dumps({"v": 1, "time": time.time() - 11, "applied": 12}), "[]", '{"v": 1, "ti'):
        says(tmp_path, "state.json", text)
        assert G.state(tmp_path) is None, text


def told(d, since: float, until: float) -> str:
    return G.Span(G.refusals(d, since, until), True).line


def test_a_session_is_told_what_the_gateway_refused_in_its_span(tmp_path):
    def contact(t, dst, verdict="refused", port=8443):
        return json.dumps({"t": t, "dir": "out", "verdict": verdict, "reason": "not in scope", "dst": dst, "proto": "tcp", "port": port, "names": []})
    assert G.contacts(tmp_path, 0, 9) == [] and told(tmp_path, 0, 9) == ""
    says(tmp_path, "contacts.jsonl.1", contact(1.0, "192.0.2.1") + "\n" + contact(2.0, "192.0.2.2") + "\n")
    says(tmp_path, "contacts.jsonl", "\n".join([contact(3.0, "2001:db8::9"), contact(4.0, "192.0.2.2"), contact(5.0, "192.0.2.5", "would refuse"),
                                                 contact(6.0, "192.0.2.6"), '{"t": 6.5, "di']))
    assert [c["t"] for c in G.contacts(tmp_path, 2.0, 5.0)] == [2.0, 3.0, 4.0, 5.0]
    assert told(tmp_path, 2.0, 5.0).endswith(": 192.0.2.2:8443 (not in scope), [2001:db8::9]:8443 (not in scope)")
    assert told(tmp_path, 5.0, 5.5) == ""


def test_a_session_is_told_the_first_ten_refusals_and_the_names_of_each(tmp_path):
    refuses(tmp_path, "a.test", "b.test", "c.test", "d.test", at=1.0)
    judges(tmp_path, "shop.example.com", "forbidden path", at=2.0, dst="192.0.2.4")
    for port in range(20):
        refuses(tmp_path, at=3.0 + port, port=port)
    said = told(tmp_path, 0.0, 99.0)
    listed = re.findall(r"(\S+:\d+) \((.*?)\)", said)
    assert listed == [("192.0.2.9:443", "not in scope; a.test, b.test, c.test"), ("192.0.2.4:443", "forbidden path; shop.example.com"),
                      *((f"192.0.2.9:{port}", "not in scope") for port in range(8))]
    assert said.endswith(" 12 more")


def test_the_proxied_addresses_are_the_shared_those_with_paths_and_those_read_by_name_and_all_when_all_is_read(tmp_path):
    assert "198.51.100.8" not in G.proxied(tmp_path)
    says(tmp_path, "names.json", json.dumps({a: {"names": ["www.example.com"], "last": 0.0, "read": read, "open": True}
                                              for a, read in (("198.51.100.7", False), ("198.51.100.8", True))}))
    assert [a in G.proxied(tmp_path) for a in ("198.51.100.7", "198.51.100.8")] == [False, True]
    for bump in (False, True):
        given = {"shared": ["104.16.1.1"], "paths": {"10.0.0.5": ["/a"], "shop.example.com": ["/b"]}, "bump": bump}
        (tmp_path / "gateway" / "in").mkdir(parents=True, exist_ok=True)
        (tmp_path / "gateway" / "in" / "rules.json").write_text(json.dumps(given))
        assert [a in G.proxied(tmp_path) for a in ("104.16.1.1", "10.0.0.5", "198.51.100.8", "198.51.100.7")] == [True, True, True, bump]


def test_a_pod_is_behind_its_gateway_when_that_network_is_its_only_one():
    on = lambda *names: {"NetworkSettings": {"Networks": {name: {} for name in names}}}
    assert G.behind(on("magi-in-box1"), "box1")
    assert not any(G.behind(a, "box1") for a in (on("magi-in-box1", "bridge"), on("magi-in-box2"), on("bridge"), on(), {}))
