"""The Targets tab's list of hosts (`GET …/tabs/targets`) and one host whole (`GET …/frags/host`): the bands with
their counts and lines, a band's further page, each filter, the facets, and what a host's pane joins of the list,
the map and the records."""
from fixtures.content import own_tables
from fixtures.engyaml import set_scope
from fixtures.ledger_seed import deadend
from fixtures.web import ENG, HOSTILE_MARKUP, archived, command, seeded_client, signed_in
from test_rank import Surface, leak, match, recorded, scan
from test_rank import page as login_page

from magi.state import EventStore
from magi.state import rank as RK


def _list(c, base: str = ENG, **q) -> dict:
    return c.get(f"{base}/tabs/targets", params={"sub": "hosts", **q}).json()


def _lines(page: dict) -> list[dict]:
    return [h for g in page["groups"] for h in g["rows"]]


def _listed(c, **q) -> list[str]:
    return [h["id"] for h in _lines(_list(c, **q))]


def _host(c, host: str, base: str = ENG) -> dict:
    return c.get(f"{base}/frags/host", params={"host": host}).json()["host"]


def test_the_hosts_stand_by_band_in_their_order_with_why_and_the_pane_says_the_rest(tmp_path, monkeypatch):
    """A band gives its count and its hosts with their first reason, in the words of `content/rank.yaml`; the pane gives
    the rest."""
    own_tables(monkeypatch, tmp_path / "content", "oddity")
    root = tmp_path / "engagements"
    surface = Surface(root / "client" / "surface")
    s, base = surface.s, "/api/e/client/surface"
    recorded(s)
    scan(s, "files.example", match("novel", "https://files.example", "javascript/odd"),
         match("odd", "https://files.example", "http/oddity"), run="ext-detect")
    scan(s, "api.example", ports=("8443/tcp:https",), run=None)
    s.apply({"kind": "inventory.upsert", "asset": "api.example", "cls": "owned", "evidence": "the registrant is Acme",
             "bucket": "unmanaged"}, actor="coordinator")
    surface.ran(*surface.looks[:-1])
    surface.ran(surface.looks[-1], status="failed", reason="ended with exit 1 past its retries")
    surface.joins("late.example")
    c = signed_in(root)
    page = _list(c, base)
    words, bands = {x.id: x.says for x, _ in RK.table().signals}, RK.table().bands
    assert [(g["key"], g["total"], [(h["place"], h["id"], h["where"]) for h in g["rows"]]) for g in page["groups"]] == [
        ("seen", 2, [(1, "api.example", words["secret-live"]), (2, "shop.example", f"{words['known-flaw']} (+1)")]),
        ("signs", 2, [(3, "files.example", words["listing"]), (4, "staging.example", words["listing"])]),
        ("hints", 1, [(5, "grafana.example", f"{words['default-login-product']} (+1)")]),
        ("refused", 1, [(6, "dev-portal.example", '403 · title "Admin console"')]),
        ("not-seen", 1, [(7, "late.example", "")])]
    assert page["bands"] == {b: {"says": bands[b].says, "promotes": b in ("seen", "signs"), "asks": bands[b].asks}
                             for b in ("seen", "signs", "hints", "refused", "not-seen")}
    assert page["floor"] == {"says": RK.table().floor, "above": 4} and (page["total"], page["of"]) == (7, 7)
    assert any("refused every page" in line for line in page["left"])
    assert any(surface.looks[-1] in line for line in page["left"])
    api, shop, late, staging = (_host(c, f"{h}.example", base) for h in ("api", "shop", "late", "staging"))
    assert shop["listed"]["signals"] == [words["known-flaw"], words["scripts"]] and shop["listed"]["band"] == bands["seen"].says
    assert api["listed"]["missed"] == [surface.looks[-1]] and late["listed"]["missed"] == surface.looks
    assert api["listed"]["record"] == {"cls": "owned", "evidence": "the registrant is Acme", "bucket": "unmanaged"}
    assert shop["listed"]["record"] is None and late["listed"]["record"] is None            # no more than that the scope names it
    assert [(p["port"], p["by"]) for m in api["maps"] for p in m["ports"]] == [(8443, ["session"])]
    assert _host(c, "dev-portal.example", base)["listed"]["gave"] == {"band": "refused", "says": "", "by": '403 · title "Admin console"'}
    assert staging["listed"]["labels"] == [x.says for x, _ in RK.labels().labels if x.id in ("test", "version")]
    surface.c.close()


def _estate(d) -> None:
    """What scans recorded of a lab: three hosts of one login page (a panel on the last), a Redis, a name, its address
    with a port, and a live secret. Only a session recorded the lab's own 10.0.0.5."""
    with EventStore(d) as s:
        for n in (1, 2, 3):
            login_page(s, f"10.1.0.{n}", "Customer Login")
        scan(s, "10.1.0.3", match("x-panel", "https://10.1.0.3", "http/exposed-panels", "panel"), run="ext-detect")
        scan(s, "10.2.0.2", ports=("6379/tcp:redis:Redis:6.0.1",))
        s.apply({"kind": "inventory.upsert", "asset": "www.example", "resolves_to": ["10.3.0.9"], "run": "ext-dns"},
                actor="coordinator")
        scan(s, "10.3.0.9", ports=("8080/tcp:http:Jetty",))
        scan(s, "10.4.0.1", leak("verified"), run="ext-js")


ESTATE = ["10.4.0.1", "10.2.0.2", "10.1.0.3", "10.1.0.1", "10.1.0.2", "www.example", "10.0.0.5"]


def test_each_filter_narrows_the_bands_and_each_facet_counts_what_a_choice_would_leave(tmp_path):
    c, _root, d = seeded_client(tmp_path, browser=True)
    _estate(d)
    with EventStore(d) as s:
        s.apply({"kind": "map.upsert_host", "host": "10.2.0.2", "hostnames": ["cache.corp.test"]}, actor="coordinator")
    order = _listed(c)
    assert sorted(order) == sorted(ESTATE)
    cluster = _host(c, "10.1.0.1")["listed"]["cluster"]
    assert cluster["size"] == 3 and cluster["first"] == "10.1.0.3"
    logins = {"10.1.0.1", "10.1.0.2", "10.1.0.3"}
    for q, hosts in (({"q": "WWW"}, {"www.example"}), ({"q": "10.3.0.9"}, {"www.example"}), ({"q": "customer login"}, logins),
                     ({"q": "10.1.0.0/24"}, logins), ({"q": "10.3.0.0/24"}, {"www.example"}), ({"q": "10.1.0."}, logins),
                     ({"q": "10.1.0.1"}, {"10.1.0.1"}), ({"q": "cache.corp"}, {"10.2.0.2"}),
                     ({"port": "8080"}, {"www.example"}), ({"service": "REDIS"}, {"10.2.0.2"}), ({"port": "443", "service": "redis"}, set()),
                     ({"port": "22"}, {"10.0.0.5"}), ({"signal": "panel"}, {"10.1.0.3"}), ({"cluster": cluster["key"]}, logins),
                     ({"cluster": cluster["key"], "firsts": "1"}, {"10.1.0.3"}), ({"firsts": "1"}, set(ESTATE) - {"10.1.0.1", "10.1.0.2"}),
                     ({"label": "version"}, {*logins, "10.2.0.2"}), ({"label": "sign-in"}, set()),
                     ({"label": "version,sign-in"}, set()), ({"label": "version,none", "signal": "panel"}, {"10.1.0.3"}),
                     ({"signal": "none", "label": "none", "port": "x"}, set(ESTATE))):
        page = _list(c, **q)
        lines = _lines(page)
        assert [h["id"] for h in lines] == [h for h in order if h in hosts] and (page["total"], page["of"]) == (len(hosts), len(ESTATE)), q
        assert all(h["place"] == order.index(h["id"]) + 1 for h in lines), q                  # the whole list's
        assert sum(page["tally"].values()) == len(ESTATE) and page["floor"]["above"] == sum(
            g["total"] for g in page["groups"] if page["bands"][g["key"]]["promotes"]), q
        for name, facet in (("signal", page["signals"]), ("label", page["labels"])):
            facet = [x for x in facet if name != "label" or "," not in q.get("label", "")]
            assert all(_list(c, **{**q, name: x["id"]})["total"] == x["total"] for x in facet), (q, name)
    assert _list(c, cluster=cluster["key"])["cluster"] == cluster["label"]


def test_a_band_opens_with_ten_hosts_and_gives_the_rest_when_it_is_asked(tmp_path):
    """A further page under a filter is a page of what matches."""
    c, _root, d = seeded_client(tmp_path, browser=True)
    with EventStore(d) as s:
        for n in range(70):
            scan(s, f"h{n:02d}.example", ("reply:listing", f"replies 1, status 200, urls https://h{n:02d}.example/f/", "crawl"), run="ext-js")

    def ids(group: dict) -> list[str]:
        return [h["id"] for h in group["rows"]]
    signs, rest = _list(c)["groups"]
    assert (signs["key"], signs["total"], signs["left"]) == ("signs", 70, 60) and ids(signs) == [f"h{n:02d}.example" for n in range(10)]
    assert (rest["total"], rest["left"], ids(rest)) == (1, 0, ["10.0.0.5"])
    [second], [third] = (_list(c, group="signs", page=n)["groups"] for n in (2, 3))
    assert (ids(second), second["left"]) == ([f"h{n:02d}.example" for n in range(10, 60)], 10)
    assert (ids(third), third["left"]) == ([f"h{n:02d}.example" for n in range(60, 70)], 0)
    page = _list(c, q=".example", group="signs", page=2)
    assert (page["total"], page["of"], page["floor"]["above"], len(_lines(page))) == (70, 71, 70, 50)


def test_a_promotion_by_the_key_the_pane_gives_makes_that_host_a_target(tmp_path):
    """The first of a cluster is promoted by the cluster's key; another member, or a host only the map holds, by its
    name."""
    c, _root, d = seeded_client(tmp_path, browser=True)
    set_scope(d, "10.0.0.5", "10.1.0.2", "10.1.0.3", "10.2.0.2")
    _estate(d)

    def made() -> set[str]:
        return {h["id"] for h in _lines(_list(c)) if h["target"]}
    first, other = _host(c, "10.1.0.3")["listed"], _host(c, "10.1.0.2")["listed"]
    assert made() == {"10.0.0.5"} and first["key"] == first["cluster"]["key"] and other["key"] == "10.1.0.2"
    for host in ("10.1.0.3", "10.1.0.2", "10.2.0.2"):
        pane = c.get(f"{ENG}/frags/host", params={"host": host}).json()
        may = pane["a"]["inventory-promote"]
        assert may["available"] is True and not pane["host"]["listed"]["target"]
        assert (may["choices"]["asset"], may["why_not"]) == ([pane["host"]["listed"]["key"]], "")
        r = command(c, "inventory-promote", asset=pane["host"]["listed"]["key"])
        assert r.status_code == 200 and r.json()["ok"] is True, host
        assert _host(c, host)["row"] == host and _host(c, host)["listed"]["target"]
        over = c.get(f"{ENG}/frags/host", params={"host": host}).json()["a"]["inventory-promote"]
        assert (over["choices"]["asset"], over["why_not"]) == ([], "it is a target already")
    assert made() == {"10.0.0.5", "10.1.0.2", "10.1.0.3", "10.2.0.2"}


def test_a_host_holds_its_row_and_the_findings_leads_and_dead_ends_on_it_and_none_of_another(tmp_path):
    """A name is joined with its address, a host that nothing names is none, and a target's text comes as it was
    written."""
    c, _root, d = seeded_client(tmp_path, browser=True)
    _estate(d)
    with EventStore(d) as s:
        s.apply({"kind": "finding.add", "title": HOSTILE_MARKUP, "severity": "low", "scope_item": "10.0.0.5",
                 "artifact": "findings/w.md", "draft": "findings/w.md"})
        s.apply(deadend("10.0.0.5", objective="brute ssh"))
        s.apply({"kind": "lead.add", "scope_item": "10.0.0.5", "topic": "other", "claim": "the backup is served", "saw": "a 200 with the archive"}, actor="operator")
        s.apply({"kind": "finding.add", "title": "On the address", "severity": "low", "scope_item": "10.0.0.5", "affected": "http://10.3.0.9:8080/",
                 "artifact": "findings/x.md", "draft": "findings/x.md"})
        s.apply({"kind": "finding.add", "title": "Nobody mapped it", "severity": "low", "scope_item": "10.0.0.5", "affected": "ghost.example",
                 "artifact": "findings/y.md", "draft": "findings/y.md"})
    own, name, ghost = _host(c, "10.0.0.5"), _host(c, "www.example"), _host(c, "ghost.example")
    assert own["row"] == "10.0.0.5" and HOSTILE_MARKUP in [f["name"] for f in own["findings"]]
    assert [x["name"] for x in own["leads"]] == ["The backup is served"] and [x["state"] for x in own["dead_ends"]] == ["claimed"]
    assert name["row"] is None and name["leads"] == name["dead_ends"] == [] and [f["name"] for f in name["findings"]] == ["On the address"]
    assert name["addresses"] == ["10.3.0.9"] and [(m["host"], [p["port"] for p in m["ports"]]) for m in name["maps"]] == [("10.3.0.9", [8080])]
    assert _host(c, "10.3.0.9") == name
    assert ghost["listed"] is None and ghost["maps"] == [] and [f["name"] for f in ghost["findings"]] == ["Nobody mapped it"]
    assert _host(c, "nobody.example") is None and _host(c, "") is None


def test_a_host_says_of_each_port_and_fact_which_runs_recorded_it(tmp_path):
    """`session` stands beside a run on a port whose product, state or notes a session recorded."""
    c, _root, d = seeded_client(tmp_path, browser=True)
    novel = {"what": "nuclei:novel http://10.0.0.5", "value": "severity low, class javascript/odd", "method": "nuclei"}
    with EventStore(d) as s:
        for run, more in (("int-ports", {"ports": ["80/tcp:http", "81/tcp:http", "82/tcp:http", "83/tcp:http"]}), ("int-web", {"ports": ["80/tcp:http"], "facts": [novel]}),
                          (None, {"ports": ["81/tcp:http:Jenkins", {"port": 82, "state": "closed"}, {"port": 83, "notes": "behind a proxy"}],
                                  "facts": [{**novel, "what": "nuclei:mine http://10.0.0.5"}]})):
            s.apply({"kind": "map.upsert_host", "host": "10.0.0.5", "run": run, **more}, actor="coordinator")
    [host] = _host(c, "10.0.0.5")["maps"]
    assert {p["port"]: p["by"] for p in host["ports"]} == {
        22: ["session"], 80: ["int-ports", "int-web"], **{n: ["int-ports", "session"] for n in (81, 82, 83)}}
    assert {g["what"]: g["facts"][0]["by"] for g in host["fact_groups"] if g["what"].startswith("nuclei:")} == {
        novel["what"]: ["int-web"], "nuclei:mine http://10.0.0.5": ["session"]}
    assert _lines(_list(c))[0]["ports"] == 4        # one is closed


def test_an_archived_engagement_shows_its_hosts_and_offers_no_command_on_them(tmp_path):
    c, root, d = seeded_client(tmp_path, browser=True)
    live = _listed(c)
    base = f"/api/e/labs/{archived(root, d).name}"
    assert live == [h["id"] for h in _lines(_list(c, base))] == ["10.0.0.5"]
    pane = c.get(f"{base}/frags/host", params={"host": "10.0.0.5"}).json()
    assert pane["a"] == {} and [p["port"] for m in pane["host"]["maps"] for p in m["ports"]] == [22]
    assert c.get(f"{base}/targets").status_code == 404
