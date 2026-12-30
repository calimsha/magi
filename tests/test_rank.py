"""The one list of hosts (`state/rank.py`): what the scans recorded of a host, read against the order of
`content/rank.yaml`. Every record goes through the ledger, a scan's with the run that left it."""
import re
import shutil
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

import pytest
from fixtures.content import CONTENT, own_tables
from fixtures.coordinator import DELIV, FakeRuntime, coordinator
from fixtures.engyaml import amend_engagement, new_engagement
from fixtures.ledger_seed import as_worker, mk, on_a_line
from fixtures.projections import holds
from fixtures.trufflehog import script_line

from magi.coordinator import seeding as SD
from magi.engagement import artifacts as AF
from magi.engagement.render import inventory as INV
from magi.exec import pipelines as PX
from magi.ingest import trufflehog as TH
from magi.ingest import web as W
from magi.ingest.artifacts import Context
from magi.state import EventStore
from magi.state import facets as FC
from magi.state import families as FAM
from magi.state import models as M
from magi.state import pipeline_runs as RN
from magi.state import rank as RK
from magi.state import recon as RCN
from magi.state import rows as RW
from magi.state.runs import WORKING

Fact = tuple[str, str, str]


def reply(url: str, status: int = 200, *, method: str = "httpx", **said: object) -> Fact:
    """The fact `httpx` leaves of `url`, as its parser writes one."""
    parts = [f"status {status}", *(f"{k.replace('_', '-')} {v if isinstance(v, int) else W.value_text(str(v))}"
                                   for k, v in said.items())]
    return W.what_text(url), ", ".join(parts), method


def match(template: str, url: str, cls: str, tags: str = "", severity: str = "info") -> Fact:
    """The fact `nuclei` leaves of a template of class `cls` that matched at `url`."""
    return f"nuclei:{template} {url}", f"severity {severity}, name {template}, class {cls}" + (f", tags {tags}" if tags else ""), "nuclei"


def requests(n: int) -> Fact:
    return "scripts", f"requests {n}, endpoints {n + 20}, hosts 0", "jsluice"


def leak(state: str) -> Fact:
    return "leaked secret", f"{state} Stripe: script 66854f78a6b2 line 21", "trufflehog"


def scan(s: EventStore, host: str, *facts: Fact, ports: tuple[str, ...] = (), run: str | None = "ext-web", **fields) -> None:
    """What a run recorded of `host`; with `run` None, what a session did."""
    s.apply({"kind": "map.upsert_host", "host": host, "ports": list(ports), **({"run": run} if run else {}), **fields,
             "facts": [{"what": what, "value": value, "method": method} for what, value, method in facts]})


def names(s: EventStore, kind: str, value: str, **fields: object) -> None:
    """The client's scope names `value`."""
    s.apply({"kind": "scope.add", "section": "in", "entry_kind": kind, "value": value, "source": "operator", **fields},
            actor="operator")


def listed(s: EventStore) -> list[tuple[str, str, list[str]]]:
    return [(h.host, h.band.id, [x.id for x in h.signals]) for h in s.ranking().hosts]


def at(s: EventStore, host: str) -> RK.Host:
    found = s.ranking().get(host)
    assert found is not None
    return found


def shown(s: EventStore, host: str) -> list[str]:
    return [x.id for x in at(s, host).signals]


@pytest.mark.parametrize(("page", "refused", "made_up", "away"), [
    ("/.env", 403, None, True),
    ("/.env", 403, ("", 404), True),
    ("/.env", 403, ("", 403), False),
    ("/.env", 403, (":8443", 403), True),               # of another server of the host
    ("/web.config", 403, ("", 403), True),              # no name that begins with a dot
    ("/.env", 404, None, False)])
def test_a_refusal_is_a_firewalls_but_where_the_server_refuses_a_made_up_dot_name_too(tmp_path, page, refused, made_up, away):
    """`by.example` shares the address of `h.example`, where the page was refused."""
    s = mk(tmp_path)
    for h in ("h.example", "by.example"):
        s.apply({"kind": "inventory.upsert", "asset": h, "run": "ext-resolve", "resolves_to": ["198.51.100.1"]})
        scan(s, h, (f"https://{h}", "status 200", "httpx"))
    asked = [(f"https://h.example{page}", refused), *([(f"https://h.example{made_up[0]}{RK.dot_name()}", made_up[1])] if made_up else [])]
    scan(s, "h.example", *((url, f"status {n}", "httpx") for url, n in asked), run="ext-exposed")
    url = RK.turned_away(s, {"/.env", "/.git/config", "/web.config"})
    assert {url("h.example"), url("by.example")} == {f"https://h.example{page}" if away else ""}


# ---------------------------------------------------------------- a surface whose looks run

NAMES = ("api.example", "shop.example", "staging.example", "files.example", "grafana.example", "dev-portal.example")


class Surface:
    """A client's engagement on NAMES, or on the one `seed` given, its row's looks owed, none run."""

    def __init__(self, d: Path, *seed: str) -> None:
        kind, self.row = seed or ("host", RW.HOSTS)
        d = new_engagement(d, "surface", "client", mode="supervised",
                           scope=[{"kind": kind, "value": v} for v in (seed[1:] or NAMES)])
        self.c = coordinator(amend_engagement(d, admission="inventory"), FakeRuntime(lambda role, call: {}), DELIV)
        SD.seed(self.c)
        self.c.scan_checklists()
        self.s = self.c.store
        self.looks = [f["decl"]["run"] for f in FC.of(RW.find(self.s.state["coverage"], "scope_item", self.row))
                      if f["decl"].get("run")]
        of: PX.SeedKind = "hosts" if self.row == RW.HOSTS else "cidr" if kind == "cidr" else "domain"
        self.read_hosts = tuple(n for n in self.looks if not PX.load_pipelines()[n].whole(of))

    def ran(self, *looks: str, **run: object) -> None:
        for look in looks or self.looks:
            self.s.apply({"kind": "pipeline.run", "scope_item": self.row, "seed": self.row, "pipeline": look,
                          "whole": look not in self.read_hosts or None,
                          **(run or {"status": "ended", "exit": 0})}, actor="coordinator")

    def joins(self, name: str, **fields: object) -> None:
        names(self.s, "host", name, **fields)
        self.found(name, sources=["scope"])

    def found(self, asset: str, run: str | None = None, **fields: object) -> None:
        """`asset` recorded in the inventory by the run of `run` on the row, else by a session of it."""
        self.s.apply({"kind": "inventory.upsert", "asset": asset, "scope_item": self.row, **({"run": run} if run else {}),
                      **fields}, actor="coordinator")


@pytest.fixture
def on_seed(tmp_path) -> Iterator[Callable[..., Surface]]:
    """`on_seed(kind, value)`: a surface whose scope is that one seed."""
    made: list[Surface] = []

    def one(*seed: str) -> Surface:
        made.append(Surface(tmp_path / f"surface{len(made)}", *seed))
        return made[-1]
    yield one
    for s in made:
        s.c.close()


@pytest.fixture
def surface(on_seed) -> Surface:
    return on_seed()


def recorded(s: EventStore) -> None:
    """What the scans left of NAMES, which are invented hosts."""
    scan(s, "api.example", leak("verified"), run="ext-js")
    scan(s, "shop.example", match("cve-2021-41773", "https://shop.example", "http/cves/2021", "cve"), run="ext-detect")
    scan(s, "shop.example", requests(43), run="ext-js")
    scan(s, "staging.example", reply("https://staging.example/", server="Apache/2.4.41"))
    for host in ("staging.example", "files.example"):
        scan(s, host, ("reply:listing", f"replies 1, status 200, urls https://{host}/files/", "crawl"), run="ext-js")
    scan(s, "grafana.example", reply("https://grafana.example/login", title="Grafana", tech="Grafana:9.1.0"),
         ports=("443/tcp:https",))
    scan(s, "grafana.example", match("grafana-detect", "https://grafana.example/login", "http/exposed-panels", "panel"),
         ("default-login https://grafana.example", "none tried, product grafana", "nuclei"), run="ext-detect")
    scan(s, "dev-portal.example", reply("https://dev-portal.example/", 403, title="Admin console"))
    scan(s, "dev-portal.example", ("tls:443", "issuer Some CA, not-after 2020-01-01T00:00:00Z, expired", "tlsx"), run="ext-tls")


def test_the_invented_hosts_stand_in_the_order_of_the_file_each_with_its_reasons(surface):
    recorded(surface.s)
    surface.joins("pay.example", first=True)
    scan(surface.s, "pay.example", reply("https://pay.example/", title="Login"), reply("https://pay.example/api", 401))
    surface.ran()
    surface.joins("late.example")
    assert listed(surface.s) == [
        ("pay.example", "named", ["client", "login"]),
        ("api.example", "seen", ["secret-live"]),
        ("shop.example", "seen", ["known-flaw", "scripts"]),
        ("files.example", "signs", ["listing"]),
        ("staging.example", "signs", ["listing"]),
        ("grafana.example", "hints", ["default-login-product", "panel"]),
        ("dev-portal.example", "refused", []),
        ("late.example", "not-seen", [])]
    ranked = surface.s.ranking()
    assert [h.host for h in ranked.hosts if h.band.promotes] == [h.host for h in ranked.hosts[:5]]
    assert [h.place for h in ranked.hosts] == [1, 2, 3, 4, 5, 6, 7, 8]
    says = {s.id: s.says for s, _ in RK.table().signals}
    assert at(surface.s, "shop.example").told == f"A flaw was seen: {says['known-flaw']}; {says['scripts']}"
    assert at(surface.s, "late.example").told == RK.table().bands[RK.NOT_SEEN].says
    assert set(at(surface.s, "late.example").missed) == set(surface.looks) and at(surface.s, "api.example").missed == ()


def test_a_host_nothing_answers_at_is_told_from_one_a_look_has_not_reached(surface):
    s, (first, *rest) = surface.s, surface.looks
    assert {h.band.id for h in s.ranking().hosts} == {"not-seen"}
    surface.ran(*rest)
    surface.ran(first, status="ended", exit=1)
    scan(s, "api.example", ports=("443/tcp:https",), run="ext-ports")
    assert at(s, "files.example").band.id == "not-seen" and at(s, "files.example").missed == (first,)
    assert (at(s, "api.example").band.id, at(s, "api.example").missed) == ("port", (first,))       # what was recorded counts
    surface.ran(first, status="ended", exit=0, held=["shop.example"])
    assert at(s, "files.example").band.id == "nothing-answers" and at(s, "shop.example").band.id == "not-seen"
    surface.joins("late.example")
    assert at(s, "late.example").band.id == "not-seen"
    surface.ran()
    assert {at(s, h).band.id for h in ("late.example", "shop.example", "files.example")} == {"nothing-answers"}


@pytest.mark.parametrize("seed, known, late", [
    (("domain", "*.shop.example"), "a.shop.example", "late.shop.example"), (("cidr", "10.1.0.0/24"), "10.1.0.7", "10.1.0.8")],
    ids=["a wildcard", "a network"])
def test_a_host_recorded_after_the_looks_of_its_seed_began_is_not_seen_until_they_are_asked_again(on_seed, seed, known, late):
    """A look that reads the hosts of the inventory took those that stood there as it started, and what its own run on
    the seed found; one that takes the seed itself misses none. The client's inventory says what the list says."""
    surface = on_seed(*seed)
    s, looks = surface.s, surface.read_hosts
    first, *rest = looks
    assert rest and set(looks) < set(surface.looks)
    says = {b.id: b.says for b in RK.table().bands.values()}
    stands = lambda host: (at(s, host).band.id, at(s, host).missed)
    surface.found(known, run="ext-passive")
    surface.ran()
    assert stands(known) == ("nothing-answers", ())
    surface.found(late)
    surface.found(f"https://{known}/login")
    assert (stands(known), stands(late)) == (("nothing-answers", ()), ("not-seen", looks))
    told = {r[1]: r[2] for r in _rows(INV.document(s).text)}  # type: ignore[union-attr]
    assert told == {f"`{known}`": says["nothing-answers"], f"`{late}`": says["not-seen"]}
    surface.ran(*rest)
    assert stands(late) == ("not-seen", (first,))
    surface.ran(first)
    assert stands(late) == ("nothing-answers", ())


def test_a_host_no_third_party_answered_for_is_named_as_missed_by_that_look_and_not_as_left_out_of_it(surface):
    s, look, silent, why = surface.s, surface.looks[0], "files.example", "no full answer: wayback for 1 name"
    recorded(s)
    surface.ran()
    unanswered = {"cause": "unanswered", "parties": "wayback for 1 name", "hosts": [silent, "none.of.them"]}
    surface.ran(look, status="ended", exit=0, silent=[unanswered])
    left = RCN.words(RK.recon(s))
    assert [x for x in left if look in x] == [x for x in left if f" {look} has no result for {silent} ({why})" in x] != []
    assert at(s, silent).missed == (look,) and not any("not surveyed" in x for x in left)
    told = INV.document(s).text                                                      # type: ignore[union-attr]
    assert f" for `{silent}`." in told


def test_each_host_is_told_the_cause_that_is_its_own_and_a_client_no_word_of_the_gateway(surface):
    """Two causes in one run, which the gateway cut: its refusal, with the operator's remedy, is no cause of either
    host's."""
    s, look, silent, turned = surface.s, surface.looks[0], "files.example", "api.example"
    recorded(s)
    surface.ran()
    surface.ran(look, status="ended", exit=0, reason=RN.refused(["web.archive.org"]), unreached=["web.archive.org"], silent=[
        {"cause": "unanswered", "parties": "wayback for 1 name", "hosts": [silent]}, {"cause": "turned", "hosts": [turned]}])
    assert [x.partition(f" {look} ")[2] for x in RCN.words(RK.recon(s)) if f" {look} " in x] == [
        f"has no result for {silent} (no full answer: wayback for 1 name)", f"has no result for {turned} ({M.SILENT['turned']})"]
    told = INV.document(s).text                                                      # type: ignore[union-attr]
    assert f" for `{silent}`." in told and f"{M.SILENT['turned']}: `{turned}`." in told
    assert "gateway" not in told and "extra_allow" not in told


def test_a_look_reached_the_hosts_its_own_run_found_and_not_those_of_its_run_on_another_seed(on_seed):
    surface = on_seed("domain", "*.shop.example")
    s, others = surface.s, tuple(n for n in surface.read_hosts if n != "ext-tls")
    surface.ran()
    surface.found("own.shop.example", run="ext-tls")
    surface.found("other.shop.example", run="ext-tls", scope_item="*.elsewhere.example")
    surface.found("own.shop.example")
    assert at(s, "own.shop.example").missed == others and at(s, "other.shop.example").missed == surface.read_hosts


def test_an_address_the_map_held_as_a_look_began_was_reached_whenever_the_inventory_took_it(on_seed):
    """The looks of a network read the addresses of the map too: the inventory names a live one once they ran. A name
    is read from the inventory alone."""
    network, wildcard = on_seed("cidr", "10.1.0.0/24"), on_seed("domain", "*.shop.example")
    for surface, host, missed in ((network, "10.1.0.7", ()), (wildcard, "a.shop.example", wildcard.read_hosts)):
        surface.s.apply({"kind": "map.upsert_host", "host": host})
        surface.ran()
        surface.found(host)
        assert at(surface.s, host).missed == missed
        holds(surface.s)
        assert surface.s.verify()


def _rows(text: str) -> list[list[str]]:
    """The cells of the table the hosts stand in, in the client's inventory: the one whose rows begin with a place."""
    return [[c.strip() for c in line.strip("|").split(" | ")] for line in text.splitlines() if re.match(r"\| \d", line)]


@pytest.mark.security
def test_r6_the_clients_inventory_opens_with_the_hosts_in_their_order_and_why_and_holds_no_secrets_value(surface, tmp_path):
    """R6: the client's inventory gives the hosts in the list's order with each one's reasons, and no secret's value.
    A host that only a session named, or a run found and recorded nothing more of, is counted and not named."""
    s, value = surface.s, "sk" + "_live_4eC39HqLyjWDarjtT1zdp7dc"
    recorded(s)
    line = script_line(True, "Stripe", "/w/responses/shop.example/66854f78a6b22f8c.txt", 21, value)
    found = AF.copy_in(tmp_path, "trufflehog-json", [line.encode()])
    seen = Context(found.hash, "ext-js", in_scope=lambda h: True, known_names=lambda names: set(), cover_of=lambda h: h, gated=True)
    [leaked] = TH.select(AF.Artifact(found.path), seen).events
    scan(s, leaked["host"], *((f["what"], f["value"], f["method"]) for f in leaked["facts"]), run="ext-js")
    scan(s, "api.example", ports=("8443/tcp:https:Forged",), run=None)
    surface.found("cdn.partner.test", run="ext-tls")
    scan(s, "staging.example", ("tls:443", "issuer Some CA, san cdn.partner.test", "tlsx"), run="ext-tls")
    scan(s, "a-session.example", match("cve-1", "https://a-session.example", "http/cves", "cve"), run=None)
    for name in ("files.example", "dev-portal.example"):
        s.apply({"kind": "inventory.upsert", "asset": name, "resolves_to": ["192.0.2.7"], "run": "ext-resolve"}, actor="coordinator")
    scan(s, "192.0.2.7", ("testssl:443 TLS1", "low offered (deprecated)", "testssl"), ports=("443/tcp:https",), run="ext-ports")
    surface.ran(*(look for look in surface.looks if look != "ext-tls"))
    surface.ran("ext-tls", status="ended", exit=1)
    surface.joins("late.example")
    text = INV.document(s).text  # type: ignore[union-attr]
    ranked = [h for h in s.ranking().hosts if h.host not in ("a-session.example", "cdn.partner.test")]
    assert [h.host for h in ranked[:2]] == ["shop.example", "api.example"] and value not in text
    rows = _rows(text)
    assert [r[:3] for r in rows] == [[str(h.place), f"`{h.host}`", h.told] for h in ranked]
    look, preface = s.terms().runs["ext-tls"], text.split("\n")[2]
    assert sorted(map(int, re.findall(r"\d+", preface))) == sorted([len(ranked), 4, 1, 2])       # answered, refused, met on the way
    assert "magi" not in text and "`cdn.partner.test`" not in {r[1] for r in rows}
    assert [r[4] for r in rows if r[1] == "`staging.example`"] == [", ".join(x.says for x in at(s, "staging.example").labels)] != [""]
    assert {r[3] for r in rows[:-1]} == {look}
    assert rows[-1][1] == "`late.example`" and look in rows[-1][3] and "ext-" not in rows[-1][3]
    entries = text.split("\n### ")[1:]
    assert [e.split("\n", 1)[0] for e in entries] == [r[1] for r in rows]
    for h, entry in zip(ranked, entries, strict=True):
        assert on_a_line(entry, f" {h.place}. ", h.told)
    shared = next(e for e in entries if e.startswith("`files.example`"))
    assert on_a_line(shared, "`192.0.2.7`", "`dev-portal.example`") and "`443/tcp`" in shared
    assert "| `192.0.2.7` (`files.example`, `dev-portal.example`) |" in text
    assert "Forged" not in text and "a-session" not in text


@pytest.mark.parametrize("kind, value, first", [
    ("host", "b.shop.example", ["b.shop.example"]), ("url", "https://b.shop.example:8443/app", ["b.shop.example"]),
    ("domain", "shop.example", ["a.shop.example", "b.shop.example"]), ("host", "*.shop.example", ["a.shop.example", "b.shop.example"]),
    ("cidr", "10.1.0.0/24", ["10.1.0.7", "10.1.0.8", "c.example"]), ("cidr", "10.1.0.7/32", ["10.1.0.7"])],
    ids=["a name", "the host of a URL", "a domain", "a wildcard", "a network", "one address"])
def test_what_the_client_named_first_stands_at_the_top_for_as_long_as_it_is_marked(tmp_path, kind, value, first):
    s = mk(tmp_path)
    s.apply({"kind": "inventory.upsert", "asset": "c.example", "resolves_to": ["10.1.0.8"], "run": "ext-resolve"})
    for host in ("a.shop.example", "b.shop.example", "10.1.0.8", "10.1.0.7", "10.2.0.7"):
        scan(s, host, ports=("443/tcp:https",))
    scan(s, "z.example", leak("verified"), run="ext-js")
    names(s, "host", "10.2.0.7")
    before = [h.host for h in s.ranking().hosts]
    assert before[0] == "z.example"
    names(s, kind, value, first=True)
    now = listed(s)
    assert [h for h, band, _ in now if band == "named"] == first == [h for h, *_ in now[:len(first)]]
    assert [h for h, *_ in now[len(first):]] == [h for h in before if h not in first]
    s.apply({"kind": "scope.remove", "section": "in", "entry_kind": kind, "value": value, "source": "operator"}, actor="operator")
    assert [h.host for h in s.ranking().hosts] == before


@pytest.mark.security
@pytest.mark.parametrize("kind, value, host", [
    ("domain", "pay.example", "new.pay.example"), ("host", "*.pay.example", "new.pay.example"), ("cidr", "10.1.0.0/24", "10.1.0.9")],
    ids=["a domain", "a wildcard", "a network"])
def test_the_clients_mark_places_a_host_he_named_and_under_a_range_the_hosts_a_run_recorded_alone(tmp_path, kind, value, host):
    """A host the client named and marked stands at the top before any look. Under a marked range, a host only a
    session recorded is not placed at the top until a run records it too."""
    s = mk(tmp_path)
    names(s, kind, value, first=True)
    names(s, "host", "own.example", first=True)
    s.apply({"kind": "inventory.upsert", "asset": "own.example"}, actor="coordinator")
    s.apply({"kind": "coverage.seed", "items": ["own.example"]})
    s.runs.upsert_session(worker_id="scout", role="scout", binding="b", session_id="scout", status=WORKING, scope_item="own.example")
    as_worker(s, {"kind": "inventory.upsert", "asset": host, "live": True}, "worker:scout")
    as_worker(s, {"kind": "map.upsert_host", "host": host, "ports": ["443/tcp:https"]}, "worker:scout")
    assert listed(s) == [("own.example", "named", ["client"]), (host, "not-seen", [])]
    s.apply({"kind": "inventory.upsert", "asset": f"https://{host}:8443", "run": "ext-subdomains"}, actor="coordinator")
    assert {h: band for h, band, _ in listed(s)} == {"own.example": "named", host: "named"}
    holds(s)


# ---------------------------------------------------------------- the file

@pytest.fixture
def content(tmp_path) -> Path:
    return tmp_path / "content"


@pytest.fixture
def order(content, monkeypatch) -> Callable[[str, str], None]:
    """`order(old, new)`: the content's rank.yaml in force with `old` made `new`."""
    own_tables(monkeypatch, content)

    def change(old: str, new: str) -> None:
        text = (content / "rank.yaml").read_text()
        assert text.count(old) == 1
        (content / "rank.yaml").write_text(text.replace(old, new))
    return change


def _row(id_: str) -> str:
    """The row `id_` of the content's file, as it stands there."""
    return next(r for r in re.split(r"(?m)^(?=- |#|\n)", (CONTENT / "rank.yaml").read_text()) if f"id: {id_}\n" in r)


def test_a_row_that_moves_in_the_file_moves_the_hosts(tmp_path, order):
    s = mk(tmp_path / "e")
    scan(s, "a.example", leak("verified"))
    scan(s, "b.example", match("x", "https://b.example", "http/vulnerabilities/x"))
    assert [h for h, *_ in listed(s)] == ["a.example", "b.example"]
    flaw, live = _row("known-flaw"), _row("secret-live")
    order(flaw, "")
    order(live, flaw + live)
    assert [h for h, *_ in listed(s)] == ["b.example", "a.example"]


@pytest.mark.parametrize("old, new, named", [
    ("reads: odd", "reads: strange", "line .*reads"),
    ("families: [panel]", "families: [pannel]", "panel names pannel"),
    ("families: [panel]", "families: [debug]", "panel places the family debug, which debug places"),
    ("families: [panel]", "families: [certificate]", "reported places the family certificate, which panel places"),
    ("families: [panel]", "family: [panel]", "line .*family"),
    ("- id: panel", "- id: login", "line .*id login names an earlier row"),
    ("- {id: hints, band", "- {id: signs, band", "line .*id signs names an earlier row"),
    ("  families: [panel]\n", "", "line .*nothing can show panel"),
    ("- {id: floor, floor: Promotion by itself stops here}\n", "", "one floor, not 0"),
    ("- {id: hints, band", "- {id: ground, floor: here}\n- {id: hints, band", "one floor, not 2, floor, ground"),
    ("- {id: hints, band: \"Something to look at, no sign of a flaw\"}\n", "", "default-login-product is a signal of no band"),
    ("- {id: nothing-answers, band: Nothing answers, skip: true}\n", "", "lacks nothing-answers"),
    (", statuses: [403, 429, 451, 503]", "", "nothing can show the band refused"),
    ("[403, 429, 451, 503]", "[401, 403]", "refused places the status 401, which page places"),
    ('statuses: ["*"]', 'statuses: ["5*"]', "no band is that of every other status"),
    ("  families: [panel]\n", "  families: [panel]\n  statuses: [403]\n", "line .*panel is no band")])
def test_a_file_that_is_wrong_is_refused_naming_the_row(order, content, old, new, named):
    order(old, new)
    with pytest.raises(ValueError, match=rf"rank\.yaml: .*{named}"):
        RK.load(content)


def test_the_hosts_of_one_signal_stand_by_how_many_others_they_show_then_by_name(tmp_path):
    s = mk(tmp_path)
    listing = lambda host, n: match(f"dir-listing-{n}", f"https://{host}/{n}", "http/misconfiguration", "listing")
    for host in ("d.example", "b.example", "c.example", "a.example"):
        scan(s, host, listing(host, 1))
    scan(s, "d.example", listing("d.example", 1), listing("d.example", 2), listing("d.example", 3), run="ext-detect")
    scan(s, "c.example", ("smb-signing", "not required", "nxc"), run="int-smb")
    first = listed(s)
    assert [h for h, *_ in first] == ["c.example", "a.example", "b.example", "d.example"]
    s.apply({"kind": "journal", "category": "run", "text": "x"})
    with EventStore(tmp_path) as again:
        assert listed(again) == first == listed(s)


# ---------------------------------------------------------------- a host no signal places

H = "https://h.example"
WEB, WALL = ("80/tcp", "443/tcp:https"), reply(f"{H}/", 403, title="Request blocked", server="AkamaiGHost")
AWAY, HOME = reply(f"{H}/", 302, redirect="https://sso.example/in?state=s3cret"), reply("http://h.example/", 301, redirect=f"{H}/")


@pytest.mark.parametrize("replies, ports, stands, gave", [
    ([reply(f"{H}/", title="Shop")], WEB, "page", "page"),
    ([], ("22/tcp:ssh",), "port", None),
    ([AWAY], WEB, "redirects", "redirects"),
    ([reply(f"{H}/", 404), reply(f"{H}/saml/metadata", 404)], WEB, "errors", "errors"),
    ([reply(f"{H}/", 500)], WEB, "errors", "errors"),
    ([WALL, reply(f"{H}/saml/metadata", 403)], WEB, "refused", "refused"),
    ([reply(f"{H}/", 429), reply(f"{H}:8443/", 451), reply(f"{H}:9443/", 503)], (*WEB, "8443/tcp"), "refused", "refused"),
    ([reply(f"{H}/", 404), reply(f"{H}/robots.txt", method="katana")], (*WEB, "22/tcp:ssh"), "page", "page"),
    ([reply(f"{H}/", 404)], (*WEB, "22/tcp:ssh"), "port", "errors"),
    ([WALL], (*WEB, "22/tcp:ssh"), "port", "refused"),
    ([], WEB, "port", None),
    ([WALL, reply(f"{H}/robots.txt", 404, method="katana")], WEB, "errors", "errors"),
    ([WALL, reply("http://h.example/", 302, redirect="https://sso.example/")], WEB, "redirects", "redirects"),
    ([HOME, WALL], WEB, "refused", "refused"),
    ([HOME, reply(f"{H}/", 302, redirect="/app"), reply(f"{H}/app", 404)], WEB, "errors", "errors"),
    ([HOME], WEB, "port", None)],
    ids=["a page", "a port", "a redirect", "no page there", "a fault", "a block page", "each status that refuses",
         "a page beside an error and a port", "a port beside an error", "a port beside a refusal", "a web port with no reply",
         "an error beside a refusal", "a redirect beside a refusal", "a refusal behind a redirect to itself",
         "an error behind a redirect to a path", "nothing behind a redirect to itself"])
def test_a_host_no_signal_places_stands_by_the_best_answer_it_gave(tmp_path, replies, ports, stands, gave):
    s = mk(tmp_path)
    scan(s, "h.example", *replies, ports=ports)
    h, bands = at(s, "h.example"), RK.table().bands
    assert (h.band.id, h.signals, h.gave and h.gave.band) == (stands, (), gave)
    assert h.told == bands[stands].says + (f". {bands[gave].says}" if gave not in (None, stands) else "")


def test_a_host_a_signal_places_says_what_its_web_gave_but_for_a_page(tmp_path):
    s, bands = mk(tmp_path), RK.table().bands
    for n, (status, more) in enumerate({200: "", 401: "", 404: "errors", 403: "refused"}.items()):
        scan(s, f"h{n}.example", reply(f"https://h{n}.example/", status), ("smbv1", "enabled", "nxc"))
        h = at(s, f"h{n}.example")
        assert h.band.id == "signs" and h.told.partition(". ")[2] == (bands[more].says if more else ""), status


def test_a_name_stands_by_its_own_pages_whatever_its_shared_address_gives_and_says_by_whom(tmp_path):
    """The title, the server and the address a redirect names are texts a target wrote: they are told apart from what
    is said to the planner, on one line, with no control character and no query."""
    s = mk(tmp_path)
    for name in ("h.example", "away.example"):
        s.apply({"kind": "inventory.upsert", "asset": name, "resolves_to": ["10.0.0.5"], "run": "ext-resolve"})
    scan(s, "10.0.0.5", reply("https://10.0.0.5/", title="Default site"), ports=WEB)
    scan(s, "h.example", reply(f"{H}/", 403, title="Web App -\n Unavailable\x1b[2J", server="cloudflare"))
    scan(s, "away.example", reply("https://away.example/", 302, redirect="https://sso.example/in?state=s3cret"))
    h, away = at(s, "h.example"), at(s, "away.example")
    assert h.band.id == "refused" and h.gave is not None and away.gave is not None
    assert h.gave.by == '403 · title "Web App - Unavailable [2J" · cloudflare' and "Unavailable" not in h.told
    assert away.gave.by == "302 · to https://sso.example/in" and "sso" not in away.told


def test_a_name_found_on_the_way_stands_apart_from_a_listed_host_a_look_missed_and_says_where_it_was_found(surface):
    """Under no entry of the scope, and nothing recorded on it: a name of a certificate, one a crawl read in a page,
    one only a session named. Put into the scope, it is a host its looks have not reached."""
    s = surface.s
    surface.ran()
    surface.joins("late.example")
    scan(s, "shop.example", ("tls:443", "issuer Some CA, san shop.example;cdn.partner.test", "tlsx"), ports=WEB, run="ext-tls")
    surface.found("cdn.partner.test", run="ext-tls")
    scan(s, "api.partner.test", ("https://api.partner.test/v1", "not fetched", "katana"), run="ext-js")
    s.runs.upsert_session(worker_id="scout", role="scout", binding="b", session_id="scout", status=WORKING, scope_item=RW.HOSTS)
    as_worker(s, {"kind": "inventory.upsert", "asset": "told.partner.test", "scope_item": RW.HOSTS}, "worker:scout")
    s.apply({"kind": "inventory.upsert", "asset": "once.partner.test"}, actor="coordinator")
    told = {h.host: (h.band.id, h.found and h.found.said()) for h in s.ranking().hosts}
    assert told["late.example"] == ("not-seen", None) and told["files.example"] == ("nothing-answers", None)
    assert {h: said for h, (band, said) in told.items() if band == "found"} == {
        "cdn.partner.test": "found by ext-tls, on the certificate of shop.example", "api.partner.test": "found by ext-js",
        "told.partner.test": "found by a session", "once.partner.test": "found by the harness"}
    says = RK.table().bands["found"]
    [asked] = RK.asks(s)
    assert asked.startswith(f"{says.says} (4 host(s): ") and asked.endswith(f"): {says.asks}.") and all(h in asked for h in told if h.endswith(".partner.test"))
    assert "magi scope add" in says.asks and "`" not in says.asks
    names(s, "domain", "*.partner.test")
    assert {at(s, h).band.id for h in told if h.endswith(".partner.test")} == {"not-seen"} and RK.asks(s) == []


# ---------------------------------------------------------------- the labels

def labels(s: EventStore, host: str) -> list[str]:
    return [x.id for x in at(s, host).labels]


@pytest.mark.parametrize("name, shows", [
    ("dev.shop.example", ["test"]), ("shop-uat2.example", ["test"]), ("shop_np.example", ["test"]), ("prd-shop.example", ["production"]),
    ("shop.dev", []), ("shop.com.np", []), ("srv-dev01", ["test"]), ("device.example", []), ("latest.example", []), ("products.example", []), ("shop.example", []),
    ("preprod.example", ["test"]), ("pre-prod.shop.example", ["test"]), ("test-prod.example", ["test", "production"]),
    ("acme.vault.azure.net", ["keys"]), ("acme-dev.azurewebsites.net", ["test", "cloud-app"]), ("azurewebsites.net.example", []),
    ("vm1.westeurope.cloudapp.azure.com", ["cloud-app"]), ("shop-uat.azurefd.net", ["test", "cloud-front"]),
    ("a1.execute-api.eu-west-1.amazonaws.com", ["api"]), ("files.s3.eu-west-1.amazonaws.com", ["files"]), ("10.0.0.7", [])])
def test_a_name_shows_a_label_by_its_whole_words_and_by_the_end_of_a_clouds_own_names(tmp_path, name, shows):
    s = mk(tmp_path)
    s.apply({"kind": "inventory.upsert", "asset": name, "run": "ext-passive"})
    assert labels(s, name) == shows


@pytest.mark.parametrize("facts, ports, shows", [
    ([reply(f"{H}/", 401)], WEB, ["sign-in"]),
    ([reply(f"{H}/", 404, length=9, content_type="application/json; charset=utf-8")], WEB, ["api"]),
    ([reply(f"{H}/.well-known/openid-configuration", content_type="application/json")], WEB, ["sign-in"]),
    ([match("swagger-api", f"{H}/swagger.json", "http/exposures/apis", "exposure,api")], WEB, ["api"]),
    ([(f"{H}/v1/api.json", "archived sensitive-extension, api-doc", "archive"), reply(f"{H}/v1/api.json", length=9)], WEB, ["api"]),
    ([reply(f"{H}/", 403, server="AmazonS3")], WEB, ["files"]),
    ([], ("22/tcp:ssh:OpenSSH:9.6", "25/tcp:smtp"), ["mail", "remote", "version"]),
    ([reply(f"{H}/", server="Apache/2.4.41")], WEB, ["version"]), ([reply(f"{H}/", server="Apache")], WEB, [])])
def test_a_scans_record_shows_a_label_and_a_sessions_none(tmp_path, facts, ports, shows):
    s = mk(tmp_path)
    scan(s, "h.example", *facts, ports=ports, run=None)
    assert labels(s, "h.example") == []
    scan(s, "h.example", *facts, ports=ports)
    assert labels(s, "h.example") == shows


def test_a_label_moves_no_host_and_a_version_is_one(tmp_path):
    """Two hosts that show a page stand in the order of their names, though the second is labelled."""
    s = mk(tmp_path)
    scan(s, "b.example", reply("https://b.example/", server="nginx/1.18.0"), ports=("443/tcp:https",))
    scan(s, "a.example", reply("https://a.example/"), ports=("443/tcp:https",))
    assert listed(s) == [("a.example", "page", []), ("b.example", "page", [])] and labels(s, "b.example") == ["version"]


@pytest.mark.parametrize("old, new, named", [
    ("signals: [login]", "signals: [logon]", "sign-in names logon"), ("group: software", "group: soft", "line .*group"),
    ("  reads: version\n", "", "line .*nothing can show version"), ("words: [prod, ", "words: [test, prod, ", "word test, which test")])
def test_a_table_of_labels_that_is_wrong_is_refused_naming_the_row(content, monkeypatch, old, new, named):
    own_tables(monkeypatch, content)
    text = (content / "labels.yaml").read_text()
    assert text.count(old) == 1
    (content / "labels.yaml").write_text(text.replace(old, new))
    with pytest.raises(ValueError, match=rf"labels\.yaml: .*{named}"):
        RK.load_labels(content)


# ---------------------------------------------------------------- what moves a host, and what does not

@pytest.mark.security
def test_no_record_of_a_session_moves_a_host(surface):
    """A session's product, port, title, detection, hostname and address are on the map and in the inventory; the list
    reads what the scans recorded."""
    s = surface.s
    recorded(s)
    surface.ran()
    s.apply({"kind": "inventory.upsert", "asset": "files.example", "resolves_to": ["10.0.0.9"], "run": "ext-resolve"})
    scan(s, "10.0.0.8", match("x", "https://10.0.0.8", "http/vulnerabilities/x"), ports=("443/tcp:https",), run="ext-ports")
    for host, title in (("odd.example", "Wiki"), ("one.example", "Login"), ("two.example", "Login")):
        page(s, host, title)
    scan(s, "odd.example", ("tls:443", "issuer Some CA, san odd.example;one.example;two.example;new.example", "tlsx"), run="ext-tls")
    assert "odd" in shown(s, "odd.example")
    said = lambda: [(h.host, h.band, h.signals, h.missed, h.labels, h.gave) for h in s.ranking().hosts]
    before, alike = said(), s.ranking().clusters
    held = {h for h, *_ in before}
    s.apply({"kind": "coverage.seed", "items": ["api.example"]})
    for role in ("scout", "handler"):
        s.runs.upsert_session(worker_id=role, role=role, binding="b", session_id=role, status=WORKING, scope_item="api.example")
    for host in [*held, "10.0.0.9", "new.example"]:
        for role in ("scout", "handler"):
            as_worker(s, {"kind": "map.upsert_host", "host": host, "ports": ["6379/tcp:redis:Redis:7", "8443/tcp:http:Jenkins:2"],
                     "hostnames": ["api.example", "10.0.0.8"], "os": "Windows Server 2008", "facts": [
                         {"what": w, "value": v, "method": m} for w, v, m in (
                             reply(f"https://{host}/", 401, title="Login"), leak("verified"), requests(400),
                             match("cve-2021-1", f"https://{host}", "http/cves/2021", "cve", "critical"),
                             ("smbv1", "enabled", "nxc"))]}, f"worker:{role}")
            as_worker(s, {"kind": "inventory.upsert", "asset": host, "resolves_to": ["10.0.0.8"], "services": ["web", "vpn"],
                     "live": True, "bucket": "unmanaged"}, f"worker:{role}")
    after = said()
    assert [x for x in after if x[0] in held] == before and s.ranking().clusters == alike
    assert {h: band.id for h, band, *_ in after if h not in held} == {"new.example": "found"}


@pytest.mark.security
def test_an_address_a_session_records_takes_no_place_beside_the_name_it_is_read_of(tmp_path):
    """An address the scans resolved a name to stays where that name is read, whoever records it, and is a host apart
    by the client's scope alone."""
    s, alike = mk(tmp_path), ["a.example", "b.example", "c.example"]
    for n, h in enumerate(alike):
        s.apply({"kind": "inventory.upsert", "asset": h, "resolves_to": [f"10.0.0.{n}"], "run": "ext-resolve"})
        page(s, f"10.0.0.{n}")
    before = s.ranking()
    assert groups(s) == [tuple(alike)]
    s.apply({"kind": "coverage.seed", "items": ["a.example"]})
    s.runs.upsert_session(worker_id="scout", role="scout", binding="b", session_id="scout", status=WORKING, scope_item="a.example")
    for asset in ("10.0.0.0", "10.0.0.1", "https://10.0.0.2:8443"):
        as_worker(s, {"kind": "inventory.upsert", "asset": asset}, "worker:scout")
    assert s.ranking() == before and at(s, "10.0.0.1").host == "b.example"
    names(s, "cidr", "10.0.0.0/31")
    assert {h for h, *_ in listed(s)} == {*alike, "10.0.0.0", "10.0.0.1"}


def test_a_ledger_from_before_the_scans_mark_is_a_list_of_hosts_not_seen(tmp_path):
    s = mk(tmp_path)
    names(s, "domain", "*.example")
    names(s, "cidr", "10.0.0.0/24")
    s.apply({"kind": "inventory.upsert", "asset": "a.example", "resolves_to": ["10.0.0.5"], "live": True})
    scan(s, "a.example", reply("https://a.example/"), leak("verified"), ports=("443/tcp:https",), run=None)
    scan(s, "10.0.0.5", ports=("6379/tcp:redis",), run=None)
    assert listed(s) == [("10.0.0.5", "not-seen", []), ("a.example", "not-seen", [])]
    assert [w.key for w in RK.waiting(s)] == ["a.example"] and s.ranking().clusters == []


def test_a_weakness_of_a_certificate_a_cipher_or_a_header_raises_nobody_however_many(tmp_path):
    s = mk(tmp_path)
    weak: list[Fact] = [
        ("tls:443", "issuer R3, version tls10, self-signed, expired, mismatched", "tlsx"),
        *((f"testssl:443 CIPHER_{n}", "high obsolete", "testssl") for n in range(40)),
        ("ssh-audit:22", "banner SSH-2.0-x, fail 9, warn 9", "ssh-audit"),
        match("http-missing-security-headers", "https://b.example", "http/misconfiguration", "misconfig,headers"),
        match("expired-ssl", "b.example:443", "ssl", "ssl", "critical")]
    scan(s, "a.example", weak[0], ports=("443/tcp:https",))
    scan(s, "b.example", *weak, ports=("443/tcp:https",))
    scan(s, "z.example", match("robots", "https://z.example", "http/exposed-panels"), ports=("443/tcp:https",))
    assert listed(s) == [("z.example", "hints", ["panel"]), ("a.example", "port", []), ("b.example", "port", [])]
    assert s.ranking().unplaced == ()


def test_the_shipped_file_places_every_family():
    assert FAM.table().keys() - RK.table().placed == set()


def test_a_family_the_file_places_nowhere_raises_nobody_and_is_told(tmp_path, content, monkeypatch):
    own_tables(monkeypatch, content, "oddity")
    s = mk(tmp_path / "e")
    for host in ("a.example", "b.example"):
        scan(s, host, match("odd", f"https://{host}/odd", "http/oddity"), run="ext-detect")
    assert [h.signals for h in s.ranking().hosts] == [(), ()]
    [left] = s.ranking().unplaced
    assert (left.family, left.hosts) == ("oddity", 2)


@pytest.mark.parametrize("facts, signals", [
    ([("smbv1", "enabled", "nxc"), ("smb-signing", "not required", "nxc")], ["old-protocol", "signing"]),
    ([("smbv1", "disabled", "nxc"), ("smb-signing", "required", "nxc")], []),
    ([("smb-shares:guest", "write drop, read public;drop, listed 4", "nxc")], ["writable-share"]),
    ([("smb-shares:anonymous", "read public, listed 4", "nxc")], ["readable-share"]),
    ([("smb-shares:anonymous", "nothing given, listed 4", "nxc"), ("smb-shares:guest", "not answered", "nxc")], []),
    ([("directory:10389", "read, entries 50 or more, class person, context dc=corp,dc=test", "ldapsearch")], ["readable-directory"]),
    ([("directory:389", "nothing given, result 1", "ldapsearch"), ("directory:636", "not answered", "ldapsearch")], []),
    ([requests(9)], []), ([requests(10)], ["scripts"]),
    ([leak("unverified")], ["secret"]), ([leak("unverified"), leak("verified")], ["secret-live", "secret"]),
    ([match("aws-takeover", "https://h.example", "http/takeovers", "takeover")], ["dangling-name"]),
    ([match("detect-dangling-cname", "h.example", "dns", "dns;takeover;discovery")], ["dangling-name"]),
    ([match("servfail-refused-hosts", "h.example", "dns", "dns;takeover;discovery")], ["unanswered-name"]),
    ([match("grafana-default-login", "https://h.example", "http/default-logins", "default-login")], ["login-landed"]),
    ([match("grafana-detect", "https://h.example/login", "http/exposed-panels", "panel")], ["panel"]),
    ([match("keycloak-openid-config", "https://h.example/.well-known/openid-configuration", "http/exposures/configs",
            "keycloak,config,exposure,vuln")], ["panel"]),
    ([("SYSVOL/a/groups.xml", "gpp-xml (1.00 KB)", "spider_plus")], ["cred-file"]),
    ([("NETLOGON/setpass.ps1", "logon-script, credential-name (1.00 KB)", "spider_plus")], ["cred-file"]),
    ([("NETLOGON/map.ps1", "logon-script (1.00 KB)", "spider_plus")], []),
    ([("Files/IT/ntbackup.bak", "backup-image (1.20 GB)", "spider_plus")], []),
    ([reply("https://h.example/", 401)], ["login"]), ([reply("https://h.example/", title="Log in")], []),
    ([reply("https://h.example/", server="Apache/2.4.41")], []),
])
def test_a_scans_record_shows_the_signal_the_file_names_it_by(tmp_path, facts, signals):
    s = mk(tmp_path)
    scan(s, "h.example", *facts)
    assert shown(s, "h.example") == signals


SQL, ROOT = "https://h.example/old/db.sql", reply("https://h.example/", length=900, content_type="text/html")


@pytest.mark.parametrize("replies, served", [
    ([reply(SQL, length=51, content_type="application/sql")], True),
    ([], False), ([reply(SQL, 403, length=51)], False), ([reply(SQL, 404, length=51)], False),
    ([reply(SQL, length=51, content_type="text/html", final_url="https://h.example/login")], False),
    ([reply(SQL, length=900, content_type="text/html")], False)])      # the page the site gives for every path
def test_an_archived_file_is_a_flaw_seen_only_where_it_answers_now_as_itself(tmp_path, replies, served):
    s = mk(tmp_path)
    scan(s, "h.example", (W.what_text(SQL), "archived sensitive-extension", "archive"),
         (W.what_text("https://h.example/js/a.js"), "archived js-file", "archive"), run="ext-archive")
    scan(s, "h.example", ROOT)
    scan(s, "h.example", *replies, reply("https://h.example/js/a.js", length=5), run="ext-archive-check")
    assert ("exposed-file" in shown(s, "h.example")) is served


@pytest.mark.parametrize("path, said, asks", [
    ("/.well-known/openid-configuration", {"length": 700, "content_type": "application/json; charset=utf-8"}, True),
    ("/saml/metadata", {"length": 700, "content_type": "application/samlmetadata+xml"}, True),
    ("/.well-known/openid-configuration", {"length": 700, "content_type": "text/html"}, False),
    ("/.well-known/openid-configuration", {"length": 20, "content_type": "application/json"}, False)])
def test_a_sign_in_document_asks_for_credentials_unless_every_path_gives_it(tmp_path, path, said, asks):
    s = mk(tmp_path)
    scan(s, "h.example", reply("https://h.example" + path, **said),
         reply("https://h.example/.well-known/security.txt", length=20, content_type="application/json"), run="ext-auth-surface")
    assert ("login" in shown(s, "h.example")) is asks


def test_a_port_the_file_lists_is_a_data_service_and_no_address_is_a_host_beside_its_name(tmp_path):
    s = mk(tmp_path)
    s.apply({"kind": "inventory.upsert", "asset": "db.example", "resolves_to": ["10.0.0.5"], "run": "ext-resolve"})
    scan(s, "10.0.0.5", ports=("6379/tcp", "5432/tcp:postgresql:PostgreSQL:15.2"), run="ext-ports")
    assert listed(s) == [("db.example", "hints", ["data-service"])]
    assert at(s, "10.0.0.5").host == "db.example"
    [(own)] = RK.evidence(s.map, ["db.example"])["db.example"]
    assert own.at == "10.0.0.5" and {p["port"] for p in own.ports} == {5432, 6379}


# ---------------------------------------------------------------- clusters

def page(s: EventStore, host: str, title: str = "Login 1", *, server: str = "nginx/1.24.0", tech: str = "Nginx:1.24.0;PHP",
         cert_issuer: str = "Some CA", **said: Any) -> None:
    scan(s, host, reply(f"https://{host}/", title=title, server=server, tech=tech, cert_issuer=cert_issuer, **said),
         ports=("443/tcp:https",))


def groups(s: EventStore) -> list[tuple[str, ...]]:
    return [c.members for c in s.ranking().clusters]


def test_hosts_of_one_web_template_are_one_cluster_that_stands_where_its_first_member_does(tmp_path):
    s = mk(tmp_path)
    for n in range(1, 5):
        page(s, f"10.1.0.{n}", f"Login {n}")
    page(s, "10.2.0.1", "Welcome")
    page(s, "10.3.0.1", cert_issuer="Internal CA")
    page(s, "10.4.0.1", "Café, Login", server="Apache", tech="PHP")
    assert groups(s) == [tuple(f"10.1.0.{n}" for n in range(1, 5)), ("10.2.0.1",), ("10.3.0.1",), ("10.4.0.1",)]
    [first, *_] = s.ranking().clusters
    assert re.fullmatch(r"ext:[0-9a-f]{12}", first.key) and first.label == 'title "Login 1" · nginx+php · Some CA'
    assert s.ranking().clusters[-1].label.startswith('title "Café, Login"')       # whole past its comma, and decoded
    scan(s, "10.1.0.3", match("x", "https://10.1.0.3", "http/exposed-panels"), run="ext-detect")
    scan(s, "10.3.0.1", leak("verified"), run="ext-js")
    assert groups(s)[:2] == [("10.3.0.1",), ("10.1.0.3", "10.1.0.1", "10.1.0.2", "10.1.0.4")]
    assert {at(s, h).cluster for h in groups(s)[1]} == {first.key} and s.ranking().cluster(first.key) is s.ranking().clusters[1]
    assert s.ranking().cluster("ext:000000000000") is None
    assert [s.ranking().key(h) for h in ("10.1.0.3", "10.1.0.1")] == [first.key, "10.1.0.1"]


def test_a_guessed_system_tells_hosts_of_the_same_ports_apart_until_one_is_read(tmp_path):
    s = mk(tmp_path)
    for n, system in ((1, "Linux 5.0 - 6.2"), (2, "Microsoft Windows 10"), (3, "Linux 5.0 - 6.2")):
        s.apply({"kind": "map.upsert_host", "host": f"10.1.0.{n}", "ports": ["22/tcp"], "guessed": {"os": system}, "run": "host-ports"})
    assert sorted(groups(s)) == [("10.1.0.1", "10.1.0.3"), ("10.1.0.2",)]
    s.apply({"kind": "map.upsert_host", "host": "10.1.0.2", "os": "FreeBSD", "run": "int-ports"})
    s.apply({"kind": "map.upsert_host", "host": "10.1.0.2", "guessed": {"os": "Linux 5.0 - 6.2"}, "run": "host-ports-all"})
    held = s.ranking().cluster(at(s, "10.1.0.2").cluster)
    assert held is not None and held.label.startswith("FreeBSD")


def test_a_favicon_groups_hosts_whose_titles_differ_and_a_redirect_elsewhere_splits_them(tmp_path):
    s = mk(tmp_path)
    for n, title in enumerate(("Intranet", "Wiki", "Tickets")):
        page(s, f"10.1.0.{n}", title, favicon=-123456)
    page(s, "10.1.0.9", "Intranet")
    for n in (1, 2, 3):
        s.apply({"kind": "inventory.upsert", "asset": f"h{n}.example", "resolves_to": [f"10.2.0.{n}"], "run": "ext-resolve"})
        scan(s, f"10.2.0.{n}", reply(f"http://10.2.0.{n}/", 301, server="nginx", redirect=f"https://h{n}.example/"))
    scan(s, "10.2.0.4", reply("http://10.2.0.4/", 301, server="nginx", redirect="https://sso.example/"))
    assert sorted(map(len, groups(s))) == [1, 1, 3, 3]


def test_a_host_with_no_web_reply_is_keyed_by_its_os_its_ports_and_its_signing(tmp_path):
    s = mk(tmp_path)

    def station(ip, *, ports=("135/tcp", "139/tcp", "445/tcp"), os="Windows 10 Build 19045 x64", signing="required"):
        scan(s, ip, ("smb-signing", signing, "nxc"), ports=ports, os=os, run="int-smb")
    for n in range(1, 6):
        station(f"10.0.1.{n}", os="Windows 10 Build 19045 x64" if n % 2 else "Windows 10.0 Build 19045")
    station("10.0.1.6", ports=("135/tcp", "445/tcp"))
    station("10.0.1.7", os="Windows 10 Build 19044 x64")
    station("10.0.1.8", signing="not required")
    s.apply({"kind": "inventory.upsert", "asset": "quiet.example", "sources": ["dns"]})
    assert sorted(map(len, groups(s))) == [1, 1, 1, 5]
    [big] = [c for c in s.ranking().clusters if len(c.members) == 5]
    assert re.fullmatch(r"int:[0-9a-f]{12}", big.key)
    assert big.label == "Windows 10 19045 · 135,139,445 · smb signing required"
    assert at(s, "quiet.example").cluster == ""


def test_a_host_is_odd_where_its_certificate_names_others_of_one_kind_and_it_is_of_another(tmp_path):
    s = mk(tmp_path)
    names = ("a.example", "b.example", "c.example")
    for h in names[:2]:
        page(s, h)
    page(s, "c.example", "Wiki")
    for h in names:
        scan(s, h, ("tls:443", f"issuer Some CA, san {';'.join(names)}", "tlsx"), run="ext-tls")
    assert [h for h in names if "odd" in shown(s, h)] == ["c.example"]
    scan(s, "c.example", ("tls:443", f"issuer Some CA, san *.example;{';'.join(names)}", "tlsx"), run="ext-tls")
    assert "odd" not in shown(s, "c.example")


def test_the_list_is_kept_until_a_record_it_reads_moves_it_for_every_reader(tmp_path):
    s = mk(tmp_path)
    scan(s, "a.example", ports=("22/tcp:ssh",))
    first = s.ranking()
    s.apply({"kind": "journal", "category": "run", "text": "x"})
    assert s.ranking() is first
    with EventStore(tmp_path) as reader:
        assert listed(reader) == [("a.example", "port", [])]
        with reader.pinned():
            assert listed(reader) == [("a.example", "port", [])]
            scan(s, "a.example", ("smbv1", "enabled", "nxc"), run="int-smb")
            assert listed(s) == [("a.example", "signs", ["old-protocol"])]
            scan(s, "b.example", ports=("22/tcp:ssh",))
            assert reader.ranking().get("b.example") is None and listed(reader) == [("a.example", "port", [])]
        assert listed(reader) == [("a.example", "signs", ["old-protocol"]), ("b.example", "port", [])] == listed(s)


def test_every_kind_of_record_the_list_is_read_from_moves_it_at_once(surface, tmp_path):
    """What is kept from one reading to the next is never older than the ledger: after each record the list says what
    the record changed, and is the one a reader that kept nothing finds, on a copy of the ledger."""
    s, look, host = surface.s, surface.looks[0], "files.example"
    row = RW.find(s.state["coverage"], "scope_item", RW.HOSTS)
    [step] = [f["id"] for f in FC.of(row) if f["decl"].get("run") == look]
    ran = lambda **run: lambda: surface.ran(look, **run)
    ruled = lambda **ruling: lambda: s.apply({"kind": "facet.rule", "scope_item": RW.HOSTS, **ruling}, actor="operator")
    told = lambda *facts, on=host, **fields: lambda: scan(s, on, *facts, **fields)
    here = lambda: at(s, host)
    copies = iter(range(100))

    def anew() -> RK.Ranking:
        to = tmp_path / f"copy{next(copies)}"
        shutil.copytree(s.path.parent, to)
        with EventStore(to) as other:
            return other.ranking()
    recorded(s)
    surface.ran()
    assert here().missed == () and s.ranking() == anew()
    for n, (record, moved) in enumerate((
            (ran(status="ended", exit=0, held=[host]), lambda: here().missed == (look,)),
            (ran(status="ended", exit=0, silent=[{"cause": "unanswered", "parties": "x for 1 name", "hosts": [host]}]), lambda: here().missed == (look,)),
            (ran(status="ended", exit=0), lambda: here().missed == ()),
            (ran(status="failed", reason="ended with exit 1 past its retries"), lambda: here().missed == (look,)),
            (ran(status="empty"), lambda: here().missed == ()),
            (ran(status="refused", reason="nothing of it may start"), lambda: here().missed == (look,)),
            (ruled(reopen=[{"id": step, "reason": "it may start now"}]), lambda: here().missed == (look,)),
            (ruled(rule_out=[{"id": step, "reason": "the client asked for none"}]), lambda: here().missed == (look,)),
            (ruled(reopen=[{"id": step, "reason": "the client asked for it"}]), lambda: here().missed == (look,)),
            (ran(status="ended", exit=0), lambda: here().missed == ()),
            (ruled(reopen=[{"id": step, "reason": "look once more"}]), lambda: here().missed == (look,)),
            (told(("scripts", "requests 12, endpoints 1, hosts 0", "jsluice")), lambda: "scripts" in shown(s, host)),
            (told(("scripts", "requests 2, endpoints 1, hosts 0", "jsluice")), lambda: "scripts" not in shown(s, host)),
            (told(ports=("22/tcp:ssh",)), lambda: here().cluster),
            (told(os="Windows Server 2019"), lambda: s.ranking().cluster(here().cluster).label.startswith("Windows Server 2019")),
            (told(on="10.0.0.7", ports=("6379/tcp:redis",)), lambda: at(s, "10.0.0.7").host == "10.0.0.7"),
            (lambda: s.apply({"kind": "inventory.upsert", "asset": host, "resolves_to": ["10.0.0.7"], "run": "ext-resolve"}),
             lambda: at(s, "10.0.0.7").host == host and "data-service" in shown(s, host)),
            (told(match("cve-2021-1", "https://10.0.0.7", "http/cves/2021", "cve"), on="10.0.0.7"),
             lambda: here().band.id == "seen"),
            (told(on="wiki.example", run=None), lambda: at(s, "wiki.example").band.id == "found"),
            (lambda: surface.joins("new.example", first=True), lambda: s.ranking().hosts[0].host == "new.example"),
            (lambda: s.apply({"kind": "scope.remove", "section": "in", "entry_kind": "host", "value": "new.example",
                              "source": "operator"}, actor="operator"), lambda: at(s, "new.example").band.id == "found"),
            (ran(status="ended", exit=0), lambda: here().missed == ()),
            (lambda: s.apply({"kind": "coverage.close", "scope_item": RW.HOSTS, "state": "covered", "verdict": "enumerated",
                              "note": "its runs are in"}, actor="coordinator"), lambda: here().missed == ()),
    )):
        record()
        assert moved(), n
        assert s.ranking() == anew(), n
    kept = s.ranking()
    s.apply({"kind": "coverage.seed", "items": ["api.example"]})
    opened = s.ranking()
    assert opened == kept == anew()
    s.runs.upsert_session(worker_id="handler", role="handler", binding="b", session_id="handler", status=WORKING, scope_item="api.example")
    as_worker(s, {"kind": "attempt", "scope_item": "api.example", "facet": "shell", "outcome": "failed", "note": "tried by hand"},
              "worker:handler")
    assert s.ranking() is opened


def test_what_awaits_a_promotion_stands_in_the_order_of_the_list_once_its_seed_closed(surface):
    s = surface.s
    recorded(s)
    assert RK.waiting(s) == []
    surface.ran()
    s.apply({"kind": "coverage.close", "scope_item": RW.HOSTS, "state": "covered", "verdict": "enumerated", "note": "in"},
            actor="coordinator")
    waits = RK.waiting(s)
    assert [w.first.host for w in waits] == [h for h, *_ in listed(s)]
    assert waits[0].key == "api.example" and waits[4].key == at(s, "grafana.example").cluster
    s.apply({"kind": "coverage.seed", "items": ["api.example"]})
    assert [w.first.host for w in RK.waiting(s)] == [h for h, *_ in listed(s)][1:]
