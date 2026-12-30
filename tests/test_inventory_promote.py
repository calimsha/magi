"""Promotion of inventory assets to targets: the operator's `inventory promote` and `inventory show`, the
planner's `promote` directive (a `promote` gate on the run outside `supervised` mode, a card of `/inventory promote` in
it), that gate's admission, policy and approval, and the planner's lens. The real ledger, registry, gate pass and web
app, and real planner turns on a scripted backend (`fixtures.assistant.ScriptedRt`); no model, no Docker."""

from collections import Counter

from fixtures.assistant import ScriptedRt, called
from fixtures.commands import operator_ctx
from fixtures.content import own_tables
from fixtures.coordinator import (
    SI,
    FakeRuntime,
    _closing,
    decide,
    open_gates,
    run_to_end,
)
from fixtures.engyaml import amend_engagement, scoped
from fixtures.ledger_seed import journal_of, mk, on_a_line, row_of, rows_of, seed
from fixtures.planner_session import _direct, _turn
from fixtures.runtime import fake_hub  # noqa: F401  (autouse: an in-memory hub serves the tools)
from fixtures.tuned import tuned
from test_rank import Surface, leak, reply, scan
from typer.testing import CliRunner

from magi.cli.main import app
from magi.commands import REGISTRY
from magi.coordinator import directives as DR
from magi.coordinator import gate_kinds as GK
from magi.engagement.loader import load_engagement
from magi.state import EventStore
from magi.state import inventory as IV
from magi.state import lifecycle as LC
from magi.state import rank as RK
from magi.state import rows as RW
from magi.state.views import planner as PL
from magi.state.views import viewed

SCOPE = [("host", SI), ("domain", "acme.test")]
PORTAL, CONSOLE, SHOP, DARK = "www.acme.test", "https://app.acme.test:8443", "shop.acme.test", "old.acme.test"
VPN, EDGE, STRAY = "vpn.acme-corp.test", "edge.cdn.test", "files.elsewhere.test"      # no scope entry covers these
EVIDENCE = "the registrant of the domain is Acme Ltd"
REASON = "the two live assets the register misses or that manage the estate"
# asset -> its entry
ENTRIES = {PORTAL: {"cls": "in", "live": True, "bucket": "unmanaged", "services": ["web"]},
           CONSOLE: {"cls": "in", "live": True, "services": ["devops"]},
           SHOP: {"cls": "in", "live": True, "services": ["web"]},
           DARK: {"cls": "in"},
           VPN: {"cls": "owned", "live": True, "services": ["vpn"]},
           EDGE: {"cls": "third-party"},
           STRAY: {}}


def _inventory(store) -> None:
    """ENTRIES recorded in `store`."""
    store.apply_many([{"kind": "inventory.upsert", "asset": asset, **({"evidence": EVIDENCE} if fields else {}), **fields}
                      for asset, fields in ENTRIES.items()])


def _ledger(tmp_path, mode: str = "supervised", type_: str = "lab", **sections):
    """(engagement dir scoping SCOPE, its open ledger): row SI seeded, ENTRIES recorded."""
    d = amend_engagement(scoped(tmp_path, SCOPE, mode=mode, type_=type_), **sections)
    store = seed(d, SI)
    _inventory(store)
    return d, store


def _magi(d, *words: str):
    return CliRunner().invoke(app, [*words, "--dir", str(d)])


def test_the_command_makes_the_assets_it_names_targets_and_takes_no_more_than_one_promotion_does(tmp_path):
    """An asset is named by its key or its host; one that is no entry or already a target, or more than `PROMOTE_MAX`,
    is refused with nothing promoted."""
    d, _store = _ledger(tmp_path)
    assert _magi(d, "inventory", "promote", PORTAL, "the client's portal").exit_code == 0
    assert (row_of(d, PORTAL)["state"], "the client's portal" in row_of(d, PORTAL)["note"]) == ("untouched", True)
    assert _magi(d, "inventory", "promote", PORTAL).exit_code == 2                    # a target goes by it already
    assert _magi(d, "inventory", "promote", "ghost.acme.test").exit_code == 2         # no entry of the inventory
    tuned("state.inventory.PROMOTE_MAX", 1)
    over = _magi(d, "inventory", "promote", f"{CONSOLE},{SHOP}")
    assert over.exit_code == 2 and "2 assets named" in over.output and "at most 1" in over.output
    assert list(rows_of(d)) == [SI, PORTAL]
    tuned("state.inventory.PROMOTE_MAX", 2)
    assert _magi(d, "inventory", "promote", f"{CONSOLE},shop.acme.test", "both").exit_code == 0
    assert list(rows_of(d)) == [SI, PORTAL, "app.acme.test", SHOP]
    assert [r.get("origin") for r in rows_of(d).values()] == [None, "inventory", "inventory", "inventory"]
    assert EventStore(d).verify()


def test_the_list_is_shown_in_its_order_each_host_with_its_reasons_then_what_the_recon_left(
        tmp_path, monkeypatch):
    own_tables(monkeypatch, tmp_path / "content", "oddity")
    d, store = _ledger(tmp_path)

    def scan(host: str, *facts: tuple[str, str]) -> None:
        store.apply({"kind": "map.upsert_host", "host": host, "run": "ext-detect",
                     "facts": [{"what": what, "value": value, "method": "nuclei"} for what, value in facts]})
    scan(STRAY, ("nuclei:cve-2021-41773 https://files.elsewhere.test", "severity info, name x, class http/cves/2021, tags cve"))
    for host in (DARK, SHOP):
        scan(host, (f"https://{host}/", "status 200, title Login"))
    scan(DARK, ("nuclei:novel https://old.acme.test", "severity info, name x, class javascript/odd"))
    scan(SHOP, ("nuclei:odd https://shop.acme.test", "severity info, name x, class http/oddity"))
    assert _magi(d, "inventory", "promote", SHOP).exit_code == 0
    ranked = store.ranking()
    said = _magi(d, "inventory", "show")
    assert said.exit_code == 0, said.output
    lines = said.output.splitlines()
    first, second = ranked.hosts[:2]
    assert first.signals and lines[0] == f"1. {STRAY}: {first.told}"
    assert [ln.split(". ", 1)[1].split(": ", 1)[0] for ln in lines[:len(ranked.hosts)]] == [h.host for h in ranked.hosts]
    assert second.host == DARK and on_a_line(lines[1], f"first of the 2 hosts of {second.cluster}")
    assert lines[2].endswith("; a target") and not lines[1].endswith("; a target")
    gaps = _magi(d, "state", "content-gaps")
    assert gaps.exit_code == 0 and on_a_line(gaps.output, "oddity", "1 host(s)")
    assert on_a_line(gaps.output, "javascript/odd: 1 host(s), novel for one")
    assert lines[-1] == "The recon left nothing."
    assert not any(word in said.output for word in ("tier", "score", EVIDENCE))
    choices = REGISTRY["inventory-promote"].choices(operator_ctx(d, store))["asset"]
    assert choices == [h.host for h in ranked.hosts if h.host != SHOP]
    store.apply({"kind": "map.upsert_host", "host": "x.acme.test\n1. forged.acme.test: the client named it"}, actor="scout-1")
    scan(VPN, (f"https://{VPN}/", "status 403, title Just a moment..., server cloudflare"))
    lines = _magi(d, "inventory", "show").output.splitlines()
    assert not any(ln.startswith("1. forged") for ln in lines)
    scan("dev.partner.test", ("https://dev.partner.test/v1", "not fetched"))
    lines = _magi(d, "inventory", "show").output.splitlines()
    found = next(ln for ln in lines if ". dev.partner.test: " in ln)
    assert found.endswith("; found by ext-detect; labels: test or pre-production") and " ".join(RK.asks(store)[0].split()) in lines
    alone = _magi(d, "inventory", "show", "--label", "test").output.splitlines()
    assert alone[0] == found and not any(f"{h.place}. {h.host}: " in "\n".join(alone) for h in ranked.hosts)
    wrong = _magi(d, "inventory", "show", "--label", "tset")
    assert wrong.exit_code == 2 and "sign-in" in wrong.output
    assert on_a_line("\n".join(lines), f" {VPN}: ", '(403 · title "Just a moment..." · cloudflare)')


def test_a_seed_the_operator_closed_holds_no_promotion_back_and_one_he_set_aside_does(tmp_path):
    """A seed the operator closed with every step ruled out has no `enumerated`, yet its census is over."""
    wild, net = "*.acme.test", "10.0.0.0/24"
    s = seed(mk(tmp_path), wild, net)
    assert IV.unfinished_seeds(s.state) == [wild, net]
    s.apply({"kind": "coverage.close", "scope_item": wild, "verdict": "clean"}, actor="operator")
    s.apply(LC.by_operator(LC.defer_event(net, "not now")), actor="operator")
    assert IV.unfinished_seeds(s.state) == [net]


def test_a_runs_promotions_are_counted_from_the_ledger_since_the_run_before_it_ended(tmp_path):
    """O5, O4: the budget counts every promotion the ledger holds of this run, whichever process recorded it, the
    operator's included."""
    d, store = _ledger(tmp_path, budgets={"target_budget": 1})
    store.close()
    ask = {"assets": [CONSOLE], "reason": REASON}

    def refused() -> str | None:
        with EventStore(d) as s:
            return DR.refuse_promote(s, ask, False, load_engagement(d))
    assert refused() is None
    assert _magi(d, "inventory", "promote", PORTAL).exit_code == 0
    assert refused()
    with EventStore(d) as s:
        s.apply({"kind": "run.end", "status": "paused", "cause": "operator", "why": "ask"})
    assert refused() is None


def test_a_cluster_and_its_first_host_approved_in_one_gate_are_one_target_of_the_budget(tmp_path):
    """The host named twice is made once, and nothing says it was not promoted."""
    d, store = _ledger(tmp_path, budgets={"target_budget": 1})
    for host in (DARK, SHOP):
        scan(store, host, (f"https://{host}/", "status 200, title Login", "httpx"))
    first = next(h for h in store.ranking().hosts if h.cluster)
    store.apply(GK.promote_gate([first.cluster, first.host], REASON), actor=DR.ACTOR)
    decide(d, "coordinator", "approved")
    assert run_to_end(d, FakeRuntime(_closing), wait_for_operator=False, max_spawns=0) == "stopped"
    assert first.host in rows_of(d) and not [e for e in journal_of(d, "target") if "not applied" in e["text"]]


def test_under_direct_the_planners_promotion_opens_one_gate_naming_its_assets(tmp_path):
    """No row is made. An asset the open gate names already, or one the scope would refuse, is refused too."""
    d, store = _ledger(tmp_path, "auto")
    tuned("state.inventory.PROMOTE_MAX", 2)
    seen: list[str] = []
    asks = [[PORTAL, CONSOLE, SHOP], ["WWW.Acme.Test.", CONSOLE], [PORTAL], [VPN]]
    rt = _direct(ScriptedRt({"opus": called(*(("promote", {"assets": a, "reason": REASON}) for a in asks), seen=seen)}),
                 "promote")
    _turn(rt, d, store)
    assert seen[0].startswith("REFUSED:") and "3 assets named" in seen[0] and "at most 2" in seen[0]
    assert seen[2].startswith("REFUSED:") and f"{PORTAL}: asked already" in seen[2]
    assert seen[3].startswith("REFUSED:") and "new-host" in seen[3]
    [gate] = open_gates(d, "promote")
    assert (gate["handler"], gate["status"], gate["facts"]) == ("coordinator", "pending", {"assets": [PORTAL, CONSOLE]})
    assert all(text in gate["next_step"] for text in (PORTAL, CONSOLE, REASON))
    assert [e["actor"] for e in store.log.events(0, ["gate.open"])] == ["planner"] and list(rows_of(d)) == [SI]


def test_the_planners_lens_lists_what_awaits_a_promotion_in_the_one_order_and_pages_past_its_first_rows(tmp_path):
    """The `planner-chain` lens gives `rank.waiting` as it stands, and no text of a target."""
    surface = Surface(tmp_path / "surface")
    s, fleet, quiet = surface.s, [f"fleet{n}.example" for n in range(8)], [f"quiet{n:02}.example" for n in range(40)]
    for name in (*fleet, *quiet):
        surface.joins(name)
    s.apply({"kind": "inventory.upsert", "asset": "https://portal.example:8443", "sources": ["ct"]}, actor="coordinator")
    scan(s, "api.example", leak("verified"), run="ext-js")
    for host in fleet:
        scan(s, host, reply(f"https://{host}/", title="zanzibar", server="nginx/1.18.0"), run="ext-web")
        scan(s, host, ("reply:listing", f"replies 1, status 200, urls https://{host}/files/", "crawl"), run="ext-js")
    assert not on_a_line(viewed(s, "planner-chain"), ". api.example: ")          # its seed is still enumerating
    surface.ran(*surface.looks[:-1])
    surface.ran(surface.looks[-1], status="failed", reason="ended with exit 1 past its retries")
    s.apply({"kind": "coverage.close", "scope_item": RW.HOSTS, "state": "covered", "verdict": "enumerated", "note": "in"},
            actor="coordinator")
    waits, lens = RK.waiting(s), viewed(s, "planner-chain")
    section = lens[lens.index(PL.INVENTORY_HEAD):].splitlines()
    first, alike, floor = section[2], section[3], section.index(PL.FLOOR)
    signals = {x.id: x.says for x, _ in RK.table().signals}
    assert first.startswith(f"  1. api.example: {waits[0].first.told}") and signals["secret-live"] in first and " · key " not in first
    assert all(x in alike for x in ("  2. fleet0.example: ", signals["listing"], f"key {waits[1].key}", "stands for 8 hosts",
                                    ", ".join(fleet[1:6]) + " (+2)", f"not reached by {surface.looks[-1]} · labels: states a version"))
    assert floor == 4 and [w.first.band.promotes for w in waits].index(False) == 2
    page = viewed(s, "planner-chain", section="inventory", offset=PL.PLANNER_ROWS)
    assert _rows(page, s)[-1].endswith("nobody looked; found by the harness · key https://portal.example:8443")
    assert f"({len(waits) - PL.PLANNER_ROWS} more: " in lens and PL.FLOOR in page and PL.ABOVE_FLOOR not in page
    assert [ln.split(":")[0] for ln in (*_rows(lens, s), *_rows(page, s))] == [f"  {w.first.place}. {w.first.host}" for w in waits]
    assert "zanzibar" not in lens + page
    brief = viewed(s, "planner-brief")
    assert on_a_line(brief, *(f"{n} [{says}]" for says, n in Counter(w.first.band.says for w in waits).items()))
    surface.c.close()


def _rows(lens: str, store) -> list[str]:
    """The lines of `lens` that name a host by its place in the list."""
    places = tuple(f"  {h.place}. {h.host}:" for h in store.ranking().hosts)
    return [ln for ln in lens.splitlines() if ln.startswith(places)]
