"""The recon steps of a row's checklists open before anything works the row: its first session's brief lists them,
a scout's on a row it maps, whose handler takes what is left, and its handler's on a host
(`coordinator/checklists.py`, `state/views/spawn.py`)."""
from __future__ import annotations

import re
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
from fixtures.checklists import Coord, corpus, decl, scan
from fixtures.coordinator import (
    NET,
    SI,
    FakePlanner,
    FakeRuntime,
    coordinator,
    handback,
    handler_script,
    own_cfg,
    result_read,
    run_coordinator,
    scout_script,
    steer,
)
from fixtures.engyaml import amend_engagement, new_engagement, scaffolded
from fixtures.ledger_seed import REPO, audited, mk, private, row
from fixtures.pipelines import settled_look

from magi.coordinator import driver as DV
from magi.coordinator.loop import Coordinator
from magi.state import facets as FC
from magi.state import pipeline_runs as RN
from magi.state.views import spawn as SP

DOMAIN = "shop.lab"                 # a web domain under its bare name: a scout maps it, and it holds a host's steps
CERTIFICATE = "tls:443=issuer R11, subject-cn acme.test"
NGINX = {"port": 80, "proto": "tcp", "state": "open", "service": "http", "product": "nginx", "version": "1.24.0"}
DNS = {"port": 53, "proto": "udp", "state": "open", "service": "dns", "product": "dnsmasq", "version": "2.80"}
SAID = "try the console on 9000 first"


def _lab(tmp_path: Path, *entries: tuple[str, str], mode: str = "ctf") -> Path:
    """An engagement on `entries` (default the host SI) with two shipped checklists in force."""
    return scaffolded(tmp_path, "lab", mode, checklists=["lab-methodology", "internal-methodology"],
                      scope={"in": [{"kind": k, "value": v} for k, v in entries or (("host", SI),)]})


def _open(d: Path, si: str = SI) -> dict[str, dict]:
    """Row `si`'s open declared recon facets, by id."""
    with private(d) as s:
        return {f["id"]: f for f in SP.open_recon(*s.snapshot(), si)}


def _brief(d: Path, role: str, si: str = SI) -> str:
    """What a session of `role` on `si` that names no facet is sent of its row."""
    with private(d) as s:
        return SP.spawn_brief(*s.snapshot(), si, role) if role == "scout" else SP.stage_brief(*s.snapshot(), si)[0]


def _told(call: dict) -> str:
    """What a session's first prompt and its first tool result carry beside its row's brief."""
    return "\n".join((call["objective"], call["extra"], result_read(call["steer_claim"]) or ""))


def _nothing(call: dict) -> dict:
    return handback("mapped")


def _run(d: Path, scout: Callable[[dict], dict] = _nothing, handler: Callable[[dict], Any] = lambda call: None,
         held: list[Coordinator] | None = None) -> None:
    """A run of `d`, `scout` answering its scouts and `handler` seeing the first handler session. What either raises
    is raised here, since the coordinator takes a session that raises for a failed one."""
    clean, seen, raised = scout_script(scout)[0], [], list[Exception]()

    def script(role: str, call: dict) -> dict:
        try:
            if role == "handler" and not seen:
                seen.append(call)
                handler(call)
            return clean(role, call)
        except Exception as e:
            raised.append(e)
            raise
    rt = FakeRuntime(script)
    own_cfg(rt).setdefault("coordinator", {}).update(planner_session="direct", planner_directs=["steer"])
    c = coordinator(d, rt, wait_for_operator=False, planner=FakePlanner())
    if held is not None:
        held.append(c)
    run_coordinator(c)
    if raised:
        raise raised[0]
    assert seen


def test_a_scouts_brief_gives_its_rows_open_recon_steps_whole_and_the_handler_has_what_is_left(tmp_path):
    """The steps are open before the scout starts, and settling its ending withdraws none of them."""
    d = _lab(tmp_path, ("domain", DOMAIN))
    owed: dict[str, dict] = {}

    def scout(call: dict) -> dict:
        owed.update(_open(d, DOMAIN))
        brief = _brief(d, "scout", DOMAIN)
        assert owed and all(f["id"] in brief and f"do: {f['decl']['do']}" in brief for f in owed.values())
        [udp] = [i for i, f in owed.items() if f["closes"].get("fact") == "udp-open"]
        return handback("mapped", emit=[
            {"kind": "map.upsert_host", "host": DOMAIN, "ports": [NGINX]},
            {"kind": "facet.waive", "scope_item": DOMAIN, "facet": udp, "why": "barred", "reason": "UDP is out of bounds"}])

    def handler(call: dict) -> None:
        left, said, brief = _open(d, DOMAIN), _told(call), _brief(d, "handler", DOMAIN)
        settled = {i for i, f in owed.items()
                   if (f["closes"].get("fact") or f["closes"].get("record")) in ("udp-open", "ports-versioned")}
        assert len(settled) == 2 and left.keys() & owed.keys() == owed.keys() - settled
        assert not any(f"{i} " in said for i in owed)
        assert all(f"{i} " in brief for i in left.keys() & owed.keys()) and not any(f"  - {i} " in brief for i in settled)
    _run(d, scout, handler)
    with private(d) as s:                          # between the scout's end and the handler's start they stand
        assert not list(s.log.events(kinds=("facet.withdraw",)))


def test_a_step_opened_while_the_scout_runs_is_told_to_it_once_and_not_to_the_handler(tmp_path):
    """A port the scout mapped opens steps: its next tool result tells it, again if that one did not reach it, and
    holds none of the row's steers, which the handler reads."""
    d = amend_engagement(_lab(tmp_path / "live", ("domain", DOMAIN)), checklists=["web-recon"])
    late: dict[str, dict] = {}
    held: list[Coordinator] = []

    def scout(call: dict) -> dict:
        read = call["steer_claim"]
        assert read() is None
        steer(d, DOMAIN, SAID, actor="planner")
        with private(d) as s:
            s.apply({"kind": "map.upsert_host", "host": DOMAIN, "ports": [NGINX]})
        held[0].scan_checklists()
        late.update(_open(d, DOMAIN))
        text, settle = read()
        settle(False)
        assert late and result_read(read) == text and read() is None
        assert all(f"{i} " in text for i in late) and SAID not in text
        return handback("mapped")

    def handler(call: dict) -> None:
        said, brief = _told(call), _brief(d, "handler", DOMAIN)
        assert SAID in said and all(f"{i} " in brief and f"{i} " not in said for i in late)
    _run(d, scout, handler, held)


def test_a_host_has_its_recon_steps_open_before_its_handlers_first_session_whose_brief_lists_them(tmp_path):
    """Those its first look's runs did not close. No line of the harness's names them a second time."""
    d = _lab(tmp_path)
    with private(d) as s:
        s.apply({"kind": "map.upsert_host", "host": SI, "ports": [DNS]})
    clean, first = handler_script()[0], list[tuple[dict, str, str]]()

    def script(role: str, call: dict) -> dict:
        if role == "handler" and not first:
            first.append((_open(d), _brief(d, "handler"), _told(call)))
        return clean(role, call)
    run_coordinator(coordinator(d, FakeRuntime(script), wait_for_operator=False))
    [(steps, brief, said)] = first
    closers = {f["closes"].get("fact") or f["closes"].get("record") for f in steps.values()}
    assert "dns-zone" in closers and closers.isdisjoint({"tcp-scan", "udp-open"})
    assert all(f"{i} " in brief and f"{i} " not in said for i in steps)
    with private(d) as s:
        [spawned, *_] = s.log.events(kinds=("handler.spawn",))
        opened = {e["id"]: e["seq"] for e in s.log.events(kinds=("facet.open",))}
    assert all(opened[i] < spawned["seq"] for i in steps)


def test_a_pentests_web_host_has_its_runs_made_before_its_handler_whose_first_brief_holds_what_they_left(
        tmp_path, monkeypatch):
    """No scout starts. The look for virtual hosts may come after the brief."""
    runs, briefs = list[tuple[str, str]](), list[tuple[str, str]]()

    def look(tools: Any, p: Any, subject: str = "", account: str = "", among: int = 1, since: int = 0) -> str:
        runs.append((p.name, subject))
        if p.name == "host-ports":
            tools.ctx.store.apply({"kind": "map.upsert_host", "host": SI, "facts": [f"{CERTIFICATE}, san www.acme.test|nmap"], "ports": [
                NGINX, {**NGINX, "port": 443, "service": "https"}, {"port": 22, "state": "open", "service": "ssh"},
                {"port": 636, "state": "open", "service": "ldap"}]})
        assert p.name == "app-vhosts" or not briefs
        return settled_look(tools, p, subject, account)
    monkeypatch.setattr(DV, "start", look)
    d = amend_engagement(new_engagement(tmp_path / "e", "e", "pentest/client", "auto"),
                         scope={"in": [{"kind": "host", "value": SI}]})

    def scout(call: dict) -> dict:
        raise AssertionError(f"a scout started on {call['scope_item']}")
    _run(d, scout, lambda call: briefs.append((_told(call), _brief(d, "handler"))))
    [(said, brief)] = briefs
    web = ("80/tcp", "443/tcp")
    assert runs[0] == ("host-ports", "") and sorted(runs[1:]) == sorted((n, p) for n in ("app-inputs", "app-react", "app-vhosts") for p in web)
    assert all(runs.index(("app-inputs", p)) < runs.index(("app-react", p)) for p in web)
    with private(d) as s:
        steps = {f["id"]: (f["decl"]["declared"].split("/")[1], f["decl"]["phase"]) for f in FC.of(row(s, SI)) if f.get("decl")}
        tables = RN.tables(s.state, SI)
    assert len(tables) == 7 and all(t in brief for t in tables if not t.startswith("app-vhosts "))
    assert all(p in brief for p in ("80/tcp", "443/tcp", "22/tcp"))
    asked = {name for i, (name, _) in steps.items() if f"  - {i} " in brief}
    # the certificate of 443 is on the map, where the brief shows it; the scan read none of 636
    assert asked >= {"ports-versioned", "self-published", "tls-names", "service-access", "inputs"}
    # the map names no type of business object, so nothing asks about one
    assert asked.isdisjoint({"os-build", "vhosts", "object"}) and "www.acme.test" in brief
    assert not any(f"{i} " in said for i in steps)
    listed = [steps[i][1] for i in re.findall(r"^  - (\S+) ", brief, re.MULTILINE) if i in steps]
    assert listed == sorted(listed, key=("foothold", "recon", "sweep").index)       # what no run covers stands behind the inputs


def test_a_labs_host_is_scanned_on_every_port_and_not_twice_where_that_scan_named_each_product(tmp_path, monkeypatch):
    runs = list[str]()

    def look(tools: Any, p: Any, subject: str = "", account: str = "", among: int = 1, since: int = 0) -> str:
        runs.append(p.name)
        tools.ctx.store.apply({"kind": "map.upsert_host", "host": SI, "ports": [
            {"port": 22, "state": "open", "service": "ssh", "product": "OpenSSH", "version": "9.6"}]})
        return settled_look(tools, p, subject, account)
    monkeypatch.setattr(DV, "start", look)
    _run(_lab(tmp_path))
    assert sorted(runs) == ["host-ports-all", "host-udp"]


@pytest.mark.parametrize(("entry", "admission"), [(("cidr", NET), "map"), (("domain", "corp.example"), "inventory")])
def test_a_container_opens_no_step_for_its_scout(tmp_path, entry, admission):
    d = amend_engagement(_lab(tmp_path, entry, mode="auto"), admission=admission)

    def scout(call: dict) -> dict:
        with private(d) as s:
            seen.append((call["scope_item"], FC.of(row(s, entry[1]))))
        return handback("mapped")
    seen: list[tuple[str, list]] = []
    rt = FakeRuntime(scout_script(scout)[0])
    run_coordinator(coordinator(d, rt, wait_for_operator=False), once=True)
    assert seen[0] == (entry[1], [])
    with private(d) as s:
        assert FC.of(row(s, entry[1])) == []


def test_a_repositorys_recon_steps_are_open_while_it_waits_for_its_scout(tmp_path):
    s = mk(tmp_path)
    audited(s)
    s.apply({"kind": "target.memory", "scope_item": REPO, "rescout": True}, actor="coordinator")
    scan(Coord(s, corpus(tmp_path, {"code": [decl("entry-points")]}, repository=["code"])))
    assert [f["decl"]["declared"] for f in SP.open_recon(*s.snapshot(), REPO)] == ["code/entry-points"]


@pytest.mark.parametrize("actor", ["planner", "operator"])
def test_a_steer_recorded_during_the_scout_is_told_to_the_handler(tmp_path, actor):
    d = _lab(tmp_path, ("domain", DOMAIN))

    def scout(call: dict) -> dict:
        assert call["steer_claim"]() is None
        steer(d, DOMAIN, SAID, actor=actor)
        assert call["steer_claim"]() is None
        return handback("mapped")

    def handler(call: dict) -> None:
        assert SAID in _told(call)
    _run(d, scout, handler)
