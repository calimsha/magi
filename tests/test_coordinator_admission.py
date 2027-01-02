"""Admission: what makes a host a target. The work's default (`map` or `inventory`), the engagement's own, the store
that reads it, and a decision on an inventory row the operator set aside."""

import asyncio
from dataclasses import replace

import pytest
from fixtures.commands import operator_ctx
from fixtures.content import with_profiles
from fixtures.coordinator import (
    CLEAN,
    FakeRuntime,
    calls_of,
    coordinator,
    decide,
    drive_ticks,
    handback,
    handler_script,
    on_row,
    open_gates,
    run_coordinator,
    scope_values,
    scout_script,
)
from fixtures.engyaml import amend_engagement, engagement_model, scoped, text_of
from fixtures.frozen import frozen_cfg
from fixtures.ledger_seed import as_worker, helper_session, journal_of, promoted, row_of, rows_of
from fixtures.pipelines import ships
from fixtures.pod import FakePod
from fixtures.profiles import profiles, variant

from magi.commands import CommandError, execute
from magi.coordinator import gate_kinds as GK
from magi.coordinator import ordering as OR
from magi.coordinator import seeding as SD
from magi.coordinator import targets as TG
from magi.engagement.loader import load_engagement, sync_ledger
from magi.engagement.profile import check_against_profiles
from magi.engagement.settings import SettingError, change_settings, get_effective
from magi.mcp import worker as W
from magi.mcp.recording import ran
from magi.mcp.refusal import ToolRefused
from magi.mcp.tools_pipelines import PipelineTools
from magi.state import EventStore
from magi.state import facets as FC
from magi.state import gates as GT
from magi.state import goals as GL
from magi.state import inventory as IV
from magi.state import lifecycle as LC
from magi.state import not_tested as NT
from magi.state import rows as RW
from magi.state import tracks as TR
from magi.state.fold.control import recorded_settings

WILD = "*.acme.test"
STAGES = {"skill": "external-methodology", "refs": ["asm-inventory"],
          "objective_inventory": ["passive {item}", "class {item}", "census {item}"],
          "stop_inventory": ["names recorded", "names classed", "names probed"]}


@pytest.mark.parametrize(("pair", "mode", "why"), [
    ("pentest/client", "supervised", None), ("bug-bounty/program", "auto", None), ("pentest/lab", "supervised", None),
    ("external-surface/own", "auto", None), ("pentest/lab", "ctf", "set --mode supervised or --mode auto"),
    ("code-audit/client", "supervised", "covers components"), ("osint/own", "supervised", "covers subjects")])
def test_an_inventory_stands_on_host_coverage_in_a_mode_that_makes_no_target_of_the_map(pair, mode, why):
    """`admission: inventory`, from engagement.yaml or the work's file, is refused on work that covers no hosts and in ctf,
    naming the modes that take it."""
    scope = {"in": [{"kind": "repo", "value": "/workspace/src/app"} if pair.startswith("code") else
                    {"kind": "domain", "value": "acme.test"}]}
    prof = profiles(pair)
    for eng, (work, owner) in ((engagement_model(pair, "e", mode=mode, admission="inventory", scope=scope), prof),
                               (engagement_model(pair, "e", mode=mode, scope=scope), variant(prof, admission="inventory"))):
        problems = [p for p in check_against_profiles(eng, work, owner) if p.startswith("admission")]
        assert (problems == []) if why is None else (len(problems) == 1 and why in problems[0]), problems


def test_admission_is_the_works_default_and_an_engagement_setting_refused_where_it_cannot_stand(tmp_path):
    cfg = frozen_cfg()
    d = scoped(tmp_path / "c", [("domain", WILD)], type_="client")
    s = EventStore(d)
    assert (get_effective(d, cfg).value("admission"), get_effective(d, cfg).get("admission").origin) == ("inventory", "scope")
    change_settings(d, s, {"admission": "map"}, cfg=cfg)
    assert get_effective(d, cfg).get("admission").origin == "engagement"
    change_settings(d, s, {"admission": "inventory"}, cfg=cfg)
    eff = get_effective(d, cfg)
    assert (eff.value("admission"), eff.get("admission").origin) == ("inventory", "engagement")
    assert recorded_settings(s)["admission"] == "inventory"
    lab = scoped(tmp_path / "l", [("host", "10.0.0.5")], mode="ctf")
    with pytest.raises(SettingError, match="admission"):
        change_settings(lab, EventStore(lab), {"admission": "inventory"}, cfg=cfg)
    assert get_effective(lab, cfg).value("admission") == "map"


@pytest.mark.parametrize(("held", "key"), [({"mode": "supervised"}, "mode"),
                                           ({"mode": "ctf", "admission": "map"}, "admission")])
def test_a_reset_that_would_leave_an_inventory_in_a_mode_that_scopes_itself_is_refused(tmp_path, held, key):
    """A reset of the mode or of the admission that would leave an inventory in ctf is refused, and the file and ledger
    keep what they held."""
    d = amend_engagement(scoped(tmp_path, [("domain", WILD)], type_="external-surface/lab"), **held)
    with EventStore(d) as s:
        sync_ledger(d, s, cfg=frozen_cfg())
        was, mode, head = text_of(d), s.state["engagement"]["mode"], s.state["last_seq"]
        assert mode == held["mode"]
        with pytest.raises(CommandError, match="admission: in ctf mode"):
            execute(replace(operator_ctx(d, s), cfg=frozen_cfg), "reset", {"key": key}, confirm="yes")
        assert (text_of(d), s.state["engagement"]["mode"], s.log.events(head)) == (was, mode, [])


def test_a_works_own_inventory_admission_is_recorded_for_the_store_that_reads_it(tmp_path, monkeypatch):
    """A kind of work that admits by the inventory, on an engagement that sets nothing: the first sync records the
    value in force, since the store reads an unrecorded admission as `map`."""
    d = scoped(tmp_path, [("domain", WILD)], type_="client")
    with_profiles(monkeypatch, variant(profiles("client"), admission="inventory"))
    with EventStore(d) as s:
        assert IV.recorded_admission(s.log.events(kinds=("setting.set",))) == "map"
        sync_ledger(d, s, cfg=frozen_cfg())
        assert IV.recorded_admission(s.log.events(kinds=("setting.set",))) == "inventory"
        assert sync_ledger(d, s, cfg=frozen_cfg()) == []


SMALL, FIRST, SECOND = "10.0.0.0/28", "10.0.0.3", "10.0.0.9"


def _small_range(tmp_path, type_: str, mode: str, *answers) -> tuple:
    """(engagement dir, `run`) over scope SMALL, scouts answering `answers` in order. `run()` runs a new coordinator that
    does not wait for the operator: (outcome, hosts its handlers worked)."""
    d = scoped(tmp_path, [("cidr", SMALL)], type_=type_, mode=mode)

    def run() -> tuple[str, set[str]]:
        rt = FakeRuntime(scout_script(*answers)[0])
        c = coordinator(d, rt, wait_for_operator=False)
        c.cfg["coordinator"]["default_objectives"]["cidr"] = STAGES
        out = run_coordinator(c)
        return out, {TR.host_of(si) for si in calls_of(rt, "handler", "scope_item")}
    return d, run


def _targets(d) -> set[str]:
    """The hosts and networks the rows of `d` are of."""
    return {TR.host_of(si) for si in rows_of(d)}


def _found(call: dict) -> dict:
    """A scout's answer that maps FIRST and SECOND, live hosts of SMALL, and records them in its inventory."""
    return handback("two hosts answer", emit=[e for h in (FIRST, SECOND) for e in (
        {"kind": "map.upsert_host", "host": h, "ports": ["22/tcp:ssh"]},
        {"kind": "inventory.upsert", "asset": h, "cls": "in", "evidence": "a scope.in entry", "live": True})])


def test_a_clients_small_range_admits_by_its_inventory_and_its_run_ends_at_the_operators_checkpoint(tmp_path):
    """A client's /28 admits by its inventory: no target and no split gate, a pause at the operator's checkpoint
    (ADR-0038), then only the promoted host is worked."""
    d, run = _small_range(tmp_path, "client", "auto", handback("ok"), handback("ok"), _found)
    assert run() == ("paused", set())
    assert [(si, r["state"], r["verdict"]) for si, r in rows_of(d).items()] == [(SMALL, "covered", "enumerated")]
    [asked] = open_gates(d, None)
    assert GK.INVENTORY.of(asked) and asked["status"] == "pending"
    with EventStore(d) as s:
        promoted(s, load_engagement(d), FIRST)
    decide(d, "coordinator", "approved", asked["next_step"])
    assert run() == ("done", {FIRST}) and _targets(d) == {SMALL, FIRST}


def test_a_track_set_aside_for_its_networks_inventory_is_settled_by_the_record_and_no_other_by_its_note(tmp_path):
    """The lead's row the pass sets aside, its network now admitted by inventory, meets the coverage goal; a row the
    coordinator set aside for another reason does not, whatever its note says."""
    d, run = _small_range(tmp_path, "client", "auto", handback("ok"), handback("ok"), handback("ok"))
    with EventStore(d) as s:
        s.apply({"kind": "coverage.seed", "items": [SMALL]}, actor="coordinator")
        s.apply({"kind": "lead.add", "scope_item": SMALL, "topic": "other", "claim": "the backup host answers", "saw": "a reply to a probe"},
                actor="operator")
        slug = TR.lead_slug(s.state["findings"][-1]["id"])
        s.apply({"kind": "coverage.tracks", "scope_item": SMALL, "tracks": [slug]}, actor="coordinator")
    run()
    track = TR.track_key(SMALL, slug)
    with EventStore(d) as s:
        row = row_of(d, track)
        assert (row["state"], row["verdict"]) == ("deferred", "not_reached") and "whose work is its inventory" in row["note"]
        assert row_of(d, SMALL)["state"] == "covered" and GL.covered(s.state)
        s.apply(LC.defer_event(track, row["note"]), actor="coordinator")
        assert not GL.covered(s.state)


PRIVATE, PUBLIC = "10.0.0.0/24", "198.51.100.0/24"


FOUND = ["ext-passive", "ext-brute", "ext-dork", "ext-leaks"]          # a domain's names, each step where the operator lets it


@pytest.mark.parametrize(("brute", "key", "orgs", "token", "wild", "listed"), [
    ("off", False, [], True, ["ext-passive"], []),
    ("curated", False, [], True, ["ext-passive", "ext-brute"], []),
    ("off", True, [], False, ["ext-passive", "ext-dork"], ["ext-dork"]),
    ("off", False, ["acme"], False, ["ext-passive", "ext-leaks"], ["ext-leaks"]),
    ("permutations", True, ["acme"], True, FOUND, ["ext-dork", "ext-leaks"])])
def test_a_seed_opens_the_step_of_a_search_only_where_the_operator_let_it_or_asked_for_it(
        tmp_path, monkeypatch, brute, key, orgs, token, wild, listed):
    """An organization listed asks for the search of GitHub, its token set or not; a token alone asks for nothing. A list of
    names has no brute force. A network is swept where it is private, and nothing is asked about its name."""
    for var, on in (("MAGI_SERPAPI_KEY", key), ("MAGI_GITHUB_TOKEN", token)):
        monkeypatch.setenv(var, "set") if on else monkeypatch.delenv(var, raising=False)
    d = amend_engagement(scoped(tmp_path, [("domain", WILD), ("cidr", PRIVATE), ("cidr", PUBLIC), *NAMING], type_="external-surface/client"),
                         checklists=None, admission="inventory", scope=lambda was: {**was, "names": "public"},
                         roe={"scan": {"brute_force": brute, "never": []}, "sources": {"github_orgs": orgs}})
    c = coordinator(d, FakeRuntime(scout_script()[0]))
    SD.seed(c)
    c.scan_checklists()

    def held() -> dict[str, list[str]]:
        return {si: [n for f in FC.of(r) if (n := f["decl"]["run"]) in (*FOUND, "int-sweep") and f.get("state") != FC.WITHDRAWN]
                for r in c.store.state["coverage"] if (si := r["scope_item"]) in (WILD, PRIVATE, PUBLIC, RW.HOSTS)}
    assert held() == {WILD: wild, PRIVATE: ["int-sweep"], PUBLIC: [], RW.HOSTS: listed}
    amend_engagement(d, roe=lambda was: {**was, "sources": {"github_orgs": [] if orgs else ["acme"]}})       # as the run goes
    asyncio.run(drive_ticks(c, 1))
    assert {si for si, names in held().items() if "ext-leaks" in names} == (set() if orgs else {WILD, RW.HOSTS})
    amend_engagement(d, scope=lambda was: {**was, "names": "internal"})
    asyncio.run(drive_ticks(c, 1))
    assert held() == {WILD: ["ext-brute"] if "ext-brute" in wild else [], PRIVATE: ["int-sweep"], PUBLIC: [], RW.HOSTS: []}
    c.close()


@pytest.mark.parametrize(("pair", "names"), [("external-surface/client", "public"), ("external-surface/client", None), ("red-team/client", None)])
def test_a_seed_opens_the_census_steps_that_fit_it_and_a_red_team_sweeps_a_private_network_alone(tmp_path, pair, names):
    """Each seed opens the shipped census steps that fit its kind, a red team's the sweep of a private network alone; beside a private network, names not
    said public get no step that asks a third party."""
    d = amend_engagement(scoped(tmp_path, [("domain", WILD), ("cidr", PRIVATE), ("cidr", PUBLIC), *NAMING], type_=pair),
                         checklists=None, admission="inventory", scope=lambda was: {**was, **({"names": names} if names else {})})
    c = coordinator(d, FakeRuntime(scout_script()[0]))
    SD.seed(c)
    c.scan_checklists()
    held = {r["scope_item"]: [f["decl"] for f in FC.of(r)] for r in c.store.state["coverage"]}
    c.close()
    asks = lambda runs: runs if names else [n for n in runs if n not in ("ext-passive", "ext-archive", "ext-tenant")]
    assert {si: [x["run"] for x in held[si]] for si in (WILD, PRIVATE, PUBLIC, RW.HOSTS)} == ({
        WILD: asks(["ext-passive", "ext-archive", "ext-tenant", "ext-web", "ext-tls", "ext-js", "ext-mail", "ext-mail-probe", "ext-archive-check",
               "ext-auth-surface", "ext-detect", "ext-takeover", "ext-exposed"]),
        PRIVATE: ["int-sweep", "int-ports", "ext-web", "ext-tls", "int-smb", "int-ssh", "int-ldap", "ext-detect", "int-detect"],
        PUBLIC: ["ext-ports", "ext-web", "ext-tls", "ext-js", "int-ssh", "ext-auth-surface", "ext-detect", "ext-takeover",
                 "ext-exposed"],
        RW.HOSTS: asks(["ext-resolve", "ext-archive", "ext-tenant", "ext-ports", "ext-web", "ext-tls", "ext-js", "ext-archive-check",
                        "int-ssh", "ext-auth-surface", "ext-detect", "ext-takeover", "ext-exposed"])}
        if pair == "external-surface/client" else {WILD: [], PRIVATE: ["int-sweep"], PUBLIC: [], RW.HOSTS: []})


NAMED, ON_URL, ONE = "portal.other.test", "shop.other.test", "192.0.2.7"
NAMING = [("host", NAMED), ("url", f"https://{ON_URL}/app"), ("cidr", f"{ONE}/32")]


def _assets(d) -> set[str]:
    with EventStore(d) as s:
        return {host for host, _live in s.inventory.seen()}


def test_the_hosts_an_inventory_engagement_names_are_the_members_of_one_seed_and_a_promoted_one_a_target(tmp_path):
    """The hosts scope.in names make one row beside the wildcard's, each closed on its inventory; only a host the operator
    promotes gets a row of its own and is worked."""
    d = scoped(tmp_path, [("domain", WILD), *NAMING], type_="client", mode="auto")
    rt = FakeRuntime(scout_script(handback("ok"))[0])
    c = coordinator(d, rt, wait_for_operator=False)
    SD.seed(c)
    assert set(rows_of(d)) == {WILD, RW.HOSTS} and _assets(d) == {NAMED, ON_URL, ONE}
    seed_of = IV.open_seeds(c.store.state)
    assert [seed_of(a) for a in (NAMED, f"https://{ON_URL}/login", ONE, "x.acme.test", "x.other.test")] == [
        RW.HOSTS, RW.HOSTS, RW.HOSTS, WILD, None]
    assert run_coordinator(c) == "paused" and calls_of(rt, "handler") == []
    assert {si: r["verdict"] for si, r in rows_of(d).items()} == {WILD: "enumerated", RW.HOSTS: "enumerated"}
    [asked] = open_gates(d, None)
    with EventStore(d) as s:
        promoted(s, load_engagement(d), ON_URL)
        assert s.verify()
    decide(d, "coordinator", "approved", asked["next_step"])
    rt = FakeRuntime(scout_script(handback("ok"))[0])
    assert run_coordinator(coordinator(d, rt, wait_for_operator=False)) == "done"
    assert _targets(d) == {WILD, RW.HOSTS, ON_URL}
    assert {TR.host_of(si) for si in calls_of(rt, "handler", "scope_item")} == {ON_URL}


def test_a_promoted_named_host_holds_a_hosts_first_look_and_the_code_and_the_order_of_the_url_that_names_it(tmp_path):
    """A host promoted from a URL entry gets a host's steps and none of a census, the entry's repository as source and the
    entry's `after`."""
    repo = "github.com/acme/shop"
    d = amend_engagement(scoped(tmp_path, [("domain", WILD), ("repo", repo)], type_="client"), checklists=None,
                         scope=lambda s: {**s, "in": [*s["in"], {"kind": "url", "value": f"https://{ON_URL}/app",
                                                                 "code": repo, "after": [repo]}]})
    c = coordinator(d, FakeRuntime(scout_script()[0]))
    SD.seed(c)
    assert set(rows_of(d)) == {WILD, RW.HOSTS, repo}
    promoted(c.store, load_engagement(d), ON_URL)
    c.scan_checklists()
    st = c.store.state
    held = {f["decl"]["declared"].split("/")[0] for f in FC.of(row_of(d, ON_URL)) if FC.declared(f)}
    assert held and "external-methodology" not in held
    assert TR.code_of(st, ON_URL) == repo and OR.waiting(c) == {ON_URL: [repo]} and OR.held(c, repo) == [f"https://{ON_URL}/app"]
    c.close()


def test_the_same_scope_by_the_map_makes_each_named_host_a_target_and_no_asset(tmp_path):
    d = amend_engagement(scoped(tmp_path, [("domain", WILD), *NAMING], type_="client", mode="auto"), admission="map")
    rt = FakeRuntime(scout_script()[0])
    assert run_coordinator(coordinator(d, rt, wait_for_operator=False)) == "done"
    named = {value for _kind, value in NAMING}
    assert set(rows_of(d)) == {WILD, *named} and _assets(d) == set()
    assert named <= set(calls_of(rt, "handler", "scope_item"))


def test_a_special_address_a_url_names_is_seeded_as_nothing_by_the_inventory(tmp_path):
    d = scoped(tmp_path, [("domain", WILD), ("url", "http://127.0.0.1:8080/")], type_="client")
    c = coordinator(d, FakeRuntime(scout_script()[0]))
    SD.seed(c)
    c.close()
    assert set(rows_of(d)) == {WILD} and _assets(d) == set()
    assert any("127.0.0.1" in j["text"] for j in journal_of(d, "target"))


def test_a_host_added_to_an_inventory_engagement_joins_the_named_hosts_and_the_map_makes_each_a_target(tmp_path):
    """A host added to a running inventory engagement joins the named hosts' row as an asset; admission set to `map` makes
    each a target and splits the row, with no scout sent to it."""
    d = scoped(tmp_path, [("domain", WILD)], type_="client")
    rt = FakeRuntime(scout_script(handback("ok"))[0])
    c = coordinator(d, rt, wait_for_operator=False)
    asyncio.run(drive_ticks(c, 1))
    for n, host in enumerate((NAMED, ON_URL), 1):
        execute(replace(operator_ctx(d, c.store), cfg=frozen_cfg), "scope add", {"section": "in", "entry": host})
        TG.place_mapped(c)
        assert set(rows_of(d)) == {WILD, RW.HOSTS} and len(_assets(d)) == n
    head = c.store.state["last_seq"]
    TG.place_mapped(c)
    assert c.store.state["last_seq"] == head
    change_settings(d, c.store, {"admission": "map"}, cfg=frozen_cfg())
    asyncio.run(drive_ticks(c, 2))
    rows = rows_of(d)
    assert {rows[h]["parent"] for h in (NAMED, ON_URL)} == {RW.HOSTS} and LC.decomposed(rows[RW.HOSTS])
    assert RW.HOSTS not in calls_of(rt, "scout", "scope_item") and c.store.verify()
    c.close()


@pytest.mark.parametrize(("choice", "target"), [("vhost", False), ("target", True)])
def test_a_reported_host_is_an_asset_of_an_inventory_engagement_unless_the_operator_makes_it_a_target(
        tmp_path, choice, target):
    """A handler reports a host out of scope through a `new-host` gate. Approved as a name of the scope it joins the scope
    and the inventory, a member of the named hosts' row, and no row is made for it; approved as a target it is promoted."""
    host = "api.partner.test"
    d = scoped(tmp_path, [("domain", WILD), ("host", NAMED)], type_="client")
    script, _ = handler_script({"status": "parked", "gate": ("new-host", "named in the bundle", host)}, CLEAN)
    c = coordinator(d, FakeRuntime(script), wait_for_operator=False)
    SD.seed(c)
    promoted(c.store, load_engagement(d), NAMED)
    asyncio.run(drive_ticks(c, 6))
    decide(d, NAMED, "approved", choice=choice)
    asyncio.run(drive_ticks(c, 2))
    assert host in scope_values(d) and host in IV.named_hosts(c.store.state) and host in _assets(d)
    assert _targets(d) == {WILD, RW.HOSTS, NAMED} | ({host} if target else set())
    [told] = c.store.log.events(kinds=("gate.decide",))
    assert ("queued as its own target" in told["outcome"]) is target
    c.close()


def test_a_bare_domain_of_an_engagement_that_works_by_the_map_holds_no_census_step(tmp_path):
    """`domain: acme.test` under the map is a target worked as named: its row holds a host's steps and no seed's, so no
    census pipeline runs on it."""
    d = amend_engagement(scoped(tmp_path, [("domain", "acme.test")], type_="client"), checklists=None)
    c = coordinator(d, FakeRuntime(scout_script()[0]))
    SD.seed(c)
    c.scan_checklists()
    held = [f["decl"]["declared"] for r in c.store.state["coverage"] for f in FC.of(r)]
    c.close()
    assert held and not [x for x in held if x.startswith("external-methodology/")]


@pytest.mark.parametrize("mode", ["ctf", "supervised"])
def test_a_flag_hunts_small_range_stays_by_the_map(tmp_path, mode):
    """A flag hunt's /28, in the mode that scopes itself and in one that does not: every live host its scout mapped is a
    target worked in the same run, and nothing asks about an inventory."""
    d, run = _small_range(tmp_path, "lab", mode, _found)
    assert run() == ("done", {FIRST, SECOND}) and _targets(d) == {SMALL, FIRST, SECOND}
    assert open_gates(d, None) == []


def test_a_one_address_network_of_a_client_is_a_host_worked_as_named(tmp_path):
    """A client's /32 is the host it names: its row takes a handler, no census runs on it and no checkpoint asks."""
    d = scoped(tmp_path, [("cidr", f"{FIRST}/32")], type_="client", mode="auto")
    rt = FakeRuntime(scout_script()[0])
    assert run_coordinator(coordinator(d, rt, wait_for_operator=False)) == "done"
    assert set(calls_of(rt, "handler", "scope_item")) == {f"{FIRST}/32"} and calls_of(rt, "scout") == []
    assert open_gates(d, None) == []


NET = "10.0.0.0/24"
LOGIN = "ext-default-login"                    # the pipeline gated on default credentials whose gate these scouts ask
LOGIN_STEP = GT.pipeline_step(LOGIN, NET)


class _JobsPod(FakePod):
    """A `FakePod` that starts no job but records it: `jobs` holds the command of each start."""

    def __init__(self) -> None:
        super().__init__()
        self.jobs: list[str] = []

    def job_start(self, command: str, cwd: str = "/workspace", worker_id: str = "operator", label: str = "") -> str:
        self.jobs.append(command)
        return f"j{len(self.jobs)}"


class _LoginRuns:
    """A client engagement by inventory over `NET` with default credentials gated (`d`), the pod its coordinators and
    scouts reach (`pod`) and the coordinator of the current run (`c`)."""

    def __init__(self, tmp_path, monkeypatch) -> None:
        self.pod = _JobsPod()
        monkeypatch.setattr(W, "make_exec", lambda *a, **k: self.pod)
        self.d = amend_engagement(scoped(tmp_path, [("cidr", NET)], type_="client"), admission="inventory",
                                  roe=lambda roe: {**(roe or {}), "scan": {"default_credentials": "gated"}})

    def run(self, *scouts) -> list[dict]:
        """A run of a new coordinator over the ledger, as a restart builds one, started with `--no-wait`, whose scout
        sessions answer `scouts` in order: the scout sessions it served."""
        rt = FakeRuntime(scout_script(*scouts)[0])
        self.c = coordinator(self.d, rt, pod=self.pod, wait_for_operator=False)
        self.c.cfg["coordinator"]["default_objectives"]["cidr"] = STAGES
        run_coordinator(self.c)
        assert calls_of(rt, "handler") == []
        return calls_of(rt, "scout")

    def start(self, call: dict) -> bool:
        """Scout session `call` starts LOGIN on NET once the census recorded a Jenkins there; returns whether the run
        started, and records a started job's end."""
        c, store, jobs = self.c, EventStore(self.d), len(self.pod.jobs)
        helper_session(store, "scout", call["scope_item"], call["worker_id"])
        ships(store, NET, "10.0.0.30", "http://10.0.0.30:8080")
        ctx = W.worker_context(c.eng, c.work, c.owner, c.cfg, store, c.eng_dir, worker_id=call["worker_id"], role="scout",
                               scope_item=call["scope_item"], container="pod", skills=c.rt.skills)
        try:
            PipelineTools(ctx).pipeline_start(LOGIN, NET)
        except ToolRefused:
            return False
        assert len(self.pod.jobs) == jobs + 1 and ran(ctx, LOGIN, NET, "ended", job=f"j{jobs + 1}", code=0) is None
        return True

    def starts(self, call: dict) -> dict:
        """A census session that starts LOGIN on NET, then hands back."""
        assert self.start(call)
        return handback("default logins tried")

    def gates(self) -> list[tuple[str, str]]:
        """(handler, status) of each open `pipeline` gate."""
        return [(g["handler"], g["status"]) for g in open_gates(self.d, "pipeline")]

    def spent(self) -> tuple[list[str], int]:
        """The steps whose approval a `gate.use` spent, and the approvals of LOGIN's gate on NET's row no run has."""
        with EventStore(self.d) as s:
            return ([e["next_step"] for e in s.log.events(kinds=(GT.USE,))],
                    GT.recorded(s, lambda h: h.run_approval(NET, LOGIN_STEP))[0])

    def enumerated(self) -> bool:
        """Whether NET's row is closed on its inventory."""
        row = row_of(self.d, NET)
        return (row["state"], row["verdict"]) == ("covered", "enumerated")


CLOSED, RUNNING, STARTED = "once its census closed the row", "while its asker runs", "and its asker starts it then"


def test_g4_a_decision_on_an_inventory_row_set_aside_stays_decided_until_its_next_scout_is_told_it(
        tmp_path, monkeypatch):
    """G4: an approval on a set-aside inventory row stays on its gate until the row's next scout is sent it, whose recorded
    read names it and ends the gate."""
    rig = _LoginRuns(tmp_path, monkeypatch)

    def asks(call: dict) -> dict:
        with EventStore(rig.d) as s:
            helper_session(s, "scout", NET, call["worker_id"])
            as_worker(s, GT.pipeline_gate(NET, LOGIN, NET, ["10.0.0.30:8080"]), f"worker:{call['worker_id']}")
        return handback("no route", blocked_on="the lab VPN profile")

    rig.run(handback("ok"), asks)
    [vpn] = [g["next_step"] for g in open_gates(rig.d, "operator") if GK.TARGET_BLOCK.of(g)]
    decide(rig.d, NET, "denied", vpn)
    decide(rig.d, NET, "approved", LOGIN_STEP)
    assert rig.run() == [] and rig.gates() == [(NET, "approved")]
    assert row_of(rig.d, NET)["state"] == "deferred"
    on_row(rig.d, "reopen", NET)
    [scout, census] = rig.run(handback("done"))
    assert [x["objective"].count("APPROVED") for x in (scout, census)] == [1, 0] and rig.gates() == []
    with EventStore(rig.d) as s:
        assert [(e["worker_id"], list(e["told"])) for e in s.log.events(kinds=("session.read",)) if e["told"]] == [
            (f"worker:{scout['worker_id']}", [LOGIN_STEP])]


@pytest.mark.parametrize("pair", ["flag-hunt/lab", "red-team/client", "pentest/client"])
def test_a_network_worked_by_the_map_holds_the_sweep_of_a_private_range_and_no_census(tmp_path, pair):
    d = amend_engagement(scoped(tmp_path, [("cidr", PRIVATE), ("cidr", PUBLIC), ("domain", WILD)], type_=pair), checklists=None, admission="map")
    c = coordinator(d, FakeRuntime(scout_script()[0]))
    SD.seed(c)
    c.scan_checklists()
    held = {r["scope_item"]: [f["decl"].get("run") for f in FC.of(r)] for r in c.store.state["coverage"]}
    c.close()
    assert held == {PRIVATE: ["int-sweep"], PUBLIC: [], WILD: []}


def test_a_range_whose_lead_names_no_target_is_set_aside_as_a_split_one_and_the_lead_is_told_as_not_tested(tmp_path):
    """No handler works a network, so a lead left there would keep the run from ever covering its scope."""
    def found(call: dict) -> dict:
        lead = {"kind": "lead.add", "scope_item": SMALL, "claim": "a panel answers", "saw": "a login page", "site": "/panel", "host": "10.99.0.9"}
        return {**(got := _found(call)), "emit": [*got["emit"], lead]}
    d, run = _small_range(tmp_path, "lab", "ctf", found)
    assert run() == ("done", {FIRST, SECOND})
    with EventStore(d) as s, s.borrowed() as (st, mp):
        row = row_of(d, SMALL)
        assert (row["state"], row["verdict"], LC.decomposed(row)) == ("deferred", "not_reached", True) and GL.covered(st)
        assert [p.id for p in NT.not_tested(s, st, mp).leads[1]] == ["F-001"]
