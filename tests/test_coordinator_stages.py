"""Handler stages: resume or fresh start, a directed stage's limits, listener booking, the hand-back's next skill, the
first stage, the cleanup waiver, and which row's stage gets a free slot."""
import asyncio
import json
from pathlib import Path
from typing import Any, cast

import pytest
from fixtures.checklists import corpus, decl
from fixtures.content import real_skills, run_content
from fixtures.coordinator import (
    CFG,
    CLEAN,
    SI,
    FakeRuntime,
    calls_of,
    coordinator,
    handback,
    handler_script,
    hold_handlers,
    idle_runtime,
    lab,
    on_row,
    own_cfg,
    run_to_end,
)
from fixtures.engyaml import amend_engagement, scoped
from fixtures.ledger_seed import (
    attempt_event,
    host_lead,
    journal_of,
    lead_rows,
    on_a_line,
    planned,
    ret,
    row_of,
    rows_of,
    seed,
    spawn,
)

from magi.config.defaults import HOST_OBJECTIVE
from magi.engagement.loader import load_work
from magi.ingest import ingest
from magi.runtime.base import Usage
from magi.state import EventStore
from magi.state import staged as SG
from magi.state import tracks as TR
from magi.state.views import viewed


@pytest.mark.parametrize("ending", [
    {"status": "retired", "usage": Usage(context_used=160_000, context_size=200_000)},
    {"status": "error", "error": "turn timeout after 600s", "retired": True}])
def test_a_session_that_ends_retired_or_timed_out_is_not_resumed_the_stage_restarts_fresh(tmp_path, ending):
    d = lab(tmp_path)
    script, _ = handler_script(ending, CLEAN)
    rt = FakeRuntime(script)
    assert run_to_end(d, rt) == "done"
    first, again = calls_of(rt, "handler")
    assert again["resume"] is None and again["resume_kind"] is None
    assert again["objective"] == first["objective"]            # same stage, fresh session
    assert row_of(d)["state"] == "covered"


def test_progress_resets_the_stuck_counter(tmp_path):
    d = lab(tmp_path)
    script, calls = _stage_chain(prefix="next", progress=True, rounds=3)   # a new fact each time: never stuck
    assert run_to_end(d, script) == "done"
    assert all(h["binding"] == "glm" for h in calls), [h["binding"] for h in calls]


def _staged(store, objective: str, **fields) -> None:
    """The planner's stage of SI, `objective` until done (`fields`: its others), as its turn records it."""
    planned(store, SI, objective=objective, stop_condition="done", **fields)


def _told_beside_the_objective(d, **fields) -> list[list[str]]:
    """What each session of SI's directed stage is told beside its objective: the first retires, the run stops, and a
    second run goes on with the stage."""
    s = seed(d, SI)
    s.apply({"kind": "order.add", "text": "no password guessing"}, actor="operator")
    _staged(s, "read the backup share", **fields)
    script, calls = handler_script({"status": "retired"}, CLEAN)
    rt = FakeRuntime(script)
    assert run_to_end(d, rt, max_spawns=1) == "stopped"
    assert run_to_end(d, rt) == "done"
    assert [h["resume"] for h in calls] == [None, None] and {h["objective"] for h in calls} == {"read the backup share"}
    assert EventStore(d).verify()
    return [h["extra"].splitlines() for h in calls]


def test_a_directed_stages_limits_reach_every_fresh_session_of_it_apart_from_the_objective(tmp_path):
    limits = [{"text": "try no password on the share", "source": "O-1"}, {"text": "stay on this host", "source": "scope"}]
    limited, plain = (_told_beside_the_objective(lab(tmp_path / name), **fields)
                      for name, fields in (("limited", {"limits": limits}), ("plain", {})))
    for told, untold in zip(limited, plain, strict=True):
        head, *lines = [x for x in told if x not in untold]
        assert lines == ["- limit (O-1): try no password on the share", "- limit (scope): stay on this host"]
        assert [x for x in told if x and x not in (head, *lines)] == [x for x in untold if x]


def test_planner_needs_port_books_a_listener_and_releases_it_on_close(tmp_path):
    d = lab(tmp_path, pod={"vpn": "lab.ovpn"})                       # callbacks reach the pod's own tun: any pool port
    _staged(seed(d, SI), "stage one", needs_port="shell")
    script, calls = handler_script(CLEAN)
    assert run_to_end(d, script) == "done"
    assert calls and calls[0]["port"] == 443                         # first entry of the shell pool
    st = EventStore(d).state
    assert not st.get("listeners"), st.get("listeners")            # released at close
    kinds = [e["kind"] for e in EventStore(d).log.events(0)]
    assert "listener.alloc" in kinds and "listener.release" in kinds


def test_a_hand_back_naming_the_next_skill_gives_the_next_stage_its_spine_and_refs(tmp_path):
    d = lab(tmp_path)
    script, calls = handler_script(handback("stage one done", next_objective="exploit the parser overflow",
                                            next_stop_condition="shell or dead end",
                                            next_skill="binary-methodology",
                                            next_refs=["memory-corruption"]), CLEAN)
    assert run_to_end(d, script) == "done"
    assert calls[0]["skill"] == "web-recon" and len(calls) == 2
    first = calls[1]["first"]
    assert calls[1]["skill"] == "binary-methodology" and calls[1]["skill_refs"] == ["memory-corruption"]
    assert "# skill: binary-methodology" in first
    assert real_skills().ref("binary-methodology", "memory-corruption") in first.split("# Stage material\n")[1]


def test_a_hand_back_naming_another_skill_among_its_refs_has_the_next_stage_load_that_skill(tmp_path):
    """Another family's skill named in `next_refs` is loaded; a name that is neither skill nor reference is
    dropped."""
    d = lab(tmp_path)
    script, calls = handler_script(handback("stage one done", next_objective="test the login and the session cookie",
                                            next_stop_condition="each tried", next_skill="web-methodology",
                                            next_refs=["web-auth", "effect-proofs", "no-such-name"]), CLEAN)
    assert run_to_end(d, script) == "done"
    assert calls[1]["skill"] == "web-methodology" and calls[1]["skill_refs"] == ["web-auth", "effect-proofs"]
    given = calls[1]["first"].split("# Stage material\n")[1]
    assert given.index(real_skills().load("web-auth")) < given.index(real_skills().ref("web-methodology", "effect-proofs"))
    assert EventStore(d).verify()


@pytest.mark.parametrize("named", [{}, {"next_skill": "no-such-skill", "next_refs": ["memory-corruption"]}],
                         ids=["no-skill", "unknown-skill"])
def test_a_hand_back_naming_no_known_skill_has_the_first_stages_skill_and_references(tmp_path, named):
    d = lab(tmp_path)
    script, calls = handler_script(handback("stage one done", next_objective="fingerprint the admin panel",
                                            next_stop_condition="versions known", **named), CLEAN)
    assert run_to_end(d, script) == "done"
    assert calls[0]["skill_refs"] == ["discovery-fingerprinting"] and len(calls) == 2
    first = calls[1]["first"]
    assert calls[1]["skill"] == "web-recon" and calls[1]["skill_refs"] == ["discovery-fingerprinting"]
    assert "# skill: web-recon" in first
    assert first.count(real_skills().ref("web-recon", "discovery-fingerprinting").strip()) == 1
    assert EventStore(d).verify()


def test_a_hand_back_that_omits_its_next_skill_gives_the_next_stage_the_rows_first_stages_skill_not_its_own(tmp_path):
    """A stage that names no skill inherits nothing from the stage before."""
    d = lab(tmp_path)
    script, calls = handler_script(handback("stage one done", next_objective="exploit the parser overflow",
                                            next_stop_condition="shell or dead end", next_skill="binary-methodology"),
                                   handback("stage two done", next_objective="map the rest of the web root",
                                            next_stop_condition="mapped"), CLEAN)
    assert run_to_end(d, script) == "done"
    assert [x["skill"] for x in calls] == ["web-recon", "binary-methodology", "web-recon"]
    assert "# skill: web-recon" in calls[2]["first"]


def _runtime(script, host: dict | None = None) -> FakeRuntime:
    """A runtime on the shipped objectives of a host row, `host` in harness.yaml's own entry for it when given."""
    rt = FakeRuntime(script)
    objectives = own_cfg(rt)["coordinator"]["default_objectives"]
    del objectives["host"]
    if host:
        objectives["host"] = host
    return rt


def _first_stage_of(si: str) -> tuple[str, str]:
    """What the flag hunt's file has a handler of host `si` start on."""
    first = load_work("flag-hunt").first_stage
    assert first is not None
    return first.objective.format(item=si), first.stop.format(item=si)


def _given(call: dict) -> tuple[str, str]:
    return call["objective"], call["first"].split("Stop condition: ")[1].split("\n")[0]


def test_every_host_of_a_flag_hunt_starts_on_the_works_first_stage_one_found_mid_run_included(tmp_path):
    d = lab(tmp_path)
    EventStore(d).apply({"kind": "scope.rule", "host": "10.0.0.6", "action": "allow"}, actor="operator")
    found = handback("a second host", coverage_verdict="clean", emit=[
        {"kind": "map.upsert_host", "host": "10.0.0.6", "ports": ["22/tcp:ssh"], "source": "nmap"}])
    script, calls = handler_script(found, CLEAN)
    rt = _runtime(script)
    assert run_to_end(d, rt) == "done"
    assert [_given(x) for x in calls] == [_first_stage_of(SI), _first_stage_of("10.0.0.6")]
    first = load_work("flag-hunt").first_stage
    assert first is not None and {x["skill"] for x in calls} == {first.skill}
    assert calls_of(rt, "scout") == []


def test_a_stage_the_planner_stored_runs_before_the_works_first_stage(tmp_path):
    d = lab(tmp_path)
    _staged(seed(d, SI), "read the backup share")
    script, calls = handler_script(CLEAN)
    assert run_to_end(d, _runtime(script)) == "done"
    assert [x["objective"] for x in calls] == ["read the backup share"]


@pytest.mark.parametrize("host, given", [
    ({"objective": "Look at {item}.", "stop": "seen"}, (("Look at 10.0.0.5.", "seen"), None)),
    ({"skill": "internal-methodology"}, (_first_stage_of(SI), "internal-methodology"))], ids=["objective", "skill-alone"])
def test_harness_yamls_own_host_entry_replaces_the_works_first_stage_and_one_with_no_objective_only_its_keys(
        tmp_path, host, given):
    script, calls = handler_script(CLEAN)
    assert run_to_end(lab(tmp_path), _runtime(script, host)) == "done"
    assert (_given(calls[0]), calls[0]["skill"]) == given


@pytest.mark.parametrize("type_, entry, words", [
    ("lab", ("repo", "/workspace/src/app"), CFG["coordinator"]["default_objectives"]["component"]["objective_after_scout"]),
    ("lab", ("cidr", "10.0.0.0/30"), HOST_OBJECTIVE["objective_after_scout"]),
    ("pentest/lab", ("host", SI), cast(Any, load_work("pentest").first_stage).objective)], ids=["repository", "network", "pentest"])
def test_a_rows_first_stage_is_its_works_own_on_a_host_and_its_units_objective_elsewhere(tmp_path, type_, entry, words):
    script, calls = handler_script(CLEAN)
    run_to_end(scoped(tmp_path, [entry], type_=type_), _runtime(script), max_spawns=1)
    assert calls[0]["objective"] == words.format(item=entry[1])


DATABASE = "internal-methodology/databases-mysql-postgres"
_WEB_AND_DATABASE = [{"kind": "map.upsert_host", "host": SI, "ports": ["80/tcp:http:nginx", "3306/tcp:mysql:MySQL:8.0.32"]}]
_JENKINS = ingest(json.dumps({"url": f"https://{SI}:8443/", "status_code": 200, "title": "Dashboard [Jenkins]"}), "httpx-json")


@pytest.mark.parametrize("type_, mapped, skill, refs", [
    ("pentest/lab", _WEB_AND_DATABASE, "internal-methodology", [DATABASE, "web-recon", "web-recon/input-tables"]),
    ("external-surface/lab", _JENKINS, "cicd-methodology", ["cicd-methodology/jenkins", "web-recon", "web-recon/input-tables"]),
    ("flag-hunt/lab", [*_WEB_AND_DATABASE, *_JENKINS], "internal-methodology",
     [DATABASE, "cicd-methodology/jenkins", "lab-methodology", "lab-methodology/boot-to-root"]),
    ("pentest/lab", _WEB_AND_DATABASE[:0], "web-recon", ["input-tables"])],
    ids=["a database beside a web port", "a product a web reply names", "two services", "nothing mapped"])
def test_a_hosts_first_stage_opens_on_the_pages_of_its_mapped_services_then_on_its_works_own(tmp_path, type_, mapped, skill, refs):
    """The objective and the stop stay the work's. Caught: a host that serves a database begins on the web's pages."""
    d = scoped(tmp_path, [("host", SI)], type_=type_)
    with seed(d, SI) as s:
        for ev in mapped:
            s.apply(ev, actor="coordinator")
    script, calls = handler_script(CLEAN)
    run_to_end(d, _runtime(script), max_spawns=1)
    assert (calls[0]["skill"], list(calls[0]["skill_refs"])) == (skill, refs)
    first = load_work(type_.split("/")[0]).first_stage
    assert first is not None and _given(calls[0])[1] == first.stop.format(item=SI)
    assert real_skills().load(skill) in calls[0]["first"]
    for ref in refs[:-1]:
        assert calls[0]["first"].count(next(map(real_skills().read, real_skills().opens(skill, [ref])[0])).strip()) == 1


def test_a_stage_without_a_skill_reads_the_map_as_it_starts_and_a_bare_reference_as_one_of_the_works_own_skill(tmp_path):
    """Caught: a service its first session mapped missing from the next stage, and a page of the web's that the session
    named without a skill dropped once the database's is the first."""
    d = lab(tmp_path)
    script, calls = handler_script(handback("a database", emit=_WEB_AND_DATABASE, next_objective="read the accounts table",
                                            next_stop_condition="read", next_refs=["metafiles-content", "default-creds"]), CLEAN)
    assert run_to_end(d, script) == "done"
    assert [(x["skill"], list(x["skill_refs"])) for x in calls] == [
        ("web-recon", ["discovery-fingerprinting"]),
        ("internal-methodology", ["web-recon/metafiles-content", "default-creds", DATABASE, "web-recon",
                                  "web-recon/discovery-fingerprinting"])]
    assert EventStore(d).verify()


def _stage_chain(*, prefix, progress, rounds=None):
    """A handler script naming a new stage for its first `rounds` sessions (None: all), with a new fact when
    `progress`; returns it and its calls."""
    def session(call):
        n = len(calls)
        if rounds is not None and n > rounds:
            return CLEAN
        facts = [f"thing{n}=v{n}|probe"]
        emit = [{"kind": "map.upsert_host", "host": SI, "facts": facts}] if progress else None
        return handback("stage done", emit=emit, next_objective=f"{prefix} {n}", next_stop_condition="x")
    script, calls = handler_script(session)
    return script, calls


def test_a_session_without_a_hand_back_is_resumed_on_its_binding(tmp_path):
    """An ordinary no-hand-back session is resumed on its binding (no hop) with a `continue` resume."""
    d = lab(tmp_path)
    script, calls = handler_script({"status": "no_handback"}, CLEAN)
    assert run_to_end(d, script) == "done"
    assert (calls[1]["binding"], calls[1]["resume"], calls[1]["resume_kind"]) == ("glm", "sess-handler-1", "continue")


def test_listener_pools_hand_out_each_purposes_ports_in_order_then_increment_skipping_taken_and_denied_ports():
    from magi.state import listeners as L
    pools = CFG["coordinator"]["listener_ports"]
    assert [L.next_port(pools, p, set()) for p in ("http", "shell", "c2")] == [8000, 443, 443]
    assert L.next_port(pools, "http", {8000, 8080}) == 8443
    assert L.next_port(pools, "shell", {443}) == 8443
    assert L.next_port(pools, "c2", {443, 8443}) == 2083
    assert not set().union(*map(set, pools.values())) & L.DENYLIST
    assert L.next_port(pools, "http", {8000, 8080, 8443, 8888}) == 8001
    assert L.next_port(pools, "http", {8000, 8080, 8443, 8888, 8001}) == 8081
    assert L.next_port(pools, "c2", {443, 8443, 2083, 444, 8444, 2084}) == 445
    assert L.next_port({"shell": [4443]}, "shell", {4443}) == 4461                  # 4444-4460 never handed out
    assert L.next_port({"shell": [1336, 31336]}, "shell", {1336, 31336}) == 1338     # 1337 and 31337 skipped
    assert L.next_port({"c2": [6665]}, "c2", {6665, 6668}) == 6669                   # 6666, 6667 skipped, 6668 taken
    assert L.next_port({"c2": [9000]}, "c2", {9000}) == 9002                         # 9001 skipped
    assert L.next_port({"shell": [65534]}, "shell", {65534, 65535}) is None
    assert L.next_port({"shell": [8443]}, "http", set()) is None                     # no pool for the purpose


# ---------------------------------------------------------------- the operator's cleanup waiver

_SHELL = {"kind": "cleanup.add", "what": "kiosk reverse shell, pid 3416", "where": SI, "cleanup_kind": "c2-session",
          "removal": "kill -9 3416"}                                              # cl-1
_WAIVE = {"kind": "cleanup.waive", "ids": ["cl-1"], "note": "the lab box is reset when the operator stops it"}
_FIRST = {"coverage_verdict": "clean", "next_objective": "Cleanup only: kill the kiosk reverse shell",
          "next_stop_condition": "cl-1 resolved"}


def _cleanup_tail(d, *, waive: bool, finish: bool = True, typed: bool = True):
    """The first stage records loose end cl-1 and queues a stage to remove it (typed `next_cleanup` unless `typed` is
    False), during which the operator may waive cl-1 (`waive`); returns the run's status and its handler calls."""
    cleanup: dict[str, Any] = {"next_cleanup": ["cl-1"]} if typed else {}
    first = handback("both flags captured", emit=[_SHELL], **_FIRST, **cleanup)

    def cleaning(call):
        if waive:
            EventStore(d).apply(_WAIVE, actor="operator")                  # /cleanup waive while the stage runs
        if not finish:
            return handback("cleanup done", coverage_verdict="exhausted_budget",
                            emit=[{"kind": "cleanup.set", "id": "cl-1", "status": "resolved"}])
        return handback("cleanup partly done", coverage_verdict="exhausted_budget",
                        next_objective="Finish cleanup: kill -9 3416", next_stop_condition="cl-1 resolved", **cleanup)
    script, calls = handler_script(first, cleaning, CLEAN)
    return run_to_end(d, script), calls


def _cleanup_skips(d) -> list[str]:
    """The rows of each `target` journal entry of `d` that names cl-1."""
    return [e["scope_item"] for e in journal_of(d, "target") if "cl-1" in e["text"]]


def _closed(d) -> list[dict]:
    return [{k: e[k] for k in ("scope_item", "state", "verdict")} for e in EventStore(d).log.events()
            if e["kind"] == "coverage.close"]


def test_a_hand_back_queuing_cleanup_of_waived_items_starts_no_stage_and_the_row_closes_as_with_none_owed(tmp_path):
    d = lab(tmp_path / "waived")
    status, calls = _cleanup_tail(d, waive=True)
    assert status == "done" and [x["objective"] for x in calls][1:] == [_FIRST["next_objective"]]
    plain = lab(tmp_path / "none-owed")
    assert _cleanup_tail(plain, waive=False, finish=False)[0] == "done"
    assert _closed(d) == _closed(plain) == [{"scope_item": SI, "state": "covered", "verdict": "exhausted_budget"}]
    assert _cleanup_skips(d) == [SI]
    assert on_a_line(viewed(EventStore(d), "debrief"), "[waived] cl-1", "kiosk reverse shell")
    assert EventStore(d).verify()


def test_without_a_waiver_the_cleanup_stage_starts_and_a_waiver_never_stops_a_stage_by_its_words(tmp_path):
    """The coordinator reads no objective's words: an untyped stage starts even when what it names was waived."""
    for name, waive, typed in (("owed", False, True), ("untyped", True, False)):
        d = lab(tmp_path / name)
        status, calls = _cleanup_tail(d, waive=waive, typed=typed)
        assert status == "done" and [x["objective"] for x in calls][1:] == [
            _FIRST["next_objective"], "Finish cleanup: kill -9 3416"], name
        assert _cleanup_skips(d) == [], name


def test_a_queued_cleanup_stage_waived_before_it_starts_is_dropped_by_a_restarted_coordinator(tmp_path):
    """The stage's `cleanup` is kept in the ledger, so a restart still knows what it was for."""
    d = lab(tmp_path)
    script, calls = handler_script(handback("both flags captured", emit=[_SHELL], **_FIRST, next_cleanup=["cl-1"]),
                                   CLEAN)
    rt = FakeRuntime(script)
    assert run_to_end(d, rt, max_spawns=1) == "stopped"
    assert (SG.entry(EventStore(d).state, SI) or {})["cleanup"] == ["cl-1"]
    EventStore(d).apply(_WAIVE, actor="operator")
    assert run_to_end(d, rt) == "done" and len(calls) == 1
    assert _closed(d) == [{"scope_item": SI, "state": "covered", "verdict": "clean"}]


OTHER = "10.0.0.6"
PORT = {"port": 22, "proto": "tcp", "state": "open", "service": "ssh", "product": "OpenSSH", "version": "9.6"}


def _steps(tmp_path, type_: str, work: str, decls: list[dict], *, slots: int, hosts=(SI, OTHER)) -> tuple[Path, Path]:
    """An engagement of kind of work `work` over `hosts`, `slots` handlers at once, and a content directory whose one
    checklist in force on its rows declares `decls`."""
    d = amend_engagement(lab(tmp_path / "e", hosts=hosts, type_=type_, mode="auto",
                             budgets={"max_concurrent_handlers": slots}), tracks=False, checklists=["web-recon"])
    content = corpus(tmp_path, {"web-recon": decls}, live=["web-recon"], work=work)
    return d, run_content(content)


@pytest.mark.parametrize(("type_", "work", "taken"), [
    ("client", "pentest", ["A first", "A foothold", "A recon", "B first", "B foothold", "B recon", "A lead", "B lead",
                           "A post-exploitation", "B post-exploitation", "A sweep", "B sweep"]),
    ("lab", "flag-hunt", ["A first", "B first", "A lead", "B lead", "A foothold", "A recon", "A post-exploitation",
                          "B foothold", "B recon", "B post-exploitation", "A sweep", "B sweep"])])
def test_the_one_slot_goes_to_the_row_whose_next_stage_comes_first_in_its_kind_of_works_order(tmp_path, type_, work, taken):
    """A host's first stage precedes any lead. On a pentest so do the recon and foothold steps, and sweeps come last; a
    flag hunt's leads go before every step."""
    phases = ("sweep", "post-exploitation", "foothold", "recon")
    d, content = _steps(tmp_path, type_, work, [decl(f"step-{n}", per="port", phase=p) for n, p in enumerate(phases)],
                        slots=1)
    with EventStore(d) as s:
        seed(s, SI, OTHER)
        for si in (SI, OTHER):
            s.apply({"kind": "map.upsert_host", "host": si, "ports": [PORT]})
            s.apply({"kind": "finding.lead", "title": f"a way in to {si}", "scope_item": si, "root_cause": "sqli",
                     "lead_from": "labs/v1 F-007", "severity": "high"}, actor="operator")
    seen: list[str] = []

    def works(call: dict) -> dict:
        """Settles what its stage names: an answer to a declared step, a structural attempt on a lead."""
        si = call["scope_item"]
        with EventStore(d, readonly=True) as s:
            named = (s.log.scoped(si, ("handler.spawn",)) or {}).get("facets") or []
        phase = {f["id"]: f["decl"]["phase"] for f in rows_of(d)[si].get("facets") or () if f.get("decl")}
        seen.append(f"{'A' if TR.host_of(si) == SI else 'B'} {' '.join(phase.get(i, 'lead') for i in named) or 'first'}")
        return handback(coverage_verdict="clean" if any(phase.get(i) == "sweep" for i in named) else None,
                        emit=[{"kind": "facet.answer", "scope_item": si, "facet": i, "value": "seen",
                               "evidence": "evidence/x.txt"} if i in phase else
                              attempt_event(si, i, "structural", note="refused") for i in named])
    rt = FakeRuntime(handler_script(works)[0])
    rt.content_dir = content
    run_to_end(d, rt)
    assert seen == taken


@pytest.mark.parametrize(("type_", "work"), [("lab", "flag-hunt"), ("red-team/client", "red-team"), ("client", "pentest")])
def test_a_prioritised_lead_then_a_host_nobody_worked_then_another_hosts_lead_then_what_a_model_refused(tmp_path, type_, work):
    worked, picked, new, refused = hosts = (SI, OTHER, "10.0.0.7", "10.0.0.8")
    d, content = _steps(tmp_path, type_, work, [], slots=1, hosts=hosts)
    with EventStore(d) as s:
        seed(s, *hosts)
        for si in (worked, picked):
            spawn(s, si)
            ret(s, si, ending="handback")
        lead, first = (lead_rows(s, si, host_lead(s, si, "/login"))[0] for si in (worked, picked))
        s.apply({"kind": "coverage.set", "scope_item": refused, "policy_blocked": True}, actor="coordinator")
    for si in (first, refused):
        on_row(d, "prioritise", si)
    script, calls = handler_script(CLEAN)
    rt = FakeRuntime(script)
    rt.content_dir = content
    run_to_end(d, rt)
    begun = dict.fromkeys(x["scope_item"] for x in calls)
    assert [si for si in begun if si in (lead, first, new, refused)] == [first, new, lead, refused]


@pytest.mark.parametrize(("slots", "started"), [(1, {OTHER}), (2, {SI, OTHER})])
def test_a_sweep_step_waits_for_no_place_when_a_slot_is_free_and_a_step_the_map_closed_gives_its_row_none(
        tmp_path, slots, started):
    """SI's port step is closed by the map and only its sweep is left, which takes the second slot if there is one."""
    d, content = _steps(tmp_path, "client", "pentest", [decl("ports", closes={"record": "ports-versioned"}),
                                                        decl("silent", per="port", phase="sweep")], slots=slots)
    with EventStore(d) as s:
        seed(s, SI, OTHER)
        s.apply({"kind": "map.upsert_host", "host": SI, "ports": [PORT]})
        spawn(s, SI)
        ret(s, SI, ending="handback")
    rt = idle_runtime()
    rt.content_dir = content
    release = hold_handlers(rt)
    c = coordinator(d, rt)

    async def one() -> set[str]:
        await c.tick()
        running = set(c.running)
        release.set()
        await c.effects.join()
        return running
    assert asyncio.run(one()) == started
    begun = c.store.log.scoped(SI, ("handler.spawn",)) or {}
    held = {f["decl"]["declared"]: f["id"] for f in c.store.state["coverage"][0]["facets"]}
    assert held.keys() == {"web-recon/ports", "web-recon/silent"}
    assert begun["facets"] == ([held["web-recon/silent"]] if SI in started else [])
    c.close()
