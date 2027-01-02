"""The planner's session (`coordinator.turns`): what wakes it, the switch, resuming across a lost session or a
restart, and the bound of a digest."""
import asyncio
import re
from typing import Any

import pytest
from fixtures import planner_session as PS
from fixtures.assistant import ScriptedRt, called
from fixtures.coordinator import (
    CLEAN,
    DELIV,
    SI,
    FakePlanner,
    FakeRuntime,
    coordinator,
    handback,
    handler_script,
    idle_runtime,
    lab,
    own_cfg,
    run_coordinator,
    shadow_coordinator,
    ticked,
    woken,
)
from fixtures.engyaml import amend_engagement
from fixtures.ledger_seed import (
    REPO,
    as_worker,
    attempt,
    came_of,
    cut,
    deadend,
    each_line,
    finding_event,
    host_lead,
    lead_rows,
    on_a_line,
    ret,
    seed,
    session_says,
    spawn,
)
from fixtures.planner_session import OTHER, _digest, _direct, _ledger, _planner, _seq, _turn, _turns
from fixtures.runtime import fake_hub  # noqa: F401  (autouse: an in-memory hub serves the tools)

from magi.coordinator import turns as TU
from magi.coordinator.planner import LlmPlanner
from magi.engagement.layout import turn_lock_path
from magi.state import EventStore
from magi.state import goals as GL
from magi.state import receipts as RC
from magi.state import requests as RQ
from magi.state import wakes as W
from magi.state.views import viewed

seeded = PS.seeded  # the shared fixture of fixtures.planner_session, named here for pytest


def test_a_session_that_cannot_be_resumed_is_followed_by_a_fresh_one_on_its_binding_that_reads_the_frame(
        seeded):
    """The fresh session reads the frame and the digest since the position read, and its tools answer."""
    d, st = seeded
    seen: list[str] = []
    rt = ScriptedRt({"opus": called(("ledger_view", {"lens": "brief"}), seen=seen)})
    _turn(rt, d, st)
    gate = _seq(st, {"kind": "gate.open", "scope_item": SI, "gate_kind": "state-change", "next_step": "write marker"})
    rt.lost.add("sess-1")
    _turn(rt, d, st)
    assert rt.calls == [("opus", None), ("opus", "sess-1"), ("opus", None)]
    assert _digest(rt.texts[-1]) == [(gate, "gate")] and "## SNAPSHOT" in rt.texts[-1]
    assert (_turns(st)[-1]["answered"], _turns(st)[-1]["session_id"]) == (True, "sess-2")
    assert [got.startswith("ENG ") for got in seen] == [True, True]
    assert (_turns(st)[-1]["tool_calls"], _turns(st)[-1]["tool_refusals"]) == (1, 0)


def _part(prompt: str, head: str) -> str:
    """The body of the part of `prompt` whose heading starts with `head`, "" when it has none."""
    return next((x.partition("\n")[2] for x in f"\n\n{prompt}".split("\n\n## ") if x.startswith(head)), "")


def test_every_prompt_opens_with_the_slots_the_rows_the_gates_and_who_starts_next_and_a_fresh_one_repeats_none(
        seeded):
    """The order is that of the `next` lens, the planner's queue in it. A resumed session is given the handlers and the
    gates, which a fresh one reads in its snapshot. What the digest leaves out is counted by kind, the planner's own not."""
    d, st = seeded
    waits = [f"10.0.0.{n}" for n in range(7, 14)]
    seed(st, *waits)
    spawn(st, SI, worker_id="worker:w1", stage="unwritten")
    st.apply({"kind": "gate.open", "scope_item": OTHER, "gate_kind": "state-change", "next_step": "place an order"})
    rt = _direct(ScriptedRt(), "queue")
    _turn(rt, d, st)
    st.apply({"kind": "coverage.queue", "rows": waits[:4:-1], "reason": "they share a login", "spawns": 9}, actor="planner")
    for n in range(3):
        attempt(st, SI, f"the search field takes a quote, form {n}", "failed")
    st.apply({"kind": "gate.open", "scope_item": SI, "gate_kind": "state-change", "next_step": "write marker"})
    st.apply({"kind": "order.add", "text": "leave the shop alone"}, actor="planner")
    listed = re.findall(r"^\d+ \[.*?\] +(\S+)", viewed(st, "next"), re.MULTILINE)
    _turn(rt, d, st)
    fresh, resumed = (_part(text, "THE RUN NOW") for text in rt.texts)
    assert listed[:2] == waits[:4:-1]
    assert re.findall(r"^  \d+ \[.*?\] +(\S+)", resumed, re.MULTILINE) == listed[:5]
    assert on_a_line(resumed, "handlers active=1/") and on_a_line(resumed, "COVERAGE 9:", "1 in progress")
    assert re.search(rf"^  RUN  {SI} .* stage \d+s$", resumed, re.MULTILINE)
    assert each_line([x for x in resumed.splitlines() if "await" in x], (OTHER, "[state-change]"), (SI, "[state-change]"))
    assert "place an order" not in resumed
    assert on_a_line(resumed, "3 attempt;", "ledger_events") and "order.add" not in resumed
    assert "handlers active=1/" in fresh and "RUN " not in fresh and "await" not in fresh
    assert "place an order" in _part(rt.texts[0], "SNAPSHOT") and "handler=active" in _part(rt.texts[0], "SNAPSHOT")
    assert rt.texts[1].startswith("## THE RUN NOW")


def test_the_digest_line_of_a_hand_back_opens_its_summary(seeded):
    """Its first 400 characters, on that line, where any other field stands at 300."""
    d, st = seeded
    rt = ScriptedRt()
    _turn(rt, d, st)
    spawn(st, OTHER, worker_id="worker:w1")
    ret(st, OTHER, summary="The export of the shop's orders\nanswers without a session. " + "x" * 400 + "END", ending="handback",
        next_objective="read another customer's invoice " + "y" * 400)
    at = st.state["last_seq"]
    _turn(rt, d, st)
    assert on_a_line(rt.texts[-1], f"#{at} handback", "The export of the shop's orders answers without a session.",
                     "read another customer's invoice")
    [line] = [x for x in rt.texts[-1].splitlines() if x.startswith(f"#{at} ")]
    summary, objective = line.partition("summary ")[2].split("; next_objective ")
    assert (len(summary), len(objective)) == (400, 300)


def test_on_five_hundred_rows_each_part_of_a_fresh_and_of_a_resumed_prompt_keeps_its_bound_and_names_the_rest(tmp_path):
    """A web estate, twenty of its shops with leads and dead ends that wait. The resumed turn reads a gate on twelve of them."""
    d, st = _ledger(tmp_path)
    rows = [f"shop-{n:03}.example.test" for n in range(500)]
    seed(st, *rows)

    def held(n: int) -> list[dict]:
        words = "the listing of the orders takes the customer's number from the request and checks no owner "
        waits = {"unless": [f"a second customer's account {k} {words * 2}"[:200] for k in range(4)]}
        return [*({"kind": "lead.add", "scope_item": rows[n], "claim": f"{k}: {words}", "saw": words, "source": "operator"}
                  for k in range(12)),
                *(deadend(rows[n], "transient", objective=f"{k}: {words}", facet=f"{k} {words}"[:150], severity="high", **waits)
                  for k in range(3))]
    st.apply_many([e for n in range(20) for e in held(n)], actor="operator")
    known = st.state["last_seq"]
    rt = _direct(ScriptedRt())
    while not (read := _turns(st)) or read[-1]["read_to"] < known:
        st.apply({"kind": "gate.open", "scope_item": rows[-1], "gate_kind": "state-change", "next_step": f"step {len(read)}"})
        _turn(rt, d, st)
    st.apply_many([{"kind": "gate.open", "scope_item": rows[n], "gate_kind": "state-change", "next_step": "place an order"}
                   for n in range(12)])
    asks = [RQ.request([{"kind": "order.add", "text": f"order {n}"}], run="r1") for n in range(60)]
    at = st.apply_many(asks, actor="planner").positions
    st.apply_many([RC.receipt(n, "refused", "row-refuses", refusal=f"the ledger holds this order already, {n}") for n in at])
    st.apply({"kind": "map.upsert_host", "host": rows[0], "ports": ["443/tcp:https"]})
    st.apply({"kind": "cred.set", "cred": "ref:deploy", "type": "token", "found_on": rows[0]})
    _turn(rt, d, st)
    fresh, resumed = rt.texts[0], rt.texts[-1]
    bounds = {"THE RUN NOW": 1_900, "WOKEN BY": 12_000, "THE ROWS THESE RECORDS TOUCHED": 8_000,
              "DEAD ENDS THAT WAIT": 4_000, "YOUR REQUESTS SETTLED": 2_000}
    first = {**bounds, "SNAPSHOT": 12_000, "OPEN FACETS": 6_000}
    for text, most in ((resumed, bounds), (fresh, first)):
        sizes = {head: len(_part(text, head)) for head in most}
        assert all(sizes[head] <= n for head, n in most.items()), sizes
        assert len(text) <= sum(most.values()) + 1_000                          # the headings
    for part in (_part(resumed, "THE ROWS"), _part(resumed, "DEAD ENDS"), _part(resumed, "YOUR REQUESTS"),
                 _part(fresh, "THE ROWS"), _part(fresh, "SNAPSHOT"), _part(fresh, "OPEN FACETS")):
        assert re.search(r"\(\+\d+ .*(ledger_view|ledger_events)\(.*\)$", part.splitlines()[-1]), part[-300:]
        assert part.count("(+") == 1


def test_a_turn_that_reads_a_new_access_lists_the_dead_ends_that_wait_for_a_condition_on_every_row(seeded):
    """Those that wait for a judgement whole, those the pass meets by itself counted, with the three oldest. Not one that is open
    again, and in no turn that reads no access."""
    d, st = seeded
    st.apply({"kind": "map.upsert_host", "host": OTHER, "ports": ["443/tcp:https"]})
    waits = {"facet": "read the export", "severity": "high"}
    st.apply(deadend(SI, objective="read the nightly export", unless=["a role that lists the buckets"],
                     awaits=[{"kind": "right", "host": OTHER, "right": "administers"}], **waits))
    st.apply(deadend(SI, objective="forge the token", unless=["the signing key"], **waits))
    st.apply({"kind": "deadend.lift", "id": "DE-2", "lifted_by": "the key is in the pod"}, actor="operator")
    st.apply(deadend(SI, objective="read the backups", unless=["the backup key", "a console"],
                     awaits=[{"kind": "judgement", "of": "client"}, {"kind": "port", "host": OTHER, "port": 8443}], **waits))
    for port in (9001, 9002, 9003):
        st.apply(deadend(SI, objective=f"reach {port}", unless=["it opens"], awaits=[{"kind": "port", "host": OTHER, "port": port}], **waits))
    rt = ScriptedRt()
    _turn(rt, d, st)
    st.apply({"kind": "cred.set", "cred": "ref:deploy", "type": "token", "found_on": OTHER})
    st.apply(came_of("ref:deploy", OTHER))
    st.apply({"kind": "gate.open", "scope_item": SI, "gate_kind": "state-change", "next_step": "write marker"})
    _turn(rt, d, st)
    before, after = (text.partition("DEAD ENDS THAT WAIT FOR A CONDITION")[2].partition("\n## ")[0] for text in rt.texts)
    assert before == "" and "DE-2" not in after
    assert on_a_line(after, SI, "the backups", "DE-3", f"(1) the backup key [judgement: the client's]; (2) a console [port: 8443/tcp open on {OTHER}]")
    assert on_a_line(after, "4 that the harness meets itself", f"DE-1 on {SI} (right: any account administers {OTHER})", "DE-5") and "DE-6" not in after


def test_a_condition_the_planner_adds_says_what_it_waits_for_and_none_waits_for_what_the_run_holds(seeded):
    d, st = seeded
    st.apply({"kind": "map.upsert_host", "host": OTHER, "hostnames": ["shop.box.test"], "ports": ["8443/tcp:https"]})
    st.apply(deadend(SI, objective="read the orders"))
    given, seen = {"deadend": "DE-1", "unless": "an account of the shop", "facet": "read the orders", "severity": "high"}, []
    console, account = {"kind": "port", "host": "shop.box.test", "port": 8443}, {"kind": "right", "host": OTHER, "at": "service"}
    rt = _direct(ScriptedRt({"opus": called(("condition", given), ("condition", {**given, "awaits": console}),
                                            ("condition", {**given, "awaits": account}), seen=seen)}), "condition")
    _turn(rt, d, st)
    assert all(got.startswith("REFUSED") for got in seen[:2]) and "awaits" in seen[0] and f"8443/tcp is open on {OTHER}" in seen[1]
    said = f"(1) an account of the shop [right: any account logs in at a service of {OTHER}]"
    assert said in seen[2] and on_a_line(viewed(st, "spawn-brief", SI), "DE-1", said) and len(st.state["dead_ends"][0]["unless"]) == 1


def test_a_foothold_nobody_had_wakes_the_planner_whatever_the_plan_rests_on_and_no_other_login_or_link_does(seeded):
    """An application's second user, a host's own second account and a return after a loss are no news, and a further account of a
    domain is. What an older ledger holds has no stamp and wakes nobody."""
    d, st = seeded
    rt, web, by = ScriptedRt(), {"service": "443/tcp", "place": "service"}, {"cred": "ref:ops"}
    spawn(st, SI, worker_id="worker:w1")
    st.apply({"kind": "cred.set", "cred": "ref:ops", "type": "password", "username": "ops", "found_on": SI})
    st.apply({"kind": "directory.upsert", "domain": "corp.test", "netbios": "CORP", "hosts": [OTHER]})
    _turn(rt, d, st)

    def link(end: dict[str, str]) -> dict[str, Any]:
        return {"kind": "chainlink", "from": "outside", "to": str(end), "via": "x", "status": "confirmed", "start": "outside", "end": end}
    shell = {"service": "ssh", "answer": "runs"}
    for news, event in (
            (False, came_of("ref:ops", OTHER, answer="refused", accounts=["ops"], **web)),
            (True, came_of("ref:ops", OTHER, accounts=["ops"], **web)), (False, came_of("ref:ops", OTHER, accounts=["ops"], **web)),
            (True, session_says("admin", OTHER, accounts=["bob"], **web)), (False, session_says("admin", OTHER, accounts=["eve"], **web)),
            (True, came_of("ref:ops", OTHER, accounts=["root"], **shell)), (False, came_of("ref:ops", OTHER, accounts=["deploy"], **shell)),
            (True, came_of("ref:ops", OTHER, accounts=["svc"], realm="CORP", **shell)),
            (False, came_of("ref:ops", OTHER, accounts=["svc"], realm="corp.test", **shell)),
            (False, session_says("refused", OTHER, accounts=["root"], **by)), (False, came_of("ref:ops", OTHER, accounts=["root"], **shell)),
            (False, link({"credential": "ref:ops"})), (True, link({"host": SI, "service": "8080/tcp", "level": "reads"}))):
        as_worker(st, event, "worker:w1") if event.get("basis", "word") == "word" else st.apply(event)
        assert TU.pending(st) == (TU.Wake("foothold") if news else None), event
        if news:
            _turn(rt, d, st)
            assert (st.log.last(event["kind"])["seq"], "foothold") in _digest(rt.texts[-1])
    assert on_a_line("\n".join(rt.texts), "foothold: ref:ops", f"gained {OTHER} 443/tcp logs in")
    older = [{k: v for k, v in e.items() if k != "gained"} for e in st.log.events(kinds=W.LOGGED)]
    assert "foothold" not in {r.cause for r in W.logged(older).records} and st.verify()


def test_a_row_that_waits_for_an_api_token_reopens_once_when_another_row_recovers_one(tmp_path):
    """The build server's session records the token, which works nowhere it knows of. The planner's turn that reads it
    lists what waits and meets the condition by the token's reference, not by one the operator denied, and the
    application's next session reads what met it."""
    app, builds, token, old = "app.box.test", "ci.box.test", "evidence/deploy.token", "evidence/old.token"
    d, briefs, seen = lab(tmp_path, hosts=(app, builds), budgets={"max_concurrent_handlers": 1}), [], []
    with EventStore(d) as s:
        s.apply({"kind": "cred.set", "cred": old, "type": "token", "found_on": app})
        s.apply({"kind": "account.set", "cred": old, "status": "denied"}, actor="operator")

    def works(call: dict) -> dict:
        if call["scope_item"] == builds:
            return handback("read the build logs", coverage_verdict="clean", emit=[
                {"kind": "cred.set", "cred": token, "type": "token", "found_on": builds}])
        with EventStore(d) as s:
            briefs.append(viewed(s, "spawn-brief", app))
        return CLEAN if briefs[1:] else handback("the API wants a token", emit=[
            deadend(app, "transient", objective="read the invoices of the API", unless=["an API token"],
                    awaits=[{"kind": "right", "host": app, "at": "service"}], facet="read the invoices", severity="high")])

    async def reads(ctx, text, emit) -> str:
        if "DEAD ENDS THAT WAIT FOR A CONDITION" not in text or token not in text:
            return "Nothing to join."
        return await called(*(("meets", {"deadend": "DE-1", "condition": 1, "cred": ref, "reason": "it opens the API"})
                              for ref in (old, token)), seen=seen)(ctx, text, emit)
    script, calls = handler_script(works)
    rt = FakeRuntime(script)
    own_cfg(rt).setdefault("coordinator", {}).update(planner_session="direct", planner_directs=["meets"])
    planner = _planner(_direct(ScriptedRt({"opus": reads}), "meets"), d)
    assert run_coordinator(coordinator(d, rt, DELIV, planner=planner)) == "done"
    assert seen[0].startswith("REFUSED") and f"{old} is denied" in seen[0] and f"met by credential {token}" in seen[1]
    assert [c["scope_item"] for c in calls] == [app, builds, app]
    assert on_a_line(briefs[1], "DE-1", "(1) an API token", f"met by credential {token}")
    with EventStore(d) as s:
        assert [(e["scope_item"], e["reason"]) for e in s.log.events(kinds=("coverage.revisit",))] == [(app, "condition")]


def test_a_coordinator_restarted_between_two_wakes_resumes_from_the_recorded_position(seeded):
    """Nothing of the planner lives in the coordinator."""
    d, st = seeded
    rt1 = ScriptedRt()
    first = shadow_coordinator(d, LlmPlanner(rt1, d))
    asyncio.run(woken(first))
    first.close()
    assert rt1.calls == [("opus", None)] and len(_turns(st)) == 1
    gate = _seq(st, {"kind": "gate.open", "scope_item": SI, "gate_kind": "state-change", "next_step": "write marker"})
    rt2 = ScriptedRt()
    second = shadow_coordinator(d, LlmPlanner(rt2, d))
    asyncio.run(woken(second))
    second.close()
    assert rt2.calls == [("opus", "sess-1")] and _digest(rt2.texts[0]) == [(gate, "gate")]
    assert [(t["read_to"], t["session_id"]) for t in _turns(st)][-1] == (gate, "sess-1")


def test_a_gate_opened_after_a_passs_gate_phase_wakes_the_planner_only_once_a_pass_judged_it(tmp_path, monkeypatch):
    """Before that pass the gate policy has not said whether it is the operator's."""
    d, st = _ledger(tmp_path)
    st.apply({"kind": "coverage.seed", "items": [SI]})
    amend_engagement(d, mode="supervised")
    rt = ScriptedRt()
    c = shadow_coordinator(d, LlmPlanner(rt, d), max_spawns=0)
    asyncio.run(ticked(c))
    assert [t["cause"] for t in _turns(st)] == ["host"]
    opened: list[int] = []
    monkeypatch.setattr(c, "place_tick", lambda: opened or opened.append(_seq(st, {
        "kind": "gate.open", "scope_item": SI, "gate_kind": "state-change", "next_step": "write marker"})))
    asyncio.run(ticked(c))
    assert opened and len(rt.calls) == 1
    asyncio.run(ticked(c))
    c.close()
    assert [t["cause"] for t in _turns(st)] == ["host", "gate"] and _digest(rt.texts[1]) == [(opened[0], "gate")]


def test_with_the_switch_off_no_session_starts_and_nothing_is_recorded(tmp_path):
    """Off is the default: no turn and no lock, whatever the ledger holds."""
    d, st = _ledger(tmp_path)
    seed(st, SI, OTHER)
    asked = FakePlanner()
    off = coordinator(d, idle_runtime(), planner=asked)
    before = st.state["last_seq"]
    asyncio.run(woken(off))
    off.close()
    assert asked.wakes == [] and st.state["last_seq"] == before and not turn_lock_path(d).exists()
    on = shadow_coordinator(d, asked)
    asyncio.run(woken(on))
    on.close()
    assert asked.wakes == [TU.Wake("host")]


def test_a_link_tells_the_targets_of_a_goal_that_names_a_child_row_while_it_is_held_as_crossed(seeded):
    """The goal names a lead's row of one target, and a surface of a repository. A link that names other targets replaces them."""
    _, st = seeded
    st.apply({"kind": "scope.add", "section": "in", "entry_kind": "host", "value": OTHER, "source": "engagement.yaml"})
    seed(st, "10.0.0.7")
    [surface] = cut(st, "auth-session")
    host_lead(st, OTHER, "/login")
    [lead] = lead_rows(st, OTHER, "F-001")
    spawn(st, SI, worker_id="worker:w1")
    st.apply({"kind": "goal.set", "goal_kind": "result", "text": "read the signing key", "rows": [lead, surface]}, actor="operator")

    def opened(**link: Any) -> list[str]:
        as_worker(st, {"kind": "chainlink", "from": "outside", "to": f"{SI} (administers)", "via": "a token", "start": "outside",
                       "end": {"host": SI, "level": "administers"}, "status": "confirmed", **link}, "worker:w1")
        with st.borrowed() as (now, mp):
            return GL.open_targets(now, mp, st.log.last("chainlink") or {})
    assert opened(reaches=["10.0.0.0/29"]) == [OTHER]                  # 10.0.0.7 is no target of the goal
    assert opened(status="failed") == [] and opened(reaches=[REPO]) == [REPO]
    assert st.verify()


def test_a_digest_over_its_bound_shows_the_oldest_records_and_the_turns_after_it_show_the_rest_in_order(
        seeded):
    """`read_to` is the last record shown, so each is shown once, in ledger order."""
    d, st = seeded
    first = st.state["last_seq"]
    owed = [first] + [_seq(st, {"kind": "gate.open", "scope_item": SI, "gate_kind": "state-change",
                                "next_step": f"step {i} " + "x" * 280}) for i in range(60)]
    rt = ScriptedRt()
    _turn(rt, d, st)
    shown = [n for n, _ in _digest(rt.texts[0])]
    assert 0 < len(shown) < len(owed) and shown == owed[:len(shown)]
    digest = rt.texts[0].split("THE LEDGER SINCE YOU LAST READ", 1)[1].split("THE ROWS THESE RECORDS TOUCHED", 1)[0]
    assert len(digest) <= W.DIGEST_MAX + 40
    assert (_turns(st)[0]["read_to"], _turns(st)[0]["records"]) == (shown[-1], len(shown))
    for _ in range(len(owed)):
        _turn(rt, d, st)
    assert [n for text in rt.texts for n, _ in _digest(text)] == owed and TU.pending(st) is None


@pytest.mark.parametrize(("host", "reaches", "opened"), [
    (SI, [], ""), (OTHER, [], OTHER), (SI, ["10.0.0.0/29"], f"{OTHER}, 10.0.0.7"), (SI, ["*.apps.example"], "10.0.0.7"),
    (SI, ["node7.apps.example", "192.0.2.9"], "10.0.0.7")], ids=["own target", "another target", "a range", "a name", "a host"])
def test_a_link_lists_to_the_planner_the_other_targets_it_opens_a_goal_on_and_the_same_place_again_wakes_nobody(seeded, host, reaches, opened):
    d, st = seeded
    seed(st, "10.0.0.7")
    st.apply({"kind": "map.upsert_host", "host": "10.0.0.7", "hostnames": ["node7.apps.example"]})
    spawn(st, SI, worker_id="worker:w1")
    st.apply(finding_event(SI, "key", "exposed-key"))
    st.apply({"kind": "goal.set", "goal_kind": "result", "text": "read the signing key"}, actor="operator")
    rt = ScriptedRt()
    _turn(rt, d, st)
    link = {"kind": "chainlink", "from": "outside", "to": "the console", "via": "a leaked key", "finding": "F-001", "status": "confirmed",
            "start": "outside", "end": {"host": host, "service": "443/tcp", "level": "reads"}, "reaches": reaches}

    def told() -> str:
        _turn(rt, d, st)
        return next((ln.partition("goal open on ")[2] for ln in rt.texts[-1].splitlines() if "to the console" in ln), "no link")
    as_worker(st, link, "worker:w1")
    assert TU.pending(st) == TU.Wake("foothold") and told() == opened
    as_worker(st, {**link, "via": "another route"}, "worker:w1")
    assert TU.pending(st) is None                                   # … and is read beside what does, where it covers other targets
    st.apply({"kind": "gate.open", "scope_item": SI, "gate_kind": "state-change", "next_step": "write marker"})
    assert told() == (opened if reaches else "no link")
    as_worker(st, {**link, "via": "a third route"}, "worker:w1")
    st.apply({"kind": "finding.review", "id": "F-001", "verdict": "reject"})
    st.apply({"kind": "gate.open", "scope_item": SI, "gate_kind": "state-change", "next_step": "write another"})
    assert told() == ("" if reaches else "no link") and st.verify()       # it fell away with its finding
