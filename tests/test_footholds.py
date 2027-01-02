"""What the run holds and lost, as the planner and a session read it (`state/footholds.py`). Whether `held` is right over any order of
records is judged in `test_access.py` against the reference model of `fixtures.rights_model`."""
from typing import Any

import pytest
from fixtures.checklists import Coord, corpus, decl, scan
from fixtures.ledger_seed import (
    REPO,
    as_worker,
    audited,
    came_of,
    finding_event,
    lead_rows,
    mk,
    on_a_line,
    seed,
    session_says,
    spawn,
    stamp_of,
)
from fixtures.worker import _context, mcp_over, text_caller

from magi.state import EventStore, db
from magi.state import facets as FC
from magi.state import footholds as FH
from magi.state.views import planner as PV
from magi.state.views import spawn as SV
from magi.state.views import viewed
from magi.web import foothold_map as FM

HOST, OTHER, FAR, SHOP = "10.0.0.5", "10.0.0.6", "10.9.0.4", "shop.example"
W1 = "worker:w1"


def _run(tmp_path, *rows: str):
    s = mk(tmp_path)
    for value in rows:
        s.apply({"kind": "scope.add", "section": "in", "entry_kind": "host", "value": value, "source": "operator"})
    seed(s, *rows)
    spawn(s, rows[0], worker_id=W1)
    return s


def _password(s, ref: str, user: str, on: str = HOST, **fields: Any) -> str:
    s.apply({"kind": "cred.set", "cred": ref, "type": "password", "found_on": on, "username": user, **fields})
    return ref


def _carried(s, state: str) -> None:
    s.apply({"kind": "support.set", "id": "su-1", "job": "j1", "nets": {"10.9.0.0/24": state}, "ports": [], "stands_on": [], "state": state})


def test_the_planner_and_a_session_read_what_is_held_on_a_host_how_far_it_was_checked_and_why_it_was_lost(tmp_path):
    s = _run(tmp_path, HOST, FAR, SHOP)
    s.apply(finding_event(HOST, "upload", "file-upload"))
    as_worker(s, session_says("admin", HOST, accounts=["root"], finding="F-001", service="ssh"), W1)
    s.apply(came_of(_password(s, "loot/root.txt", "root"), HOST, accounts=["root"]))
    as_worker(s, session_says("opened", SHOP, cred=_password(s, "loot/ana.txt", "ana", SHOP), service="443/tcp", place="service"), W1)
    s.apply(came_of(_password(s, "loot/far.txt", "deploy"), FAR, answer="runs", accounts=["deploy"]))

    def told() -> tuple[list[str], str]:
        lens = viewed(s, "planner-chain", section="footholds").splitlines()
        return lens[1:-1], viewed(s, "spawn-brief", HOST)
    lens, brief = told()
    assert lens == [f"  {HOST}: administers, session says (a tool showed logs in): root", f"  {SHOP}: 443/tcp logs in, session says: ana",
                    f"  {FAR}: runs commands: deploy"]
    assert on_a_line(brief, "administers, session says (a tool showed logs in): root, since 20") and "deploy" not in brief.split("held on this host")[1]
    s.apply({"kind": "finding.review", "id": "F-001", "verdict": "accept"})
    _carried(s, "down")
    assert told()[0][0] == f"  {HOST}: administers: root" and told()[0][2] == f"  {FAR}: lost: runs commands: deploy (su-1 is down)"
    _carried(s, "up")
    s.apply({"kind": "finding.review", "id": "F-001", "verdict": "reject"})
    s.apply({"kind": "account.set", "cred": "loot/far.txt", "status": "denied"}, actor="operator")
    as_worker(s, session_says("refused", SHOP, cred="loot/ana.txt", service="443/tcp", place="service"), W1)
    assert told()[0] == [f"  {HOST}: logs in: root; lost: administers, session says: root (F-001 was rejected)",
                         f"  {SHOP}: lost: 443/tcp logs in, session says: ana (a session says it holds no more)",
                         f"  {FAR}: lost: runs commands: deploy (credential loot/far.txt is denied)"]     # a tool showed it while it stood
    assert on_a_line(told()[1], "lost: administers, session says: root (F-001 was rejected)") and s.verify()


def test_each_machine_is_held_lost_reached_or_has_no_way_in_and_counts_once(tmp_path):
    far, shut, second = "10.9.0.9", "10.0.0.9", "10.0.1.5"
    s = _run(tmp_path, HOST, OTHER, FAR, far, shut, SHOP, second)
    _carried(s, "down")
    for host in (HOST, FAR):
        s.apply(came_of(_password(s, f"loot/{host}.txt", "svc", host), host, answer="runs", accounts=["svc"]))
    s.apply({"kind": "map.upsert_host", "host": HOST, "addresses": [second]}, actor="coordinator")
    s.apply({"kind": "map.upsert_host", "host": OTHER, "ports": ["22/tcp:ssh"]}, actor="coordinator")
    s.apply({"kind": "map.upsert_host", "host": shut, "ports": [{"port": 22, "state": "filtered"}]}, actor="coordinator")
    s.apply({"kind": "map.upsert_host", "host": SHOP, "facts": ["reach=direct"]}, actor="coordinator")
    rows = [second, *(r["scope_item"] for r in s.state["coverage"])]
    with s.borrowed() as (st, mp):
        assert FH.sorted_hosts(st, mp, rows) == {second: "held", OTHER: "reached", FAR: "lost", far: "no way in", shut: "no way in", SHOP: "reached"}


def test_a_lens_page_and_a_brief_keep_their_size_and_count_what_they_leave_out(tmp_path):
    rows, long = [f"10.0.{n // 200}.{n % 200 + 1}" for n in range(95)], "a" * 200
    s = _run(tmp_path, *rows)
    for n in range(12):
        as_worker(s, session_says("admin", rows[0], accounts=[f"{long}{m}" for m in range(9)], service=f"{8000 + n}/tcp", place="service"), W1)
    for host in rows[1:]:
        as_worker(s, session_says("runs", host, accounts=["root"]), W1)
    page = viewed(s, "planner-chain", section="footholds")
    assert page.count("\n") == PV.PLANNER_ROWS + 1 and f"offset={PV.PLANNER_ROWS}" in page.splitlines()[-1]
    first = page.splitlines()[1]
    assert first.count("administers") == PV.HELD_SHOWN and first.endswith(f"(+{12 - PV.HELD_SHOWN} more)") and "(+5 more)" in first and len(first) < 2_000
    assert f"(+{95 - PV.PLANNER_ROWS} more: ledger_view(lens=\"planner-chain\", section=\"footholds\", offset=40))" in viewed(s, "planner-chain")
    brief = viewed(s, "spawn-brief", rows[0]).split("held on this host", 1)[1].split("  (6 more)", 1)[0].splitlines()[1:]
    assert len(brief) == SV.BRIEF_LIMITS["footholds"] and max(map(len, brief)) < 260


def test_a_turn_reads_who_holds_what_a_record_gave_the_way_there_what_is_open_and_the_goals_backwards(tmp_path):
    s = _run(tmp_path, HOST, OTHER, SHOP)
    c = Coord(s, corpus(tmp_path, {"post": [decl("loot", per="account", right="runs", at="host", phase="post-exploitation")]}, live=["post"]))
    s.apply(came_of(_password(s, "loot/ana.txt", "ana", SHOP), SHOP, service="443/tcp", place="service", accounts=["ana"]))
    for text, rows in (("read the vault", [OTHER]), ("read the price list", [])):
        s.apply({"kind": "goal.set", "goal_kind": "result", "text": text, "rows": rows}, actor="operator")
    _tools(s)("record_chainlink", start={"host": SHOP, "service": "443/tcp", "level": "logs-in", "account": "ana"},
              end={"host": HOST, "level": "runs", "account": "www-data"}, via="an upload of a plugin")
    scan(c)
    with s.borrowed() as (st, mp):
        told, goals = PV.gained(st, mp, (s.log.last("login.seen") or {})["gained"]), PV.goals_back(st, mp).splitlines()
    assert told == (f"  {HOST} runs commands, session says: www-data; way there: {SHOP} 443/tcp logs in, with loot/ana.txt (start not recorded) "
                    f"> {HOST} runs commands; open steps: the loot step; got in elsewhere, never tried there: loot/ana.txt")      # … and not how: `via`
    assert goals == [f"  G-1: 0 held; 0 lost; 0 reached; 1 no way in ({OTHER})", f"  G-2: 2 held ({HOST}, {SHOP}); 0 lost; 0 reached; 1 no way in ({OTHER})"]


def test_the_planners_turn_and_the_page_of_a_host_give_one_answer(tmp_path):
    """What is held there, what is left and what nobody tried, on a host that a login named by its second address and on one that has
    no row. The turn names the open steps alone, the page the leads too."""
    second, got = "10.0.1.5", dict[str, Any]()
    s = _run(tmp_path, HOST, OTHER, SHOP)
    c = Coord(s, corpus(tmp_path, {"post": [decl("loot", per="account", right="runs", at="host", phase="post-exploitation")]}, live=["post"]))
    for value in (second, FAR):
        s.apply({"kind": "scope.add", "section": "in", "entry_kind": "host", "value": value, "source": "operator"})
    s.apply({"kind": "map.upsert_host", "host": HOST, "addresses": [second]}, actor="coordinator")
    refused, suspected, fresh = (_password(s, f"loot/{u}.txt", u, SHOP, **more) for u, more in (
        ("ana", {}), ("bob", {"suspected_on": [second]}), ("eve", {})))
    _password(s, "loot/never-worked.txt", "old", SHOP)
    for ref in (refused, suspected, fresh):
        s.apply(came_of(ref, SHOP, service="443/tcp", place="service", accounts=[ref[5:8]]))
    s.apply(came_of(refused, second, answer="refused", accounts=["ana"]))
    call = _tools(s)
    for host, service, account in ((HOST, "8080/tcp", "admin"), (HOST, "", "www-data"), (FAR, "", "svc")):
        call("record_chainlink", end={"host": host, "service": service, "level": "administers" if service else "runs", "account": account}, via="x")
    lead = s.apply({"kind": "lead.add", "claim": "the share holds a backup", "saw": "a folder named so", "scope_item": HOST}, actor="operator").split()[1]
    lead_rows(s, HOST, lead)
    scan(c)
    with s.borrowed() as (st, mp):
        for e in s.log.events(kinds=("login.seen",)):
            got |= {g["host"]: PV.gained(st, mp, [g]) for g in e["gained"]}         # of a host the last: its machine
    boxes = {b["key"]: b for b in FM.hosts(s)["hosts"]}
    for host, untried, steps, leads in ((HOST, [fresh], ["the loot step"], ["The share holds a backup"]), (FAR, [refused, suspected, fresh], [], [])):
        page, top = FM.left(s, host), boxes[host]["footholds"][0]
        assert [x["cred"] for x in page["untried"]["shown"]] == untried and got[host].endswith(
            f"open steps: {', '.join(steps) or 'none'}; got in elsewhere, never tried there: {', '.join(untried)}")
        assert page["open"] == steps + leads and boxes[host]["open"] == len(page["open"])
        assert (top["service"], top["level"], top["accounts"]) == ("", "runs", ["www-data" if host == HOST else "svc"])
        assert on_a_line(viewed(s, "planner-chain", section="footholds"), f"{host}: runs commands, session says: {top['accounts'][0]}")
    assert on_a_line(viewed(s, "planner-chain"), f"{fresh} (eve)", f"-> untried: {HOST}, {OTHER}") and f"{HOST}#" not in viewed(
        s, "planner-chain").split("-- untried credential reuse")[1].split("\n--")[0]


def test_a_brief_and_a_turn_tell_the_last_accesses_on_a_way_and_keep_their_size(tmp_path):
    rows, long = [f"{'h' * 60}{n}.example" for n in range(11)], "v" * 200
    s = _run(tmp_path, *rows)
    call, came = _tools(s, rows[0]), "outside"
    for n, host in enumerate(rows):
        end = {"host": host, "service": f"{'s' * 50} {n}", "level": "administers", "account": f"{long[:60]}{n}"}
        secret = _password(s, f"loot/{'k' * 90}{n}", f"{long[:60]}{n}", host)
        said = call("record_chainlink", start=came, end=end, via=f"{n}: {long}", credential=secret)
        assert said.startswith(f"chain hop {n + 1}: "), said
        came = end
    for n in range(8):
        as_worker(s, session_says("admin", rows[-1], accounts=[f"{long[:60]}{m}" for m in range(9)], service=f"{'t' * 50} {n}", place="service"), W1)
    text = viewed(s, "spawn-brief", rows[-1]).split("held on this host", 1)[1].split("\n\n", 1)[0]
    held, way = text.split("how the run came to hold the first of these", 1)
    lines = [ln for ln in way.splitlines()[1:] if ln.startswith("  ")][:SV.BRIEF_LIMITS["way"] + 1]
    assert [ln.split(": ", 1)[1][0] for ln in lines[:-1]] == [*"19876543"] and lines[-1] == "  (3 more)" and "(3 more)" in held
    assert all(ln.startswith(f"  - {'h' * 59}") and ", with loot/kkk" in ln and len(ln) < 275 for ln in lines[:-1])
    assert len(held) + sum(map(len, lines)) < 4_000
    for n in range(12):
        s.apply({"kind": "goal.set", "goal_kind": "result", "text": f"read vault {n}"}, actor="operator")
    with s.borrowed() as (st, mp):
        news, goals = [g for e in s.log.events(kinds=("login.seen",)) for g in e["gained"]], PV.goals_back(st, mp)
        told = PV.gained(st, mp, news).splitlines()
    assert len("\n".join(told)) <= PV.GAINED_MAX and max(map(len, told)) < 1_700 and len(told) >= 4 and "2 before, " in "\n".join(told)
    assert told[-1] == f"  (+{len(news) - len(told) + 1} more: ledger_view(lens=\"planner-chain\", section=\"footholds\", offset=0))"
    assert len(goals) <= PV.GOALS_MAX and goals.endswith("more goals)") and len(goals.splitlines()) > 2


def _hop(via: str, **fields: Any) -> dict[str, Any]:
    return {"kind": "chainlink", "from": "a", "to": "b", "via": via, "status": "confirmed", **fields}


def _by_link(via: str, answer: str, host: str, **fields: Any) -> list[dict[str, Any]]:
    """What a session tells of a level it reached: the link, and its word of the right, which rests on the link, for one write."""
    return [_hop(via), {**session_says(answer, host, **fields), "link": ("a", "b", via)}]


def _write(s, events: list[dict[str, Any]]) -> None:
    s.apply_many(events, actor=W1, stamp=stamp_of(s, W1))


def test_a_link_taken_back_ends_the_right_it_gave_and_keeps_what_a_tool_showed(tmp_path):
    """The step that the right opened goes with it, though nothing else was recorded since, and comes back with a new record of the
    link. A finding that was accepted on the link checked nothing that is claimed without it."""
    s = _run(tmp_path, HOST)
    c = Coord(s, corpus(tmp_path, {"post": [decl("loot", per="account", right="runs", at="host", phase="post-exploitation"),
                                            decl("reuse", per="account", phase="post-exploitation")]}, live=["post"]))
    s.apply(came_of(_password(s, "loot/root.txt", "root"), HOST, accounts=["root"]))

    def told() -> tuple[list[str], set[str]]:
        for _ in range(2):              # the second reads what the first one wrote, so the next runs on what comes after alone
            scan(c)
        with s.borrowed() as (st, mp):
            return [FH.words(h, 3) for h in FH.held(st, mp)], {f["decl"]["declared"] for f in st["coverage"][0]["facets"] if f.get("state") != "withdrawn"}
    shown = (["logs in: root"], {"post/reuse"})
    assert told() == shown
    _write(s, _by_link("a kernel flaw", "admin", HOST, accounts=["root"]))
    gained = (["logs in: root", "administers, session says (a tool showed logs in): root"][1:], {"post/reuse", "post/loot"})
    assert told() == gained
    _write(s, [_hop("a kernel flaw", status="failed")])
    lost, steps = told()
    assert lost == [*shown[0], "lost: administers, session says: root (link 1 was taken back)"] and steps == shown[1]
    _write(s, _by_link("a kernel flaw", "admin", HOST, accounts=["root"]))
    assert told() == gained and len(s.state["attack_chain"]) == 1
    _write(s, [_hop("a kernel flaw", status="failed")])
    s.apply(finding_event(HOST, "a job", "writable-job"))
    _write(s, _by_link("a job", "admin", HOST, accounts=["root"], finding="F-001"))
    s.apply({"kind": "finding.review", "id": "F-001", "verdict": "accept"})
    assert told()[0] == ["administers: root"]
    _write(s, [_hop("a job", status="failed")])
    assert told()[0] == [*shown[0], "lost: administers, session says: root (link 2 was taken back)"]
    as_worker(s, session_says("admin", HOST, accounts=["root"]), W1)
    assert told() == gained and s.verify()


def test_a_run_killed_between_the_two_events_of_a_link_keeps_neither_and_ends_as_one_that_was_not(tmp_path, monkeypatch):
    def state(s) -> tuple:
        with s.borrowed() as (st, mp):
            return FH.held(st, mp), st["attack_chain"]
    written, whole = _by_link("a shell upload", "runs", HOST, accounts=["www-data"]), _run(tmp_path / "whole", HOST)
    _write(whole, written)
    insert = db.insert_event
    for nth in (1, 2):
        s, left = _run(tmp_path / str(nth), HOST), iter(range(1, 9))

        def killed(*a: Any, left=left, nth=nth, **kw: Any) -> Any:
            if next(left) == nth:
                raise KeyboardInterrupt
            return insert(*a, **kw)
        before = state(s), s.state["last_seq"]
        with monkeypatch.context() as m, pytest.raises(KeyboardInterrupt):
            m.setattr(db, "insert_event", killed)
            _write(s, written)
        s.close()
        with EventStore(tmp_path / str(nth)) as s:
            assert (state(s), s.state["last_seq"]) == before and s.verify()
            _write(s, written)
            assert [h._replace(since_ts="") for h in state(s)[0]] == [h._replace(since_ts="") for h in state(whole)[0]] and s.verify()


def test_a_start_left_out_is_joined_by_the_records_then_worked_out_and_nothing_gained_later_moves_it(tmp_path):
    """A web application gives the way in, a file on its host the key of the next one, and a tunnel the rest."""
    s = _run(tmp_path, HOST, OTHER, FAR, SHOP)
    as_worker(s, session_says("admin", SHOP, accounts=["anonymous"], service="443/tcp", place="service"), W1)
    as_worker(s, session_says("runs", HOST, accounts=["www-data"]), W1)
    s.apply(came_of(_password(s, "loot/deploy.key", "deploy", f"{HOST} /home/deploy/.ssh"), OTHER, answer="runs", accounts=["deploy"]))
    s.apply({"kind": "support.set", "id": "su-1", "job": "j1", "nets": {"10.9.0.0/24": "up"}, "ports": [], "stands_on": [OTHER], "state": "up"})
    as_worker(s, session_says("runs", FAR, accounts=["postgres"]), W1)
    key = FH.Secret("loot/deploy.key")
    shop, web, deploy, far = (FH.Foothold(SHOP, "443/tcp", "administers"), *(FH.Foothold(h, "", "runs") for h in (HOST, OTHER, FAR)))

    def steps() -> tuple[dict, list[tuple]]:
        with s.borrowed() as (st, mp):
            return {x.at: (x.start, x.by) for x in FH.steps(st, mp)}, [(x.at, x.by) for x in FH.way(st, mp, far)]
    told = steps()
    assert told == ({shop: (None, ""), web: (None, ""), key: (web, "credential"), deploy: (key, "record"), far: (deploy, "support")},
                    [(web, ""), (key, "credential"), (deploy, "record"), (far, "support")])
    for host in (HOST, OTHER):
        as_worker(s, session_says("admin", host, accounts=["root"]), W1)
    now = steps()
    assert now[1] == told[1] and told[0].items() <= now[0].items() and s.verify()


def _tools(s, si: str = HOST):
    """The tools of the handler's session that `_run` spawned."""
    return text_caller(mcp_over(_context("w1", "handler", si, s)))


def _steps(s) -> dict[Any, tuple]:
    with s.borrowed() as (st, mp):
        return {x.at: (x.start, x.by, x.credential) for x in FH.steps(st, mp)}


def test_one_call_records_the_link_and_the_right_and_its_number_takes_both_back(tmp_path):
    """A start the run never held records nothing and tells what it holds; equal fields are one foothold, whatever address is named."""
    s = _run(tmp_path, HOST, OTHER, SHOP)
    s.apply({"kind": "scope.add", "section": "in", "entry_kind": "host", "value": "10.0.1.5", "source": "operator"})
    s.apply({"kind": "map.upsert_host", "host": HOST, "addresses": ["10.0.1.5"]}, actor="coordinator")
    s.apply(came_of(_password(s, "loot/ana.txt", "ana", SHOP), SHOP, service="443/tcp", place="service", accounts=["ana"]))
    call, shop = _tools(s), {"host": SHOP, "service": "443/tcp", "level": "logs-in", "account": "ana"}
    shell = {"host": "10.0.1.5", "level": "runs", "account": "www-data"}
    refused = call("record_chainlink", start={**shop, "level": "administers"}, end=shell, via="an upload")
    assert "never held `start`" in refused and "443/tcp logs in" in refused and not s.state["attack_chain"]
    up = {"host": HOST, "level": "administers", "account": "root"}
    assert "it holds nothing" in call("record_chainlink", start=shell, end=up, via="sudo")      # the end itself is no reason for the start
    since = s.state["last_seq"]
    said = call("record_chainlink", start=shop, end=shell, via="an upload")
    link, login = s.log.events(since)
    assert said.startswith("chain hop 1: ") and (login["kind"], login["basis"], link["kind"], link["status"]) == ("login.seen", "word", "chainlink", "confirmed")
    assert login["link"] == [link["from"], link["to"], link["via"]] == [f"{SHOP} 443/tcp as ana (logs in)", f"{HOST} as www-data (runs commands)", "an upload"]
    assert link["end"]["host"] == HOST and [*login["answers"]["runs"]] == ["10.0.1.5"]       # counted under the address it was made on
    web, root = FH.Foothold(HOST, "", "runs"), FH.Foothold(HOST, "", "administers")
    assert _steps(s)[web] == (FH.Foothold(SHOP, "443/tcp", "logs-in"), "link", "")
    assert "commands run on a machine" in call("record_chainlink", end={**shell, "service": "ssh"}, via="x")
    assert "is an account's" in call("record_chainlink", end={"host": HOST, "level": "administers"}, via="x")
    assert "which the run holds already" in call("record_chainlink", start=shell, end={**shell, "host": HOST}, via="again")
    assert call("record_chainlink", start=shell, end=up, via="sudo").startswith("chain hop 2: ")
    s.apply(came_of("", HOST, answer="admin", accounts=["root"]))                       # … and a tool shows it
    since = s.state["last_seq"]
    call("record_chainlink", start=shell, end=up, via="sudo, seen again")
    assert [e["kind"] for e in s.log.events(since)] == ["chainlink"]                    # the right is the tool's already
    for n in (1, 2):
        assert call("record_chainlink", failed=n).endswith("[failed]")
    assert "stands alone" in call("record_chainlink", failed=1, via="x") and "1 to 3" in call("record_chainlink", failed=9)
    with s.borrowed() as (st, mp):
        now = {h.at: h.lost for h in FH.held(st, mp, (HOST,))}
    assert now == {root: ""}                                                            # the shell is covered by what the tool showed
    assert s.verify()


def test_the_right_of_a_link_is_of_the_account_that_a_flaw_gave_without_a_secret_or_that_a_token_was_made_from(tmp_path):
    """A bypass gives an application's plain user and no credential to name. A token that names no user is its source's account in the
    link as in the right, so the link closes the step of that account."""
    s = _run(tmp_path, HOST, SHOP, OTHER)
    c = Coord(s, corpus(tmp_path, {"post": [decl("hop", per="account", right="runs", at="host", phase="post-exploitation",
                                                 closes={"record": "chain-link"}), decl("use", per="account", phase="post-exploitation")]}, live=["post"]))
    s.apply(finding_event(SHOP, "session", "forged-session"))
    call, plain = _tools(s), {"answers": {"opened": [SHOP]}, "place": "service", "service": "443/tcp", "accounts": ["mia"]}
    assert "name the credential that logged in" in call("record_outcome", outcomes=[plain])      # no link tells how it got in
    call("record_chainlink", start="outside", end={"host": SHOP, "service": "443/tcp", "level": "logs-in", "account": "mia"}, via="a forged session", finding="F-001")
    token = _password(s, "loot/token.txt", "", username=None, type="token", derived_from=_password(s, "loot/ana.txt", "CORP\\ana"))
    call("record_chainlink", start="outside", end={"host": HOST, "level": "runs"}, via="the build console", credential=token)
    key = _password(s, "loot/9f8a7b6c5d4e3f2a1b9f8a7b6c5d4e3f.key", "", username=None)           # nobody's, and a step keeps it as a digest
    call("record_chainlink", start="outside", end={"host": OTHER, "level": "runs"}, via="a deploy key", credential=key)
    scan(c)
    with s.borrowed() as (st, mp):
        held = [(h.at, h.accounts, h.claimed) for h in FH.held(st, mp, (HOST, SHOP))]
        steps = {(r["scope_item"], f["decl"]["declared"]): FC.standing(st, r["scope_item"], f, mp) for r in st["coverage"] for f in FC.of(r)}
    assert held == [(FH.Foothold(SHOP, "443/tcp", "logs-in"), ("mia",), True), (FH.Foothold(HOST, "", "runs"), ("corp\\ana",), True)]
    assert [x["to"] for x in s.state["attack_chain"]] == [f"{SHOP} 443/tcp as mia (logs in)", f"{HOST} as corp\\ana (runs commands)", f"{OTHER} (runs commands)"]
    assert steps == {(HOST, "post/hop"): FC.CLOSED, (HOST, "post/use"): FC.OPEN, (SHOP, "post/use"): FC.OPEN, (OTHER, "post/hop"): FC.CLOSED, (OTHER, "post/use"): FC.OPEN}
    assert s.verify()


def test_a_step_is_an_access_a_secret_or_an_effect_and_the_records_join_what_no_link_says(tmp_path):
    """The note's examples: an injection reads a hash, whose password logs in; a price taken from the request needs an account; the
    tenant's token stood in a repository."""
    s = _run(tmp_path, HOST, SHOP, "tenant.example")
    call, proof = _tools(s), {"artifact": "evidence/dump.txt"}
    s.apply(finding_event(HOST, "sqli", "sqli", **proof))
    s.apply(finding_event(SHOP, "price", "price-taken-from-request"))
    _password(s, "evidence/dump.txt", "ana", HOST, type="hash")
    _password(s, "loot/ana.txt", "ana", HOST, derived_from="evidence/dump.txt")
    s.apply(came_of("loot/ana.txt", SHOP, service="443/tcp", place="service", accounts=["ana"]))
    _password(s, "loot/session.txt", "ana", SHOP, type="token", derived_from="loot/ana.txt")
    _password(s, "ref:cloud", "", "https://git.example/app", type="token", username=None)
    shop, tenant = FH.Foothold(SHOP, "443/tcp", "logs-in"), FH.Foothold("tenant.example", "", "administers")
    hash_, password, token, sqli, price = (*(FH.Secret(x) for x in ("evidence/dump.txt", "loot/ana.txt", "ref:cloud")), FH.Effect("F-001"), FH.Effect("F-002"))
    held = {"host": SHOP, "service": "443/tcp", "level": "logs-in", "account": "ana"}
    said = call("record_chainlink", start=held, end={"finding": "F-002"}, via="a changed price", credential="loot/session.txt")
    assert said.startswith(f"chain hop 1: {SHOP} 443/tcp as ana (logs in) -> finding F-002 via a changed price (finding F-002)"), said
    call("record_chainlink", end={"host": "tenant.example", "level": "administers"}, via="the token", credential="ref:cloud")
    told = _steps(s)
    assert told == {sqli: (None, "", ""), hash_: (sqli, "record", ""), password: (hash_, "record", ""), shop: (password, "record", ""),
                    price: (shop, "link", "loot/ana.txt"), token: (None, "", ""), tenant: (token, "record", "")}
    with s.borrowed() as (st, mp):
        assert [x.at for x in FH.way(st, mp, price)] == [sqli, hash_, password, shop, price]
        assert not {h.at for h in FH.held(st, mp)} - {shop, tenant} and not [e for e in s.log.events(kinds=("chainlink",)) if e["gained"]]
    for end, why in (({"credential": "loot/none.txt"}, "record_cred"), ({"finding": "F-009"}, "no finding F-009"), (held, "already")):
        assert why in call("record_chainlink", start=held, end=end, via="x")
    assert "is made by that finding" in call("record_chainlink", end={"finding": "F-002"}, finding="F-001", via="x")
    s.apply({"kind": "finding.review", "id": "F-002", "verdict": "reject"})
    assert price not in _steps(s) and s.verify()


def test_a_finding_that_proves_an_access_is_that_access_and_no_start_of_the_secret_that_gave_it(tmp_path):
    """Default credentials prove a login and nothing before it, and what an upload's finding led to starts at the shell it gave. A
    secret of unknown start is told beside a recorded start and is no step."""
    s = _run(tmp_path, HOST, SHOP)
    call, own = _tools(s), _password(s, "evidence/default.txt", "admin", SHOP)
    s.apply(finding_event(SHOP, "default-login", "default-login", artifact=own))
    s.apply(finding_event(SHOP, "upload", "upload"))
    as_worker(s, session_says("admin", SHOP, cred=own, finding="F-001", service="443/tcp", place="service", accounts=["admin"]), W1)
    shop, key = {"host": SHOP, "service": "443/tcp", "level": "administers", "account": "admin"}, _password(s, "loot/key.txt", "", FAR, username=None)
    call("record_chainlink", start=shop, end={"host": HOST, "level": "runs", "account": "www-data"}, via="an upload", finding="F-002", credential=key)
    call("record_chainlink", start={"finding": "F-002"}, end={"host": HOST, "level": "administers", "account": "root"}, via="sudo")
    admin, web = FH.Foothold(SHOP, "443/tcp", "administers"), FH.Foothold(HOST, "", "runs")
    assert _steps(s) == {FH.Secret(own): (None, "", ""), admin: (FH.Secret(own), "record", ""), web: (admin, "link", key),
                         FH.Foothold(HOST, "", "administers"): (web, "link", "")}
    assert s.verify()


def test_a_link_of_a_code_audit_ends_in_the_repository_or_at_a_finding_and_gives_no_right(tmp_path):
    s = mk(tmp_path)
    audited(s)
    spawn(s, REPO, worker_id=W1)
    for cls in ("stored-xss", "upload"):
        s.apply(finding_event(REPO, cls, cls, draft=f"findings/{cls}.md"))
    call, admin, rce = _tools(s, REPO), {"host": REPO, "level": "administers"}, FH.Effect("F-002")
    assert "never held `start`" in call("record_chainlink", start=admin, end={"finding": "F-002"}, via="an upload")
    assert "is no host" in call("record_chainlink", end={**admin, "host": f"{REPO}/other"}, via="x")
    for start, end, by in (("outside", admin, "F-001"), (admin, {"finding": "F-002"}, None)):
        said = call("record_chainlink", start=start, end=end, via="a crafted ticket", **({"finding": by} if by else {}))
        assert said.startswith("chain hop"), said
    with s.borrowed() as (st, mp):
        assert [(x.at, x.start, x.by) for x in FH.way(st, mp, rce)] == [
            (at := FH.Foothold(REPO, "", "administers"), None, "link"), (rce, at, "link")]
        assert not FH.held(st, mp)
    assert not s.log.events(kinds=("login.seen",)) and not any(e["gained"] for e in s.log.events(kinds=("chainlink",))) and s.verify()
