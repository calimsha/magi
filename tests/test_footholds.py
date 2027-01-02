"""What the run holds and lost, as the planner and a session read it (`state/footholds.py`). Whether `held` is right over any order of
records is judged in `test_access.py` against the reference model of `fixtures.rights_model`."""
from typing import Any

from fixtures.ledger_seed import as_worker, came_of, finding_event, mk, on_a_line, seed, session_says, spawn

from magi.state import footholds as FH
from magi.state.views import planner as PV
from magi.state.views import spawn as SV
from magi.state.views import viewed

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
    assert told()[0] == [f"  {HOST}: logs in: root; lost: administers: root (F-001 was rejected)",
                         f"  {SHOP}: lost: 443/tcp logs in: ana (a session says it holds no more)",
                         f"  {FAR}: lost: runs commands: deploy (credential loot/far.txt is denied)"]
    assert on_a_line(told()[1], "lost: administers: root (F-001 was rejected)") and s.verify()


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
