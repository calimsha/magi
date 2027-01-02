"""Supports (`state/supports.py`): what a look at the pod shows of the jobs that carry several rows, recorded beside the
pass, and who uses each."""
from __future__ import annotations

from collections.abc import Iterable

import pytest
from fixtures.coordinator import (
    CLEAN,
    DELIV,
    SI,
    FakeRuntime,
    coordinator,
    handler_script,
    lab,
    run_coordinator,
)
from fixtures.ledger_seed import private, ret, seed, spawn
from fixtures.pod import FakeExec
from fixtures.worker import context_of, mcp_over, text_caller

from magi.exec.service import ExecError, parse_look
from magi.state import EventStore, Refused
from magi.state import leases as LS
from magi.state import pipeline_runs as RN
from magi.state import reach as R
from magi.state import supports as SU
from magi.state.allocation import rank
from magi.state.supports import Job, Look
from magi.state.views import status

J1, J2 = "20270101-200934-6770ad", "20270101-221947-919978"
NET, FAR, INNER = "10.99.6.0/24", "10.99.7.0/24", "10.99.6.3"


def _leads(jid: str, pid: int) -> str:
    return f"{pid:>7} {pid:>7} Ss   sh -c echo $$ > /workspace/jobs/{jid}.pid; job=$MAGI_JOB; unset MAGI_JOB"


def _out(routes: Iterable[str], *, holds: str = "/proc/14/fdinfo/3:iff:\tlig0\n", peer: str = "10.0.0.5") -> str:
    """A look's output as the pod's image prints it: a proxy, process 14 of job J1, its agent connected from `peer`."""
    socks = ['LISTEN 0 128 0.0.0.0:11601 0.0.0.0:* users:(("python3",pid=14,fd=4))',
             'LISTEN 0 128 127.0.0.1:8080 0.0.0.0:* users:(("python3",pid=14,fd=6))',
             'ESTAB 0 0 127.0.0.1:8080 127.0.0.1:40308 users:(("python3",pid=14,fd=5))',
             'LISTEN 0 128 *:445 *:* users:(("smbd",pid=90,fd=4))', "LISTEN 0 128 0.0.0.0:22 0.0.0.0:*"]
    if peer:
        socks.append(f'ESTAB 0 0 172.17.0.2:11601 {peer}:40310 users:(("python3",pid=14,fd=7))')
    return (f"a job.pid:77\n{J1}.pid:12\n{J1}.owner:handler-a\n{J2}.pid:90\n{J2}.owner:handler-b\n--\n"
            + "\n".join([_leads(J1, 12), "     14      12 Sl   python3 proxy.py", "     78      77 S    sleep 9", "     90      90 Ss   smbd -F"])
            + f"\n--\n{holds}--\ndefault via 172.17.0.1 dev eth0\n172.17.0.0/16 dev eth0 proto kernel scope link src 172.17.0.2\n"
            + "".join(r + "\n" for r in routes) + "--\n" + "\n".join(socks) + "\n")


@pytest.mark.parametrize(("out", "nets", "peers"), [
    (_out([f"{NET} dev lig0 scope link"]), {NET: True}, ("10.0.0.5",)),
    (_out([f"{NET} dev lig0 scope link linkdown"]), {NET: False}, ("10.0.0.5",)),
    (_out([f"{NET} dev lig0 scope link linkdown"], holds=""), {}, ("10.0.0.5",)),      # made beforehand, held by nobody
    (_out([], holds="", peer=""), {}, ()),                                              # its own, gone with the agent
    (_out(["240.0.0.0/4 dev lig0 scope link", "fe80::/64 dev lig0 proto kernel metric 256"]), {}, ("10.0.0.5",))])
def test_a_look_reads_what_each_live_job_carries_from_the_pods_own_listing(out, nets, peers):
    """J2's number was given again to a process of no job, so what that one listens on is the pod's and no job's. A pid
    file under no job's name tells of none: a reap could not name it."""
    look = parse_look(out)
    assert look == Look({J1: Job("handler-a", nets, (8080, 11601), peers)}, frozenset({445, 8080, 11601}))


def test_a_look_that_lists_no_process_says_nothing():
    with pytest.raises(ExecError):
        parse_look("--\n--\n--\n--\n")


def _looked(s: EventStore, jobs: dict[str, Job]) -> dict[str, dict]:
    """The supports of `s` after a look that saw `jobs`, all of them started by row SI's session."""
    for row in SU.seen(s.state, s.map, Look(jobs, frozenset()), lambda w: SI):
        s.apply(SU.changed(s.state, row))
    return {x["id"]: dict(x) for x in s.state["supports"]}


def _kept(s: EventStore) -> dict[str, str]:
    return SU.kept_back(s.state, s.map)


def test_a_network_goes_down_alone_with_its_support_and_passes_to_the_job_that_routes_it_next(tmp_path):
    with private(lab(tmp_path)) as s:
        seed(s, SI)
        both = Job("handler-a", {NET: True, FAR: True}, (8443,), (SI,))
        assert _looked(s, {J1: both})["su-1"] == {
            "id": "su-1", "job": J1, "nets": {NET: "up", FAR: "up"}, "ports": [8443], "stands_on": [SI], "by": SI, "state": "up"}
        assert SU.seen(s.state, s.map, Look({J1: both}, frozenset()), lambda w: SI) == []          # nothing changed: no record
        assert _looked(s, {J1: both._replace(nets={NET: True})})["su-1"]["nets"] == {NET: "up", FAR: "down"}
        assert SU.carrying(s.state, INNER) == ("su-1", True) and SU.carrying(s.state, "10.99.7.9") == ("su-1", False)
        assert SU.carrying(s.state, "10.99.6.128/25") == ("su-1", True) and SU.carrying(s.state, "10.99.0.0/16") is None

        lost = _looked(s, {J1: both._replace(nets={}, peers=())})["su-1"]                   # the proxy lives, its agent is gone
        assert (lost["state"], lost["nets"], lost["ports"], lost["stands_on"]) == (
            "down", {NET: "down", FAR: "down"}, [8443], [SI])
        again = _looked(s, {J2: Job("handler-b", {NET: True}, (2083,), (SI,))})
        assert list(again) == ["su-1"] and (again["su-1"]["job"], again["su-1"]["nets"]) == (J2, {NET: "up", FAR: "down"})
        assert s.verify()


def test_an_open_row_behind_the_route_and_a_started_run_of_a_cancelled_row_use_a_support_and_its_own_host_does_not(tmp_path):
    """Nothing says where `dc1` is, and 10.99.6.9 is the host the tunnel stands on."""
    with private(lab(tmp_path)) as s:
        seed(s, SI, INNER, "10.99.6.9", "10.99.6.0/25", "10.99.0.0/16", "dc1.corp.local")
        s.apply({"kind": "pipeline.run", "scope_item": SI, "pipeline": "int-ports", "seed": "10.99.7.0/25", "status": "started",
                 "job": J2})
        su = _looked(s, {J1: Job("handler-a", {NET: True, FAR: True}, (8443,), ("10.99.6.9",))})["su-1"]
        assert SU.users(s.state, s.map, su) == [INNER, "10.99.6.0/25", J2]
        assert SU.behind(s.state, s.map, INNER) == ("su-1", True) and SU.behind(s.state, s.map, "10.99.6.9") is None
        s.apply({"kind": "coverage.close", "scope_item": INNER, "verdict": "clean"})
        s.apply({"kind": "coverage.close", "scope_item": SI, "verdict": "clean"})
        assert SU.users(s.state, s.map, su) == ["10.99.6.0/25", J2]


def test_a_loss_names_the_runs_it_cut_by_the_row_behind_the_path_and_not_one_that_ended_before(tmp_path):
    """A look later than a run's end tells of it only where the look before began earlier. 10.99.6.9 is the host the tunnel
    stands on; the wide range lies behind no path, as the support carries a part of it alone."""
    with private(lab(tmp_path)) as s:
        rows = (INNER, "10.99.6.0/25", "10.99.6.9", "10.99.0.0/16", "10.99.7.4")
        seed(s, SI, *rows)
        both = Job("handler-a", {NET: True, FAR: True}, (8443,), ("10.99.6.9",))
        _looked(s, {J1: both})
        run = lambda row, pipeline, status, **kw: s.apply({
            "kind": "pipeline.run", "scope_item": row, "pipeline": pipeline, "seed": row, "status": status, "job": f"{pipeline}-{row}", **kw})
        run(INNER, "early", "started")
        run(INNER, "early", "ended", exit=0)
        before = s.state["last_seq"]
        run(INNER, "late", "started")
        run(INNER, "late", "ended", exit=0)
        for row in rows:
            run(row, "going", "started")
        [lost] = SU.seen(s.state, s.map, Look({J1: both._replace(nets={FAR: True})}, frozenset()), lambda w: SI, before)
        s.apply(SU.changed(s.state, lost))
        st = s.state
        assert {*st["supports"][0]["lost"]} == {f"late-{INNER}", f"going-{INNER}", "going-10.99.6.0/25"}
        assert [(r.pipeline, r.lost, r.cut) for r in RN.of(st, INNER).values()] == [
            ("early", 0, False), ("late", 1, True), ("going", 1, False)]
        assert s.verify()


def test_the_brief_of_a_row_behind_a_tunnel_and_of_the_one_that_made_it_and_the_status_name_it(tmp_path):
    with private(lab(tmp_path)) as s:
        seed(s, SI, INNER, "10.0.0.6")
        _looked(s, {J1: Job("handler-a", {NET: True}, (8443,), (SI,))})
        st = s.state
        for si in (SI, INNER):
            [told] = [x for x in R.brief_lines(st, s.map, None, si) if x.startswith("TUNNEL")]
            assert all(x in told for x in ("su-1 (up)", f"{NET} up", J1, f"of {SI}", f"behind it {INNER}")), si
        assert R.brief_lines(st, s.map, None, "10.0.0.6") == []
        for planner in (False, True):
            assert f"TUNNEL su-1 (up): {NET} up, job {J1} of {SI}, behind it {INNER}" in status.brief(st, planner=planner, inventory=None, mp=s.map)


def test_a_row_behind_a_path_that_is_down_is_told_to_wait_by_every_reader_and_the_one_beside_it_is_not(tmp_path):
    """The reply to its session says what the ledger does with the verdict. The row of the host the tunnel stands on lies
    in the network too. The row that answers for the tunnel starts nothing of its own before the repair."""
    with private(lab(tmp_path)) as s:
        seed(s, SI, INNER, "10.99.6.9", "10.0.0.6")
        at = Job("handler-a", {NET: True}, (8443,), ("10.99.6.9",))
        _looked(s, {J1: at})
        spawn(s, INNER, worker_id="worker:handler-b")
        handed = text_caller(mcp_over(context_of(tmp_path, "handler", "handler-b", store=s, scope_item=INNER), FakeExec({})))
        assert not LS.standing_waits(s.state, _kept(s)) and not [x for x in rank(s.state, {}, _kept(s))[1] if x[0] != INNER]
        _looked(s, {J1: at._replace(nets={}, peers=())})
        assert set(LS.standing_waits(s.state, _kept(s))) == {SI}           # INNER's session is at work
        said = handed("handback", summary="no answer", coverage_verdict="exhausted_transient")
        assert "not carried" in said and "down" in said
        ret(s, INNER, ending="handback", coverage_verdict="exhausted_transient", work_calls=3)
        st = s.state
        cands, skipped = rank(st, {}, _kept(s))
        assert skipped == [(SI, "waits for su-1"), (INNER, "waits for su-1")] and [x["scope_item"] for x in cands] == ["10.99.6.9", "10.0.0.6"]
        waits = LS.standing_waits(st, _kept(s))
        assert set(waits) == {SI, INNER} and all(x in LS.wait_line(st, INNER, waits[INNER]) for x in ("waits for su-1", NET, SI))
        assert "waits for su-1" in status.brief(st, planner=True, inventory=None, mp=s.map)
        assert not st["coverage"][1].get("carried_verdict") and not st["coverage"][1].get("unplanned")
        _looked(s, {J1: at})
        assert LS.standing_waits(s.state, _kept(s)) == {} and len(rank(s.state, {}, _kept(s))[0]) == 4 and s.verify()


def test_a_host_known_by_its_name_lies_where_all_of_its_addresses_do(tmp_path):
    """10.99.6.7 was recorded for the row `lost`, which is no word on where that name is. A name on two tunnels waits once
    neither leads to it; one with an address that no tunnel carries has another way."""
    listed, keyed, outside, stood_on, lost, both = (f"{x}.corp.test" for x in ("files", "db", "web", "gw", "lost", "two"))
    url = f"https://{listed}/login"
    with private(lab(tmp_path)) as s:
        seed(s, SI, listed, keyed, outside, stood_on, lost, both, url)
        for h in ({"host": INNER, "hostnames": [listed]}, {"host": keyed, "addresses": ["10.99.6.4"]},
                  {"host": outside, "addresses": ["10.99.6.5", "10.0.0.8"]}, {"host": stood_on, "addresses": ["10.99.6.9"]},
                  {"host": "10.99.6.7", "scope_item": lost}, {"host": both, "addresses": ["10.99.6.6", "10.99.7.6"]}):
            s.apply({"kind": "map.upsert_host", **h}, actor="coordinator")
        near, far = Job("handler-a", {NET: True}, (8443,), ("10.99.6.9",)), Job("handler-b", {FAR: True}, (2083,), (SI,))
        up = _looked(s, {J1: near, J2: far})
        assert SU.users(s.state, s.map, up["su-1"]) == [listed, keyed, both, url] and SU.users(s.state, s.map, up["su-2"]) == [both]
        assert SU.shared(s.state, s.map) == [J1, J2] and _kept(s) == {}
        assert R.brief_lines(s.state, s.map, None, listed)[0].startswith("REACH: via su-1")
        for row in (listed, outside):
            s.apply({"kind": "pipeline.run", "scope_item": row, "pipeline": "int-ports", "seed": row, "status": "started", "job": row})
        spawn(s, url, worker_id="worker:handler-c")
        [down, *_] = _looked(s, {J1: near._replace(nets={}, peers=()), J2: far}).values()
        assert [*down["lost"]] == [listed] and _kept(s) == {**dict.fromkeys((listed, keyed, url), "su-1"), SI: "su-1"}
        ret(s, url, ending="handback", coverage_verdict="exhausted_transient", work_calls=3)
        assert next(h for h in s.state["handlers"] if h["scope_item"] == url)["waiting_on"] == {"support": ["su-1"]}
        _looked(s, {J1: near._replace(nets={}, peers=())})
        assert both in _kept(s) and outside not in _kept(s)
        s.apply({"kind": "pipeline.run", "scope_item": keyed, "pipeline": "int-ports", "seed": keyed, "status": "started", "job": "again"})
        s.apply({"kind": "support.end", "id": "su-1"}, actor="operator")
        assert {*s.state["supports"][0]["lost"]} == {listed, "again"} and s.verify()


@pytest.mark.security
@pytest.mark.parametrize("actor", ["worker:handler-a", "planner"])
def test_i4_no_record_of_a_session_makes_or_ends_a_support(tmp_path, actor):
    """I4: the harness would else keep or end a job on a session's word. The operator's word ends one."""
    with private(lab(tmp_path)) as s:
        seed(s, SI, INNER)
        spawn(s, SI, worker_id="worker:handler-a")
        su = _looked(s, {J1: Job("handler-a", {NET: True}, (8443,), (SI,))})["su-1"]
        for ev in ({"kind": "support.set", "id": "su-1", "nets": {FAR: "up"}}, {"kind": "support.set", "id": "su-2", "job": J2},
                   {"kind": "support.end", "id": "su-1"}):
            with pytest.raises(Refused):
                s.apply(ev, actor=actor)
        assert s.state["supports"] == [su]
        with pytest.raises(Refused):
            s.apply({"kind": "support.set", "id": "su-1", "nets": {FAR: "up"}}, actor="operator")
        s.apply({"kind": "support.end", "id": "su-1"}, actor="operator")
        assert SU.standing(s.state) == []


def test_a_run_records_what_carries_its_rows_once_for_each_change(tmp_path):
    d = lab(tmp_path, hosts=(SI, INNER))
    with private(d) as s:
        seed(s, SI, INNER)
        spawn(s, SI, worker_id="worker:handler-a")
        ret(s, SI, summary="mapped", ending="handback")
    pod = FakeExec(dict(DELIV))
    pod.carried = {J1: Job("handler-a", {NET: True}, (8443,), (SI,))}
    run_coordinator(coordinator(d, FakeRuntime(handler_script(CLEAN)[0]), pod=pod, wait_for_operator=False))
    with EventStore(d) as s:
        told, *after = list(s.log.events(kinds=("support.set", "support.end")))
        assert told["actor"] == "coordinator" and (told["id"], told["job"], told["nets"], told["by"]) == ("su-1", J1, {NET: "up"}, SI)
        assert [(e["kind"], e.get("nets")) for e in after] == [("support.set", {NET: "down"}), ("support.end", None)]
        assert s.verify()
