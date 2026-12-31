"""The run start's preflight (coordinator/preflight.py), through `Coordinator.run`: the login check of the provided
accounts and its gate, the pod's egress and reach, and the journal's line on each host's accounts."""
import json
import os
import shutil
import subprocess
from pathlib import Path

import pytest
from fixtures.coordinator import (
    DELIV,
    SI,
    FakePlanner,
    FakeRuntime,
    _clean_handler,
    calls_of,
    decide,
    lab,
    run_to_end,
)
from fixtures.engyaml import amend_engagement, with_provided
from fixtures.ledger_seed import journal_of, on_a_line
from fixtures.pod_net import TUN_ROUTE, TUN_SOURCE, LoginPod

from magi.coordinator import gate_kinds as GK
from magi.coordinator import preflight as PF
from magi.exec.service import ExecError
from magi.state import EventStore
from magi.state import access as AC
from magi.state import gate_ask as GA
from magi.state import gates as GT
from magi.state import leases as LS

SECRET = "Tr0ub4dor-horse"
LOGIN = {"url": f"http://{SI}/login", "username_field": "user", "password_field": "pass", "success": "^HTTP/[0-9.]+ 302"}
V6_SOURCE = "2001:db8:1::2"
V6_ROUTE = f"2001:db8::7 from :: via fe80::1 dev eth0 proto ra src {V6_SOURCE} metric 100 pref medium"


def _ref(user: str) -> str:
    return f"evidence/provided/{user}.password"


def _engagement(tmp_path, *users: str, mode="supervised", type_="lab", hosts=(SI,), login=LOGIN, pod=None, **roe):
    """An engagement over `hosts` with a provided password account per name of `users`, the login check `login` (None:
    none) and the other `roe` settings given."""
    d = with_provided(lab(tmp_path, hosts=hosts, mode=mode, type_=type_, pod=pod),
                       *({"username": u, "secret_file": f"creds/{u}"} for u in users), secret=SECRET + "\n")
    return amend_engagement(d, roe=lambda cur: {**cur, **({"login_check": login} if login else {}), **roe})


def _pod(*takes: str, routes=None, **kw) -> LoginPod:
    """A pod that routes to the lab host through its tunnel and whose login form takes the accounts `takes`."""
    return LoginPod({SI: TUN_ROUTE, **(routes or {})}, accounts=dict.fromkeys(takes, SECRET), files=dict(DELIV), **kw)


def _start(d, pod, **kw) -> tuple[str, FakeRuntime]:
    """One run of `d` over `pod` that does not wait for the operator: its status and its runtime."""
    rt = FakeRuntime(_clean_handler)
    return run_to_end(d, rt, pod=pod, wait_for_operator=False, **kw), rt


def _cred(d, user: str) -> dict:
    return next(r for r in EventStore(d).state["cred_approvals"] if r["cred"] == _ref(user))


def _in_use(d, *users: str) -> list[bool]:
    """Whether the ledger holds the account of each name of `users` in use."""
    st = EventStore(d).state
    return [LS.account(st, _cred(d, u)) for u in users]


def _asked(d) -> dict:
    """The one pending gate of `d`: the preflight's, on the run."""
    (g,) = GT.pending(EventStore(d).state)
    assert g["handler"] == "coordinator" and GK.PREFLIGHT.of(g)
    return g


def _users(pod: LoginPod) -> list[str]:
    """The account of each login request `pod` got, in order."""
    return [args[2] for args in pod.logins]


# ---------------------------------------------------------------- the account check and its gate


def test_a_denied_preflight_stops_one_run_and_what_still_fails_is_asked_about_again(tmp_path):
    d = _engagement(tmp_path, "stale")
    pod = _pod()
    assert _start(d, pod)[0] == "paused"
    decide(d, "coordinator", "denied")
    assert _start(d, pod)[0] == "stopped" and GT.of(EventStore(d).state) == []
    status, rt = _start(d, pod)
    assert status == "paused" and rt.calls == [] and _ref("stale") in _asked(d)["next_step"]
    assert len(EventStore(d).log.events(kinds=["gate.open"])) == 2


def test_an_approval_typed_while_the_start_waits_for_the_planner_is_applied_before_the_wait_decides_the_run(tmp_path):
    """The approval arrives after the start last read the commands: the gate's wait applies it before its pass."""
    d = _engagement(tmp_path, "stale")
    pod = _pod()
    assert _start(d, pod)[0] == "paused"
    (d / "brief.md").write_text("Test 10.0.0.5.\n")
    status, rt = _start(d, pod, planner=FakePlanner(intake=lambda *_: decide(d, "coordinator", "approved")))
    assert status == "done" and calls_of(rt, "handler") and not GT.pending(EventStore(d).state)


def test_the_check_records_what_came_of_each_login_at_the_forms_service_and_a_later_failure_puts_the_right_in_doubt(tmp_path):
    d = _engagement(tmp_path, "jdoe", "stale")

    def held() -> list[tuple[str, str, str, tuple[str, ...], bool]]:
        with EventStore(d) as s, s.borrowed() as (st, mp):
            assert AC.held(st, mp, SI, at=AC.HOST) == []
            return [(r.account, r.service, AC.RIGHTS[r.strength], r.creds, r.doubt) for r in AC.held(st, mp, SI, at=AC.SERVICE)]
    _start(d, _pod("jdoe"))
    with EventStore(d) as s:
        seen = [(e["basis"], e["cred"], e["answers"]) for e in s.log.events(kinds=("login.seen",))]
    assert seen == [("check", _ref("jdoe"), {"opened": {SI: ["jdoe"]}}), ("check", _ref("stale"), {"refused": {SI: ["stale"]}})]
    assert held() == [("jdoe", "80/tcp", "opened", (_ref("jdoe"),), False)]
    decide(d, "coordinator", "denied")
    assert _start(d, _pod())[0] == "stopped"                            # the denial stops one run, before its check
    _start(d, _pod())
    assert held() == [("jdoe", "80/tcp", "opened", (_ref("jdoe"),), True)]


@pytest.mark.security
def test_c7_the_check_counts_its_logins_and_leaves_out_an_account_that_has_none_left(tmp_path):
    """C7: a login of the check is counted before it goes, where one of an account it logged in before is no try. An account past
    the limit is not posted, is judged by nobody and stays as it was, and the journal says so."""
    d = _engagement(tmp_path, "jdoe", "stale", logins={"tries": 1, "minutes": 60})
    first, again = _pod("jdoe"), _pod("jdoe")
    _start(d, first)
    decide(d, "coordinator", "approved")
    _start(d, again)
    assert (_users(first), _users(again)) == (["jdoe", "stale"], ["jdoe"]) and _in_use(d, "jdoe", "stale") == [True, False]
    with EventStore(d) as s:
        assert [e["accounts"] for e in s.log.events(kinds=("login.try",))] == [{"jdoe": 1}, {"stale": 1}]
    assert any("the login check leaves out stale" in e["text"] and "1 of the 1 logins" in e["text"] for e in journal_of(d))


def test_a_form_that_does_not_answer_judges_no_account_and_one_the_check_leaves_out_stays_in_use(tmp_path):
    """The check stops at a request with no answer; an account with `login_check: false` is never posted."""
    dead = _engagement(tmp_path / "dead", "jdoe", "stale")
    pod = _pod("jdoe", curl_exit=7)
    status, rt = _start(dead, pod)
    assert status == "paused" and rt.calls == [] and _users(pod) == ["jdoe"]
    step = _asked(dead)["next_step"]
    assert LOGIN["url"] in step and _ref("jdoe") not in step and _ref("stale") not in step
    assert _in_use(dead, "jdoe", "stale") == [True, True]

    d = with_provided(lab(tmp_path / "sso", mode="supervised"), {"username": "stale", "secret_file": "creds/stale"},
                      {"username": "sso", "secret_file": "creds/sso", "login_check": False}, secret=SECRET + "\n")
    amend_engagement(d, roe=lambda cur: {**cur, "login_check": LOGIN})
    pod = _pod()
    assert _start(d, pod)[0] == "paused" and _users(pod) == ["stale"]
    assert _ref("sso") not in _asked(d)["next_step"] and _in_use(d, "stale", "sso") == [False, True]


def test_a_restart_asks_nothing_about_the_failure_the_operator_approved_until_the_account_fails_anew(tmp_path):
    """An approval stands while the account keeps failing; one that logs in again is asked about anew when it
    fails."""
    d = _engagement(tmp_path, "jdoe", "stale")
    pod = _pod("jdoe")
    assert _start(d, pod)[0] == "paused"
    decide(d, "coordinator", "approved")
    for _ in range(2):
        assert _start(d, pod)[0] == "done" and _in_use(d, "jdoe", "stale") == [True, False]
    assert _users(pod) == ["jdoe", "stale"] * 3
    assert len(EventStore(d).log.events(kinds=["gate.open"])) == 1
    pod.accounts["stale"] = SECRET
    assert _start(d, pod)[0] == "done" and _in_use(d, "stale") == [True]
    del pod.accounts["stale"]
    assert _start(d, pod)[0] == "paused" and _ref("stale") in _asked(d)["next_step"]
    assert _in_use(d, "stale") == [False]


# ---------------------------------------------------------------- what the login check never does


def test_the_login_check_never_carries_a_secret_into_the_ledger_the_log_the_gate_or_the_request(tmp_path):
    """The request names each secret by its pod path and the pod reads it there."""
    d = _engagement(tmp_path, "jdoe", "stale", type_="client")
    pod = _pod("jdoe")
    logs: list[str] = []
    status, rt = _start(d, pod, log=logs.append)
    assert status == "paused" and rt.calls == [] and _ref("stale") in _asked(d)["next_step"]
    assert [args[4] for args in pod.logins] == [f"/workspace/{_ref(u)}" for u in ("jdoe", "stale")]
    assert pod.sent == [SECRET, SECRET]                                         # read in the pod, its line end dropped
    s = EventStore(d)
    recorded = json.dumps([s.log.events(0), s.state["gates"], pod.logins, pod.probes, logs]) + (d / "coordinator.log").read_text()
    assert SECRET not in recorded and journal_of(d, "run")


def test_the_gate_and_the_run_journal_name_an_account_whose_name_reads_as_a_secret_without_that_name(tmp_path):
    good, bad = "5f4dcc3b5aa765d6" + "1d8327deb882cf99", "31d6cfe0d16ae931" + "b73c59d7e0c089c0"
    d = _engagement(tmp_path, good, bad)
    status, _rt = _start(d, _pod(good))
    assert status == "paused"
    gate = _asked(d)
    step = gate["next_step"]
    assert "http://10.0.0.5/login" in step and "(1) account " in step
    assert [h for h in (good, bad) if h in step + GA.subject(gate)] == []
    run = [e["text"] for e in journal_of(d, "run") if e["text"].startswith("preflight: ")]
    passed, failed = (next(t for t in run if key in t) for key in ("1 provided account(s) logged in", "did not log in"))
    assert passed.startswith("preflight: 1 ") and "logged in at http://10.0.0.5/login" in passed
    assert "did not log in at http://10.0.0.5/login" in failed
    assert [h for h in (good, bad) if h in passed + failed] == []


def test_the_login_request_as_the_pod_runs_it_keeps_the_secret_off_every_command_line_and_prints_a_verdict_only(tmp_path):
    """Runs `LOGIN_SCRIPT` over a fake `curl`: the password goes on stdin without its line end, no redirect is
    followed, the answer's file is removed, and the success pattern is matched without regard to case."""
    if not all(shutil.which(tool) for tool in ("sh", "mktemp", "grep", "tr")):
        pytest.skip("no POSIX shell tools")
    stub, tmp, bin_ = tmp_path / "stub", tmp_path / "tmp", tmp_path / "bin"
    for p in (stub, tmp, bin_):
        p.mkdir()
    (bin_ / "curl").write_text('#!/bin/sh\nprintf \'%s\\n\' "$@" > "$STUB/argv"\ncat > "$STUB/stdin"\n'
                               'while [ $# -gt 0 ]; do [ "$1" = -o ] && out=$2; shift; done\n'
                               'printf \'HTTP/1.1 302 Found\\r\\nLocation: /home\\r\\nSet-Cookie: sid=%s\\r\\n\\r\\n\' '
                               '"$COOKIE" > "$out"\nprintf \'%s\' "$out" > "$STUB/out"\nprintf \'http 302\\n\'\n')
    (bin_ / "curl").chmod(0o755)
    secret_file = tmp_path / "jdoe.password"
    secret_file.write_text(SECRET + "\r\n")
    cookie = "cookie-4f1d9a"
    env = {**os.environ, "PATH": f"{bin_}:{os.environ['PATH']}", "TMPDIR": str(tmp), "STUB": str(stub), "COOKIE": cookie}

    def run(pattern: str, secret: Path = secret_file) -> str:
        got = subprocess.run(["sh", "-c", PF.LOGIN_SCRIPT, "sh", LOGIN["url"], "user", "j.doe@corp.example", "pass",
                              str(secret), pattern, "5"], env=env, capture_output=True, text=True, timeout=20, check=True)
        assert cookie not in got.stdout + got.stderr
        return got.stdout

    out = run("^HTTP/[0-9.]+ 302")
    assert out == "http 302\ncurl 0\nmatch 0\n" and PF.read_login(out) == PF.Login(True, "HTTP 302")
    argv = (stub / "argv").read_text().splitlines()
    assert SECRET not in "\n".join(argv) and (stub / "stdin").read_text() == SECRET
    assert "user=j.doe@corp.example" in argv and "pass@-" in argv and argv[-2:] == ["--", LOGIN["url"]]
    assert not {"-L", "--location"} & set(argv)
    assert not Path((stub / "out").read_text()).exists() and list(tmp.iterdir()) == []
    assert PF.read_login(run("set-cookie: SID=")).ok is True                    # a header, whatever its case
    assert PF.read_login(run("sign out")).ok is False
    assert PF.read_login(run("(")).ok is None                                   # no extended regular expression
    assert run("x", tmp_path / "absent") == "no-secret\n" and PF.read_login("no-secret\n").ok is None


# ---------------------------------------------------------------- egress and reach


def _dual_stack(tmp_path, *users: str, **roe):
    """An engagement over the lab host and `app.lab`, which the pod resolves in both address families and reaches
    over its tunnel (IPv4) and over an IPv6 route of its own."""
    d = _engagement(tmp_path, *users, hosts=(SI, "app.lab"), **roe)
    pod = _pod(*users, routes={"10.0.0.7": TUN_ROUTE, "2001:db8::7": V6_ROUTE},
               dns={"app.lab": (("10.0.0.7", "2001:db8::7"), "")})
    return d, pod


def _egress(d) -> dict[str, str]:
    """The run journal's one egress entry of `d`, as what it says of each address family."""
    (text,) = [e["text"] for e in journal_of(d, "run") if "IPv4" in e["text"] and "IPv6" in e["text"]]
    return {family: next(part for part in text.split(";") if family in part) for family in ("IPv4", "IPv6")}


def test_the_run_journal_holds_the_pods_egress_address_per_family_and_what_the_probe_shows_of_each_scope_entry(tmp_path):
    """With no `egress_allow` nothing is compared."""
    d, pod = _dual_stack(tmp_path, login=None)
    assert _start(d, pod, max_spawns=0)[0] == "stopped" and not GT.of(EventStore(d).state)
    egress = _egress(d)
    assert on_a_line(egress["IPv4"], TUN_SOURCE, SI, "app.lab") and V6_SOURCE not in egress["IPv4"]
    assert on_a_line(egress["IPv6"], V6_SOURCE, "app.lab") and SI not in egress["IPv6"]
    run = journal_of(d, "run")
    reach = {e["scope_item"]: e["text"] for e in run if e.get("scope_item") and "reach of" in e["text"]}
    assert set(reach) == {SI, "app.lab"} and "via 10.10.14.1 dev tun0" in reach[SI]
    assert "10.0.0.7" in reach["app.lab"] and "via fe80::1 dev eth0" in reach["app.lab"]
    assert [(addr, port) for addr, port, _s in pod.probes] == [(SI, ""), ("10.0.0.7", ""), ("2001:db8::7", "")]


def test_a_family_nothing_routes_over_shows_the_addresses_the_pod_holds(tmp_path):
    d = _engagement(tmp_path, login=None)
    pod = _pod(own=("172.17.0.2", "fd00::2"))
    assert _start(d, pod, max_spawns=0)[0] == "stopped"
    egress = _egress(d)
    assert TUN_SOURCE in egress["IPv4"] and "172.17.0.2" not in egress["IPv4"]   # the route's source, not every address
    assert "fd00::2" in egress["IPv6"]


def test_an_egress_address_outside_egress_allow_fails_and_one_gate_names_it_with_the_account_that_failed(tmp_path):
    d, pod = _dual_stack(tmp_path, "stale", egress_allow=["10.10.15.0/24"])
    pod.accounts.clear()
    status, rt = _start(d, pod)
    assert status == "paused" and rt.calls == []
    step = _asked(d)["next_step"]
    assert V6_SOURCE in step and _ref("stale") in step and TUN_SOURCE not in step

    d, pod = _dual_stack(tmp_path / "listed", egress_allow=["10.10.15.0/24", "2001:db8:1::/48"])
    assert _start(d, pod, max_spawns=0)[0] == "stopped" and not GT.of(EventStore(d).state)


@pytest.mark.parametrize(("source", "listed", "asked"), [
    (TUN_SOURCE, ["9.9.9.9"], False), ("100.64.0.7", ["9.9.9.0/24"], False), ("9.9.9.9", ["9.9.9.0/24"], False),
    (TUN_SOURCE, ["9.9.9.9", "10.9.0.0/24"], True), (TUN_SOURCE, ["2620:fe::fe"], True), ("8.8.8.8", ["9.9.9.9"], True)])
def test_a_private_source_against_public_addresses_alone_is_said_unknown_and_asks_nothing(tmp_path, source, listed, asked):
    """Behind a NAT the target sees another address: a private source is not compared with an all-public list."""
    d = _engagement(tmp_path, login=None, egress_allow=listed)
    pod = _pod(routes={SI: TUN_ROUTE.replace(TUN_SOURCE, source)})
    assert _start(d, pod, max_spawns=0)[0] == ("paused" if asked else "stopped")
    assert [source in g["next_step"] for g in GT.pending(EventStore(d).state)] == [True] * asked
    unknown = [e["text"] for e in journal_of(d, "run") if "sees is not known here" in e["text"]]
    assert len(unknown) == (not asked and source != "9.9.9.9") and all(source in x for x in unknown)


def test_a_pod_that_cannot_be_asked_for_its_routes_fails_one_check_the_gate_names(tmp_path):
    """No worker starts before the operator decides; once approved, a start on which the same check fails goes on."""
    d = _engagement(tmp_path, login=None)
    pod = _pod(probe_error=ExecError("pod container exegol-e not found"))
    status, rt = _start(d, pod)
    assert status == "paused" and rt.calls == []
    saw = "the pod could not be asked for its routes (ExecError: pod container exegol-e not found)"
    assert saw in _asked(d)["next_step"] and "its egress was not read" in _asked(d)["next_step"]
    assert any(saw in e["text"] for e in journal_of(d, "run"))
    decide(d, "coordinator", "approved")
    assert _start(d, pod, max_spawns=0)[0] == "stopped" and not GT.pending(EventStore(d).state)


# ---------------------------------------------------------------- how wide a host's accounts let it run


def _widths(d) -> list[str]:
    """The lines of the run journal's entries on the hosts' test accounts, oldest first."""
    head = "preflight: test accounts of "
    return [e["text"][len(head):] for e in journal_of(d, "run") if e["text"].startswith(head)]


def test_the_run_journal_gives_each_hosts_accounts_and_how_many_a_row_may_hold(tmp_path):
    other = "10.0.0.6"
    d = with_provided(lab(tmp_path, hosts=(SI, other), mode="supervised"),
                       *({"username": u, "secret_file": f"creds/{u}", "targets": [SI], "sharing": "exclusive"}
                         for u in ("jdoe", "amy", "stale")),
                       secret=SECRET + "\n")
    amend_engagement(d, roe=lambda cur: {**cur, "login_check": LOGIN})
    pod = _pod("jdoe", "amy", routes={other: TUN_ROUTE})
    assert _start(d, pod)[0] == "paused" and _ref("stale") in _asked(d)["next_step"]
    lines = [(f"{SI}: 2 test accounts (0 shared, 0 single-session, 2 exclusive); an exclusive account is one row's at a "
              "time, up to 2 to a row"), f"{other}: no test account"]
    assert _widths(d) == lines
    decide(d, "coordinator", "approved")
    assert _start(d, pod, max_spawns=0)[0] == "stopped" and _widths(d) == lines * 2


@pytest.mark.parametrize(("type_", "counts"), [("lab", "1 shared, 0 single-session"),
                                               ("client", "0 shared, 1 single-session")])
def test_the_run_journal_counts_a_provided_account_that_names_no_sharing_under_its_types_default(tmp_path, type_,
                                                                                                  counts):
    d = _engagement(tmp_path, "jdoe", type_=type_, login=None)
    assert _start(d, _pod(), max_spawns=0)[0] == "stopped"
    [line] = _widths(d)
    assert line == f"{SI}: 1 test account ({counts}, 0 exclusive)"


def test_a_blank_padded_cidr_entry_reaches_the_preflight_and_an_entry_that_gets_no_row_has_no_accounts_line(tmp_path):
    """The padded entry is a special address: it is read as the loader validates it, but gets no coverage row."""
    d = amend_engagement(_engagement(tmp_path, login=None),
                         scope=lambda cur: {**cur, "in": [*cur["in"], {"kind": "cidr", "value": " 127.0.0.3/32 "}]})
    assert _start(d, _pod(), max_spawns=0)[0] == "stopped"
    [line] = _widths(d)
    assert line.startswith(f"{SI}: ")
