"""What a refusal of the pod's gateway leaves behind (docs/architecture/scope.md, "What a refusal leaves"): a lab's
count that stands before the command and that an enforcing gateway has taken, the run of a pipeline it cut, and the
question it becomes."""
import threading
import time
from functools import partial

import pytest
from fixtures.autoingest import Worker
from fixtures.coordinator import coordinator, decide, idle_runtime, open_gates, run_coordinator
from fixtures.engyaml import amend_engagement, scoped
from fixtures.gateway_keeper import keeper
from fixtures.gateway_says import judges, noted, refuses, standing
from fixtures.pipelines import JobPod, inventory, scout
from fixtures.pod import DirPod
from fixtures.worker import caller, gave, mcp_over, refused_text, scope_ctx, tool_text

from magi.exec import gateway as G
from magi.exec.pipelines import Policy
from magi.mcp.recording import ran
from magi.state import EventStore
from magi.state import closures as CL
from magi.state import pipeline_runs as RN

LAB, OTHER, ARCHIVE = "172.16.11.9", "172.16.11.10", "web.archive.org"
NET = "10.0.0.0/24"


def counted(store: EventStore) -> list[str]:
    return [h for e in store.log.events(kinds=("scope.counted",)) for h in e["hosts"]]


# ---------------------------------------------------------------- the count stands before the command

class Seen(DirPod):
    """A pod that notes what the ledger of `store` had counted as each command reached it, and then does `fault`."""
    store: EventStore
    fault: Exception | None = None

    def run(self, *a, **kw):
        self.counted = counted(self.store)
        if self.fault:
            raise self.fault
        return super().run(*a, **kw)


@pytest.fixture
def lab(tmp_path):
    """(the context of a lab's handler, its pod, `call(command)`); the target gave LAB and OTHER."""
    ctx, pod = scope_ctx(tmp_path, policy="add"), Seen(tmp_path)
    pod.store = ctx.store
    gave(ctx.store, "10.0.0.1", LAB, OTHER)
    call = caller(mcp_over(ctx, pod))
    return ctx, pod, lambda command: call("exec", command=command)


def test_what_a_check_counts_is_recorded_before_the_command_runs(lab):
    ctx, pod, call = lab
    assert not tool_text(call(f"curl -s http://{LAB}/ http://{OTHER}/")).startswith("REFUSED")
    assert pod.counted == [LAB, OTHER] and counted(ctx.store) == [LAB, OTHER]


def test_a_check_that_refuses_records_none_of_what_it_counted(lab):
    ctx, pod, call = lab
    assert "www.partner.com" in refused_text(call(f"curl -s http://{LAB}/ http://www.partner.com/"))
    assert counted(ctx.store) == [] and pod.ran == []


@pytest.mark.tool_bug
def test_a_command_that_fails_after_its_check_leaves_its_hosts_counted(lab):
    ctx, pod, call = lab
    pod.fault = OSError("the pod went away")
    assert "ERROR" in tool_text(call(f"curl -s http://{LAB}/"))
    assert counted(ctx.store) == [LAB]


def test_behind_an_enforcing_gateway_a_command_runs_once_the_gateway_took_its_hosts(lab):
    ctx, pod, call = lab
    behind = ctx.store.head()[1]
    standing(ctx.store.dir, behind)
    early: list[list[str]] = []

    def catches_up() -> None:
        while not counted(ctx.store):
            time.sleep(0.01)
        time.sleep(0.3)
        early.append([*pod.ran])
        standing(ctx.store.dir, behind + 1)
    keeps = threading.Thread(target=catches_up)
    keeps.start()
    assert not tool_text(call(f"curl -s http://{LAB}/")).startswith("REFUSED")
    keeps.join()
    assert early == [[]] and len(pod.ran) == 1


def test_a_call_whose_hosts_the_gateway_does_not_take_in_time_is_refused(lab, monkeypatch):
    ctx, pod, call = lab
    monkeypatch.setattr(G, "wait_applied", partial(G.wait_applied, timeout=0.1))
    standing(ctx.store.dir, ctx.store.head()[1])
    assert f"the gateway has not taken {LAB} yet: make the call again" in refused_text(call(f"curl -s http://{LAB}/"))
    assert pod.ran == [] and counted(ctx.store) == [LAB]
    standing(ctx.store.dir, ctx.store.head()[1] + 1)
    assert not tool_text(call(f"curl -s http://{LAB}/")).startswith("REFUSED")


@pytest.mark.parametrize("mode", ("record", None))
def test_nothing_waits_for_a_gateway_that_refuses_nothing_or_is_not_there(lab, monkeypatch, mode):
    ctx, pod, call = lab
    if mode:
        standing(ctx.store.dir, 0, mode)
    monkeypatch.setattr(G, "wait_applied", lambda *a: pytest.fail("waited"))
    assert not tool_text(call(f"curl -s http://{LAB}/")).startswith("REFUSED") and len(pod.ran) == 1


def test_a_call_that_counts_nothing_asks_no_file_of_the_gateway(lab, monkeypatch):
    ctx, pod, call = lab
    standing(ctx.store.dir, 0)
    monkeypatch.setattr(G, "_object", lambda p: pytest.fail(f"read {p}"))
    assert not tool_text(call("curl -s http://10.0.0.1/")).startswith("REFUSED") and len(pod.ran) == 1


# ---------------------------------------------------------------- a run the gateway cut

@pytest.fixture
def worker(tmp_path, monkeypatch):
    return Worker(tmp_path, monkeypatch, "scout", scope=(f"cidr {NET}",), type_="client", mode="supervised")


def begun(w: Worker, pipeline: str) -> str:
    """A job of `w`'s session recorded as the run of `pipeline` it is, which ends once `go` is there."""
    jid = w.call("job_start", command=f"while [ ! -e {w.ws}/go ]; do sleep 0.02; done").strip()
    assert ran(w.ctx, pipeline, NET, "started", job=jid) is None
    return jid


def held(w: Worker, monkeypatch) -> None:
    """The engagement asks for a gateway that enforces, and the pod stands behind it."""
    w.ctx.exec.enforce = "eng"
    monkeypatch.setattr(w.ctx.exec, "require_behind", lambda: None)


def over(w: Worker, *jobs: str) -> list[str]:
    (w.ws / "go").touch()
    return [w.call("job_wait", job_id=j, max_seconds=30) for j in jobs]


def test_a_run_with_a_refused_contact_in_its_span_settles_cut_and_says_which_hosts(worker):
    w = worker
    jid = begun(w, "ext-archive")
    refuses(w.st.dir, ARCHIVE)
    refuses(w.st.dir, dst="192.0.2.77")                                # one the record has no name for goes by its address
    refuses(w.st.dir, ARCHIVE, port=80)
    [told] = over(w, jid)
    run = RN.job(w.st.state, jid)
    assert run is not None and run.unreached == (ARCHIVE, "192.0.2.77") and (run.status, run.exit) == ("ended", 0)
    assert run.cut and run.closes and run.ran and run.settles
    assert run.reason and all(x in run.reason for x in (f"{ARCHIVE}, 192.0.2.77", "`pod.extra_allow`", "`magi gateway report --rows`"))
    assert f"ext-archive on {NET}: the gateway refused {ARCHIVE}" in told and "settles nothing" not in told
    assert RN.stands(run) == f"ended with exit 0 ({run.reason})"
    assert CL.owed(w.st.log) == []                                     # no target began to refuse


@pytest.mark.parametrize("contact", (None, {"at": 1.0}, {"verdict": "would refuse"}, {"verdict": "open", "reason": ""},
                                     {"reason": "web over UDP"}, {"reason": "excluded"}, {"way": "in", "reason": "inward, not booked"}))
def test_a_run_the_gateway_kept_off_nothing_settles(worker, contact):
    w = worker
    jid = begun(w, "ext-archive")
    if contact:
        refuses(w.st.dir, ARCHIVE, **contact)
    [told] = over(w, jid)
    run = RN.job(w.st.state, jid)
    assert run is not None and run.settles and run.unreached == () and run.reason is None and "gateway" not in told


def test_a_session_refused_by_its_name_cuts_a_run_and_one_no_rule_could_lift_does_not(worker):
    w = worker
    jid = begun(w, "ext-archive")
    judges(w.st.dir, "early.example.net", "name not admitted", at=time.time() - 60)
    for name, reason in ((ARCHIVE, "name not admitted"), ("shop.example.com", "forbidden path"), ("pay.example.com", "excluded")):
        judges(w.st.dir, name, reason)
    judges(w.st.dir, "seen.example.net", "name not admitted", verdict="would refuse")
    over(w, jid)
    run = RN.job(w.st.state, jid)
    assert run is not None and run.unreached == (ARCHIVE,) and run.settles


def test_a_run_the_vpn_had_no_way_for_is_cut_and_says_so_apart_from_what_no_list_names(worker):
    """Caught: the hosts of a scan whose tunnel fell are recorded as hosts that do not answer."""
    w = worker
    jid = begun(w, "ext-archive")
    refuses(w.st.dir, "dc01.corp.local", dst="10.0.0.9", port=445, reason=keeper.NO_WAY)
    refuses(w.st.dir, ARCHIVE)
    [told] = over(w, jid)
    run = RN.job(w.st.state, jid)
    assert run is not None and run.unreached == ("10.0.0.9", ARCHIVE) and run.cut and run.settles
    assert run.reason == f"{RN.refused(['10.0.0.9'], RN.UNROUTED)}; {RN.refused([ARCHIVE])}" and RN.UNROUTED in told


def test_a_run_the_gateway_closed_under_does_not_settle_and_says_so(worker):
    w = worker
    jid = begun(w, "ext-archive")
    refuses(w.st.dir, reason="rules older than a minute")
    [told] = over(w, jid)
    run = RN.job(w.st.state, jid)
    assert run is not None and (run.status, run.unreached) == ("ended", ()) and not run.settles and not run.cut and run.failed == 1
    assert run.reason == RN.CLOSED and RN.CLOSED in told
    assert "it did not complete" in RN.stands(run)


@pytest.mark.security
@pytest.mark.parametrize("says", ("nothing", "nothing since", "a start after the job's", "nothing of the job's end"))
def test_s6_a_run_whose_gateway_died_or_fell_silent_settles_nothing_and_says_so(worker, monkeypatch, says):
    w, d = worker, worker.st.dir
    held(w, monkeypatch)
    monkeypatch.setattr(G, "during", partial(G.during, timeout=0.2))
    standing(d, 0)
    noted(d)
    jid = begun(w, "ext-archive")
    if says == "nothing":
        (d / "gateway/out/state.json").unlink()
    elif says == "nothing since":
        standing(d, 0, at=time.time() - 30)
    elif says == "a start after the job's":
        standing(d, 0, started=time.time())
    else:
        refuses(d, ARCHIVE)                                            # its last reading of the kernel
    [told] = over(w, jid)
    run = RN.job(w.st.state, jid)
    assert run is not None and (run.status, run.exit, run.failed) == ("ended", None, 1) and not run.settles
    assert RN.GONE in (run.reason or "") and "it settles nothing" in told
    assert run.unreached == ((ARCHIVE,) if says == "nothing of the job's end" else ())


@pytest.mark.parametrize("mode", ("enforce", "record"))
def test_a_run_whose_gateway_lived_through_it_and_refused_nothing_settles(worker, monkeypatch, mode):
    w = worker
    standing(w.st.dir, 0, mode)
    if mode == "enforce":
        held(w, monkeypatch)
        noted(w.st.dir)
    [told] = over(w, begun(w, "ext-archive"))
    [run] = RN.of(w.st.state, w.row).values()
    assert run.settles and run.reason is None and "gateway" not in told


def test_two_runs_that_overlap_both_carry_the_host(worker):
    w = worker
    jobs = [begun(w, name) for name in ("ext-archive", "ext-passive")]
    refuses(w.st.dir, ARCHIVE)
    over(w, *jobs)
    assert [run.unreached for j in jobs if (run := RN.job(w.st.state, j))] == [(ARCHIVE,)] * 2


def test_the_end_of_a_run_waits_for_what_the_gateway_has_yet_to_write(worker):
    """The gateway writes its contacts every few seconds: a run cut in its last ones would read as whole."""
    w = worker
    standing(w.st.dir, 0)
    jid = begun(w, "ext-archive")

    def writes() -> None:
        time.sleep(1.0)
        refuses(w.st.dir, ARCHIVE)                                     # and the file is dated past the job's end
    late = threading.Thread(target=writes)
    late.start()
    over(w, jid)
    late.join()
    run = RN.job(w.st.state, jid)
    assert run is not None and run.unreached == (ARCHIVE,)


def test_the_port_of_a_shared_address_is_unreached_by_its_address_and_a_name_that_reads_as_a_secret_too(worker):
    """The name was reached on the web, and a record the secret gate refuses would leave the run started for good."""
    w = worker
    jid = begun(w, "ext-archive")
    refuses(w.st.dir, "www.example.com", reason=keeper.SHARED, dst="104.16.1.1", port=8443)
    refuses(w.st.dir, "2d711642b726b04401627ca9fbac32f5.example.net", dst="192.0.2.78")
    over(w, jid)
    run = RN.job(w.st.state, jid)
    assert run is not None and run.unreached == ("104.16.1.1", "192.0.2.78")


def test_a_cut_pipeline_is_started_again_where_a_whole_one_is_not(tmp_path):
    pod, ctx = JobPod(), scout(tmp_path, Policy())
    inventory(ctx.store, "www.acme.test", resolves_to=["10.0.0.5"], sources=["dnsx"])
    call = partial(caller(mcp_over(ctx, pod)), "pipeline_start", pipeline="ext-ports", seed="acme.test")
    assert "job j1" in tool_text(call())
    refuses(ctx.store.dir, ARCHIVE)
    assert ran(ctx, "ext-ports", "*.acme.test", "ended", job="j1", code=0) is None
    assert "job j2" in tool_text(call())
    (ctx.store.dir / "gateway/out/contacts.jsonl").unlink()
    assert ran(ctx, "ext-ports", "*.acme.test", "ended", job="j2", code=0) is None
    assert "not run again" in tool_text(call()) and len(pod.jobs) == 2


# ---------------------------------------------------------------- what becomes a question

@pytest.fixture
def run(tmp_path):
    """`run(policy, scope.in entries, scope.out entries)`: a client's engagement under that unknown-host policy, its
    coordinator; closed as the test ends."""
    made = []

    def one(policy: str = "gate", inside=(("host", "example.com"),), out=()):
        d = amend_engagement(scoped(tmp_path, inside, type_="client", out=out), scope=lambda was: {**was, "unknown_hosts": policy})
        made.append(coordinator(d, idle_runtime()))
        return made[-1]
    yield one
    for c in made:
        c.close()


EARLIER = 5.0      # seconds: what the gateway wrote before the last second is a pass's to read


def asked(c) -> list[str]:
    run_coordinator(c, once=True)
    return [g["host"] for g in open_gates(c.store, "scope")]


def test_a_refused_name_under_a_domain_of_the_scope_opens_one_gate_and_any_other_none(run):
    c = run()
    ago = time.time() - EARLIER
    refuses(c.eng_dir, "api.example.com", at=ago)
    refuses(c.eng_dir, "tracker.example.net", at=ago)
    refuses(c.eng_dir, at=ago)
    assert asked(c) == ["api.example.com"]
    judges(c.eng_dir, "cdn.example.com", "name not admitted", at=ago)
    judges(c.eng_dir, "pay.example.com", "forbidden path", at=ago)
    c._refusals_read = 0.0
    assert asked(c) == ["api.example.com", "cdn.example.com"]           # refused by its name alone, at an address in scope
    refuses(c.eng_dir, "api.example.com", at=time.time() - 1.0, port=8443)
    time.sleep(1.1)
    assert asked(c) == ["api.example.com", "cdn.example.com"]


@pytest.mark.parametrize("status", ("approved", "denied"))
def test_a_destination_the_operator_answered_for_is_not_asked_about_again(run, status):
    c = run()
    refuses(c.eng_dir, "api.example.com", at=time.time() - EARLIER)
    asked(c)
    decide(c.store, "coordinator", status)
    assert asked(c) == []
    assert [(r["host"], r["action"]) for r in c.store.state["scope_rules"]] == [
        ("api.example.com", "allow" if status == "approved" else "deny")]
    c._refusals_read = 0.0                                             # another run reads the same record
    assert asked(c) == []


@pytest.mark.parametrize("policy", ("refuse", "allow"))
def test_no_other_policy_asks(run, policy):
    c = run(policy)
    refuses(c.eng_dir, "api.example.com", at=time.time() - EARLIER)
    assert asked(c) == []


@pytest.mark.parametrize("contact", ({"verdict": "would refuse"}, {"reason": "excluded"}, {"reason": "rules older than a minute"},
                                     {"reason": "web over UDP"}, {"reason": "forbidden path"}, {"reason": keeper.NO_WAY, "dst": "10.0.0.9"}))
def test_a_refusal_no_answer_would_lift_asks_nothing(run, contact):
    c = run()
    refuses(c.eng_dir, "api.example.com", at=time.time() - EARLIER, **contact)
    assert asked(c) == []


def test_a_host_the_scope_admits_or_excludes_by_now_is_not_asked_about(run):
    c = run(inside=(("host", "example.com"), ("host", "in.example.com")), out=(("host", "no.example.com"),))
    refuses(c.eng_dir, "in.example.com", "no.example.com", at=time.time() - EARLIER)
    assert asked(c) == []


def test_a_port_of_a_shared_address_that_bears_a_name_in_scope_asks_for_the_address_and_names_the_port(run):
    c = run()
    ago = time.time() - EARLIER
    refuses(c.eng_dir, "example.com", at=ago, reason=keeper.SHARED, dst="104.16.1.1", port=8443)
    refuses(c.eng_dir, "pypi.org", at=ago, reason=keeper.SHARED, dst="104.16.1.2", port=8443)
    assert asked(c) == ["104.16.1.1"]
    [gate] = open_gates(c.store, "scope")
    assert "104.16.1.1 on port 8443" in gate["next_step"] and "example.com" in gate["next_step"]


def test_the_reasons_read_are_the_gateways_own():
    assert G.KINDS == {keeper.SHARED: "shared", keeper.SCOPE: "unlisted", keeper.NAME: "unlisted", keeper.NO_WAY: "unrouted",
                       keeper.STALE: "closed", keeper.NO_RULES: "closed"}
