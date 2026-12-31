"""Progress (`state/progress.py`): the one definition of what a recording adds to the ledger. The coordinator reads it
across a handler session (a target's evidence: the spawn breaker and stuck detection), the tool budget across one
recording call (the ledger's evidence: the progress window of a budget extension and of the stall watch); the records
a session still makes at its tool cap."""
from typing import Any

import pytest
from fixtures.coordinator import (
    CLEAN,
    SI,
    handback,
    handler_script,
    lab,
    run_coordinator,
)
from fixtures.ledger_seed import seeded_store
from fixtures.pod import MemoryPod
from fixtures.worker import (
    caller,
    drafts_pod,
    mcp_over,
    refused_text,
    text_caller,
    tool_text,
    watch_progress,
    worker_ctx,
)

from magi.mcp.budget import ToolBudget
from magi.mcp.recording import recorded
from magi.mcp.registry import TOOLS
from magi.mcp.worker import build_worker_mcp
from magi.state import EventStore
from magi.state import progress as PG
from magi.state import rows as RW

_FINDING = {"title": "weak login", "severity": "high", "draft": "findings/h1-login.md", "artifact": "evidence/a.txt",
            "root_cause": "weak-login-password"}
_DEADEND = {"objective": "sqli on /login", "failure_signature": "waf 403", "deadend_kind": "structural"}
_CRED = {"cred": "evidence/c1.txt", "type": "password", "found_on": "h1"}
_COMPONENT = {"component": "src/app", "scope_item": "h1"}
_CLEANUP = {"what": "a web shell", "where": "/var/www/s.php", "cleanup_kind": "artifact"}


# ---------------------------------------------------------------- the definition

def test_gained_is_a_key_the_earlier_set_lacks():
    a, b = ("hosts", "h1", "port", 80, "tcp"), ("findings", "F-001")
    assert PG.gained(frozenset({a}), frozenset({a, b})) and not PG.gained(frozenset({a, b}), frozenset({a, b}))
    assert not PG.gained(frozenset({a, b}), frozenset({a}))                        # evidence that goes is no progress
    assert PG.gained(None, frozenset({a})) and not PG.gained(None, frozenset())      # no baseline: all of it is new


def test_a_target_holds_the_evidence_recorded_on_it_and_the_ledger_all_of_it(tmp_path):
    s = seeded_store(tmp_path, ("10.0.0.5", "10.0.0.6"))
    s.apply({"kind": "map.upsert_host", "host": "10.0.0.5", "ports": ["22/tcp:ssh"], "facts": ["os=linux"]})
    s.apply({"kind": "map.upsert_host", "host": "10.0.0.6", "ports": ["445/tcp:smb"]})
    s.apply({"kind": "deadend.add", "objective": "guess ssh", "failure_signature": "locked", "target": "10.0.0.6",
             "deadend_kind": "structural"})
    first, second, everything = s.evidence("10.0.0.5"), s.evidence("10.0.0.6"), s.evidence()
    assert len(first) == 2 and len(second) == 2 and first | second == everything and not first & second


# ---------------------------------------------------------------- one definition, two consumers

def _logged_in(**entry: str) -> dict[str, Any]:
    return {"outcomes": [{"cred": "evidence/c1.txt", "place": "host", "answers": {"opened": ["h1"]}, **entry}]}


# (tool, arguments, whether it is progress): each call finds the ledger the calls before it left
STEPS: list[tuple[str, dict[str, Any], bool]] = [
    ("record_map", {"hosts": [{"host": "h1", "ports": ["80/tcp:http"]}]}, True),                          # a new port
    ("record_map", {"hosts": [{"host": "h1", "ports": ["80/tcp:http"]}]}, False),                         # the same port again
    ("record_map", {"hosts": [{"host": "h1", "facts": ["banner=nginx"]}]}, True),                         # a new fact
    ("record_map", {"hosts": [{"host": "h1", "facts": ["banner=nginx"]}]}, False),                        # the same fact again
    ("record_map", {"hosts": [{"host": "h1", "facts": ["banner=nginx 1.24"]}]}, True),                    # the fact with a new value
    ("record_map", {"hosts": [{"host": "h1", "note": "login page only", "tags": ["web"], "os": "linux"}]}, False),
    ("record_map", {"components": [{**_COMPONENT, "entrypoints": ["POST /login"]}]}, True),                    # a mapped component
    ("record_map", {"components": [{**_COMPONENT, "entrypoints": ["POST /login"]}]}, False),
    ("record_map", {"components": [{**_COMPONENT, "facts": ["framework=flask"]}]}, True),
    ("record_map", {"components": [{**_COMPONENT, "facts": ["framework=flask"]}]}, False),
    ("record_deadend", _DEADEND, True),
    ("record_deadend", _DEADEND, False),
    ("record_finding", _FINDING, True),
    ("record_finding", _FINDING, False),                                                      # the same draft: that finding
    ("record_cred", _CRED, True),
    ("record_cred", _CRED, False),
    ("record_outcome", _logged_in(service="ssh"), True),                                      # now known to work on h1
    ("record_outcome", _logged_in(service="ssh"), False),
    ("record_outcome", _logged_in(service="443/tcp", place="service"), True),                 # and at an application of it
    ("record_chainlink", {"from": "h1", "to": "h2", "via": "ssh", "credential": "evidence/c1.txt"}, True),
    ("record_chainlink", {"from": "h1", "to": "h2", "via": "ssh", "credential": "evidence/c1.txt"}, False),
    ("record_chainlink", {"from": "h1", "to": "h3", "via": "smb", "status": "hypothesis"}, True),        # a new link
    ("record_chainlink", {"from": "h1", "to": "h3", "via": "smb", "status": "hypothesis"}, False),
    ("record_chainlink", {"from": "h1", "to": "h3", "via": "smb", "status": "confirmed"}, True),         # confirmed
    ("record_chainlink", {"from": "h1", "to": "h3", "via": "smb"}, False),                                # no status named
    ("record_chainlink", {"from": "h1", "to": "h3", "via": "smb", "status": "failed"}, True),            # failed after all
    ("record_attempt", {"facet": "auth", "outcome": "failed", "note": "default credentials"}, False),
    ("record_attempt", {"facet": "auth", "outcome": "failed", "note": "default credentials"}, False),
    ("record_attempt", {"facet": "web", "outcome": "structural"}, False),
    ("record_attempt", {"facet": "auth", "outcome": "advanced", "note": "a session cookie"}, True),
    ("record_attempt", {"facet": "auth", "outcome": "advanced", "note": "the cookie works on /admin"}, False),  # that facet again
    ("record_attempt", {"facet": "admin", "outcome": "advanced", "note": "the admin panel loads"}, True),     # another facet
    ("record_attempt", {"facet": "auth", "outcome": "achieved"}, True),
    ("record_cleanup", _CLEANUP, False),
    ("record_inventory", {"entries": [{"asset": "app.corp.test", "sources": ["ct"]}]}, True),             # a new asset
    ("record_inventory", {"entries": [{"asset": "app.corp.test", "sources": ["ct", "dnsx"]}]}, False),    # seen again
    ("record_inventory", {"entries": [{"asset": "app.corp.test", "cls": "owned",
                                       "evidence": "the registrant is the client"}]}, True),              # now classed
    ("record_inventory", {"entries": [{"asset": "app.corp.test", "evidence": "its certificate too"}]}, False),
    ("record_inventory", {"entries": [{"asset": "app.corp.test", "live": True, "services": ["web"]}]}, True),  # probed
    ("record_inventory", {"entries": [{"asset": "app.corp.test", "live": False}]}, True),                 # found down
    ("record_inventory", {"entries": [{"asset": "app.corp.test", "live": True}]}, False),                 # live as before
    ("record_inventory", {"entries": [{"asset": "app.corp.test", "cls": "third-party"}]}, True),          # classed anew
    ("record_inventory", {"entries": [{"asset": "app.corp.test", "cls": "owned", "bucket": "managed"}]}, True),
    ("record_inventory", {"entries": [{"asset": "app.corp.test", "cls": "third-party", "bucket": "stale"}]}, True),
    ("record_inventory", {"entries": [{"asset": "app.corp.test", "cls": "owned", "bucket": "managed"}]}, False),
]


def test_the_budget_and_the_coordinators_target_evidence_decide_every_recording_alike(tmp_path):
    """The budget's mark, the target's evidence and the whole ledger's: all three say progress or none does."""
    ctx = worker_ctx(tmp_path, "handler")
    call, st = text_caller(mcp_over(ctx, drafts_pod(_FINDING["draft"]))), ctx.store
    st.apply({"kind": "scope.add", "section": "in", "entry_kind": "host", "value": "h1", "source": "engagement.yaml"})
    for tool, args, expected in STEPS:
        marked = watch_progress(ctx)
        target, ledger = st.evidence("h1"), st.evidence()
        text = call(tool, **args)
        assert not text.startswith(("REFUSED", "ERROR")), (tool, args, text)
        got = (marked(), PG.gained(target, st.evidence("h1")), PG.gained(ledger, st.evidence()))
        assert got == (expected,) * 3, (tool, args)


def test_a_right_the_target_did_not_show_is_progress_once_whoever_shows_it_and_a_weaker_one_or_another_way_to_it_is_none(tmp_path):
    """What the lines of a login tool give, as the harness records them for the session's job, and a session's word."""
    ctx = worker_ctx(tmp_path, "handler")
    st, mine = ctx.store, {"cred": "loot/api.key"}
    st.apply({"kind": "cred.set", **mine, "type": "api-key", "found_on": "h1"})
    st.apply({"kind": "cred.set", "cred": "loot/old.key", "type": "api-key", "username": "ops", "found_on": "h1"})
    st.apply({"kind": "map.upsert_host", "host": "h1", "hostnames": ["api.h1.test"]})

    def login(answer: str, **fields: Any) -> tuple[bool, bool, bool]:
        host, names = fields.pop("host", "h1"), fields.pop("names", [])
        marked, target, ledger = watch_progress(ctx), st.evidence("h1"), st.evidence()
        recorded(ctx, st, [{"kind": "login.seen", "service": "ssh", "answers": {answer: {host: names}}, **mine, **fields}])
        return marked(), PG.gained(target, st.evidence("h1")), PG.gained(ledger, st.evidence())
    new, old = (True,) * 3, (False,) * 3
    assert login("refused", names=["ops"]) == old
    assert login("opened", names=["ops"]) == new and login("opened", names=["ops"]) == old
    assert login("opened", names=["ops"], cred="loot/old.key", host="api.h1.test") == old      # the same right by another way
    assert login("runs", names=["ops"]) == new and login("opened", names=["ops"]) == old
    assert login("opened", basis="word", place="service", service="443/tcp") == new             # the key's own, at a service
    assert login("opened", basis="word", place="service", service="8443/tcp") == new
    assert login("opened", names=["ops"], cred="") == old                                      # no recorded credential: no right
    assert login("opened", names=["ops"], host="h2") == (True, False, True)


def test_a_record_on_another_host_is_the_sessions_progress_and_not_its_targets(tmp_path):
    ctx = worker_ctx(tmp_path, "handler")
    call, st = caller(build_worker_mcp(ctx)), ctx.store
    mine = st.evidence("h1")
    marked = watch_progress(ctx)
    call("record_map", hosts=[{"host": "h2", "ports": ["22/tcp:ssh"]}])                       # a pivot host it found
    assert marked() and not PG.gained(mine, st.evidence("h1"))


_NMAP = ('<nmaprun><host><status state="up"/><address addr="10.0.0.9" addrtype="ipv4"/><ports>'
         '<port protocol="tcp" portid="80"><state state="open"/><service name="http"/></port></ports></host></nmaprun>')
_FFUF = ('{"commandline":"ffuf -u http://10.0.0.9/FUZZ -w common.txt -of json -o recon/scan.json",'
         '"time":"2026-10-29T10:12:44Z","results":[{"input":{"FFUFHASH":"4f8a1","FUZZ":"admin"},"position":1,'
         '"status":301,"length":178,"words":6,"lines":8,"content-type":"text/html","redirectlocation":"/admin/",'
         '"scraper":{},"duration":48213377,"resultfile":"","url":"http://10.0.0.9/admin","host":"10.0.0.9"}],'
         '"config":{"url":"http://10.0.0.9/FUZZ","method":"GET","outputformat":"json"}}')


@pytest.mark.parametrize("path, text, fmt", [("recon/scan.xml", _NMAP, {}),
                                             ("recon/scan.json", _FFUF, {"format": "ffuf-json"})])
def test_an_ingested_scan_is_progress_once_and_the_same_file_again_is_none(tmp_path, path, text, fmt):
    ctx = worker_ctx(tmp_path, "handler")
    call = caller(mcp_over(ctx, MemoryPod({path: text})))

    def ingest() -> bool:
        marked = watch_progress(ctx)
        assert not tool_text(call("ingest_file", path=path, **fmt)).startswith(("REFUSED", "ERROR"))
        assert "10.0.0.9" in {h["host"] for h in RW.hosts(ctx.store.map)}
        return marked()
    assert ingest() and not ingest()


@pytest.mark.tool_bug
def test_budget_free_records_are_calls_of_the_stall_window_and_the_assignment_ending_tools_are_not(tmp_path):
    """A budget-free record is a call of the window: new evidence keeps it from stalling, the same record again is a
    spin. `skill_list`, like `handback`, is outside it."""
    def stalled(root, window: int, *calls: tuple[str, dict[str, Any]]) -> str | None:
        ctx = worker_ctx(root, "handler")
        ctx.budget = ToolBudget(None, stall_window=window)
        call = caller(mcp_over(ctx, drafts_pod(_FINDING["draft"])))
        for tool, args in calls:
            call(tool, **args)
        return ctx.budget.stall.stalled
    polls = [("job_tail", {"job_id": f"j{i}"}) for i in range(5)]
    assert stalled(tmp_path / "idle", 5, *polls)
    assert stalled(tmp_path / "recorded", 5, *polls[:2], ("record_finding", _FINDING), *polls[2:]) is None
    assert stalled(tmp_path / "spin", 3, *[("record_cleanup", _CLEANUP)] * 3)                   # the same record, no progress
    assert stalled(tmp_path / "counted", 2, polls[0], ("skill_load", {"name": "web-recon"}))
    assert stalled(tmp_path / "listed", 2, polls[0], ("skill_list", {})) is None


def test_a_changed_screenshot_counts_as_progress_for_the_budget_extension(tmp_path):
    """A screenshot whose pixels changed since the last one is progress (the model saw a new screen), so a screen
    helper at its call cap with recent screen progress gets its extension, not a wrap-up."""
    ctx = worker_ctx(tmp_path, "screen")
    for pixels, changed in ((b"one", True), (b"one", False), (b"two", True)):
        marked = watch_progress(ctx)
        ctx.budget.charge(TOOLS["gui_screenshot"])
        assert ctx.mark_screenshot(b"\xff\xd8" + pixels) is changed and marked() is changed


# ---------------------------------------------------------------- the records a session makes at its tool cap

def test_a_finding_a_credential_and_a_cleanup_still_land_at_the_tool_cap_and_the_counted_tools_stay_capped(tmp_path):
    ctx = worker_ctx(tmp_path, "handler")
    ctx.budget = ToolBudget(2)
    call = caller(mcp_over(ctx, drafts_pod(_FINDING["draft"])))
    for _ in range(2):
        assert not tool_text(call("skill_load", name="web-recon")).startswith("REFUSED")
    refused_text(call("exec", command="id"))                                   # a counted tool is refused at the cap
    assert ctx.budget.exhausted
    counted = ctx.budget.calls
    for tool, args in (("record_finding", _FINDING), ("record_cred", _CRED), ("record_cleanup", _CLEANUP)):
        assert not tool_text(call(tool, **args)).startswith("REFUSED"), tool
    assert ctx.budget.calls == counted and ctx.turn.refusal_streak == 0 and ctx.turn.last_result == "ok"      # none was counted
    s = ctx.store.state
    assert [f["id"] for f in s["findings"]] == ["F-001"] and [c["cred"] for c in s["cred_approvals"]] == [_CRED["cred"]]
    assert [x["what"] for x in s["cleanup"]] == [_CLEANUP["what"]]
    refused_text(call("exec", command="id"))
    refused_text(call("record_map", hosts=[{"host": "h1", "ports": ["22/tcp"]}]))
    assert ctx.budget.calls == counted + 2


# ---------------------------------------------------------------- the coordinator's stuck detection and spawn breaker

def _component(*entrypoints: str) -> dict[str, Any]:
    return {"kind": "map.upsert_component", "component": "src/app", "scope_item": SI, "entrypoints": list(entrypoints)}


def test_a_target_that_only_repeats_what_the_ledger_holds_is_held_by_the_spawn_breaker_and_one_that_adds_is_not(tmp_path):
    def run(root, entrypoint):
        def stage(n):
            return lambda call: handback("tried", next_objective=f"next {n}", next_stop_condition="x",
                                         emit=[_component(entrypoint(n))])

        script, calls = handler_script(*map(stage, range(1, 5)), CLEAN)
        d = lab(root, limits={"SPAWN_CAP": 2})
        status = run_coordinator(d, script, wait_for_operator=False)
        return status, len(calls), [(g["kind"], g["status"]) for g in EventStore(d).state["gates"]["open"]]

    assert run(tmp_path / "repeat", lambda n: "POST /login") == ("paused", 3, [("budget", "pending")])
    assert run(tmp_path / "grow", lambda n: f"GET /page{n}") == ("done", 5, [])
