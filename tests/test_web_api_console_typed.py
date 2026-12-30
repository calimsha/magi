"""The client's typed console (`web/api/console.py`): the `/`-line and the registry's grammar for it, the `@` mentions,
who may reach the console's routes, and a pod's terminal and desktop with the manual-control warning."""
import contextlib

import pytest
from fixtures.assistant import ScriptedRt
from fixtures.audit import audit_lines
from fixtures.coordinator import admitted
from fixtures.core import Core
from fixtures.engyaml import new_engagement
from fixtures.heartbeat import live_heartbeat
from fixtures.ledger_seed import last_seq, notes_of
from fixtures.manual_pod import TARGETS, closed_with, pod_app, run_live, shell_echo
from fixtures.runtime import fake_hub  # noqa: F401  (autouse: an in-memory hub serves the tools)
from fixtures.web import (
    ENG,
    BrowserClient,
    Containers,
    command,
    pod_status_is,
    seed_bounty,
    seeded_client,
    signed_in,
    stream_events,
)
from fixtures.web_console import (
    SECRET,
    _client,
    _say,
    _stream_of,
    _thread,
    _turn_of,
    _typed,
    _whole,
    planner_session_in_shadow,
)

from magi.commands import REGISTRY, CommandError
from magi.commands import console as CON
from magi.engagement import threads as TH
from magi.state import EventStore
from magi.web.app import create_app

DESKTOP = "http://127.0.0.1:6080/vnc.html"


# ---------------------------------------------------------------- the typed line and the mentions
def test_a_typed_line_runs_a_registry_command_and_it_and_its_result_are_recorded_in_its_thread(tmp_path):
    c, _root, d = seeded_client(tmp_path, browser=True)
    tid = _thread(c)
    ran = _typed(c, "/note keep the scan slow", tid).json()
    assert ran["ok"] is True and ran["redirect"] is None
    assert [(m["role"], m["text"]) for m in ran["messages"]] == [("command", "/note keep the scan slow"),
                                                                 ("result", ran["message"])]
    assert ran["messages"][0]["from_card"] is False and ran["messages"][1]["ok"] is True
    assert "operator: keep the scan slow" in notes_of(d)
    seq = last_seq(d)
    refused = _typed(c, "/handback 10.0.0.5", tid).json()           # no coordinator: refused, nothing written
    assert refused["ok"] is False and refused["message"].startswith("refused:")
    assert refused["messages"][1]["ok"] is False
    assert last_seq(d) == seq
    assert _typed(c, "/steer", tid).json()["ok"] is False
    status = _typed(c, "/status", tid).json()
    assert status["ok"] is True and "handler:" not in status["message"]
    assert "/steer" in _typed(c, "/help", tid).json()["message"]
    unknown = _typed(c, "/nosuch x", tid).json()
    assert unknown["ok"] is False and "nosuch" in unknown["message"]
    assert [x["role"] for x in TH.records(d, tid)] == ["command", "result"] * 6        # every line, with its result
    seq = last_seq(d)
    for other in ("deadbeef", "../x", "nothex!!"):                 # another thread than the planner's: refused unrun
        assert _typed(c, "/note again", other).status_code == 409
    assert last_seq(d) == seq
    r = _typed(c, "/note again").json()                             # no thread named: it runs, recorded nowhere
    assert r["ok"] is True and [m["id"] for m in r["messages"]] == ["", ""]
    assert len(TH.records(d, tid)) == 12


def test_a_typed_command_that_moves_the_engagement_records_nothing_and_names_where_it_went(tmp_path):
    c, _root, d = seeded_client(tmp_path, browser=True)
    live_heartbeat(d, "stopped")
    tid = _thread(c)
    r = _typed(c, "/archive --yes", tid).json()
    assert r["ok"] is True and "_archive/labs/box1@" in r["message"]
    assert r["messages"] == [] and r["redirect"] == {"page": "/"} and not d.exists()


def test_a_typed_command_with_a_secret_is_recorded_and_audited_without_it(tmp_path):
    c, root, d = seeded_client(tmp_path, browser=True)
    tid = _thread(c)
    r = _typed(c, "/cred add admin:hunter2-secret", tid)
    assert r.status_code == 200 and "hunter2-secret" not in r.text
    assert [m["text"] for m in r.json()["messages"] if m["role"] == "command"] == ["/cred add [redacted 20 chars]"]
    assert [x["text"] for x in TH.records(d, tid) if x["role"] == "command"] == ["/cred add [redacted 20 chars]"]
    assert "hunter2-secret" not in "".join(p.read_text() for p in (d / "threads").iterdir() if p.is_file())
    assert "hunter2-secret" not in (root / ".audit.jsonl").read_text()


def test_a_secret_typed_as_free_text_is_redacted_in_the_audit_line_and_ordinary_text_is_kept_as_typed(tmp_path):
    planner_session_in_shadow()
    c, root, _d = _client(tmp_path, ScriptedRt())
    with c:
        tid = _thread(c)
        for text in ("password: Summer2024!", "look at 8080"):
            c.post(f"{ENG}/commands/steer", json={"target": "*", "text": text})
            c.post(f"{ENG}/commands/note", json={"text": text})
            _say(c, tid, text)
            _typed(c, text, tid)
            _typed(c, f"/nosuch {text}", tid)
    assert "Summer2024!" not in (root / ".audit.jsonl").read_text()
    kept = [(a["path"].rsplit("/", 1)[-1], a["form"]["text"]) for a in audit_lines(root) if "text" in a.get("form", {})]
    for text in ("password: [secret: redacted]", "look at 8080"):
        assert [(route, value) for route, value in kept if text in value] == [
            ("steer", text), ("note", text), ("messages", text), ("console", text), ("console", f"/nosuch {text}")]
    for action in ("cmd.steer", "cmd.note"):
        details = [a["detail"] for a in audit_lines(root, action)]
        assert len(details) == 2 and "password: [secret: redacted]" in details[0] and "look at 8080" in details[1]


def test_plain_text_posted_to_the_console_route_is_refused_and_records_nothing(tmp_path):
    c, _root, d = seeded_client(tmp_path, browser=True)
    tid = _thread(c)
    seq = last_seq(d)
    for text in ("why is the gate open?", "", "   "):
        assert _typed(c, text, tid).status_code == 400
    assert TH.records(d, tid) == [] and last_seq(d) == seq


def test_the_mentions_list_the_targets_and_findings_that_hold_what_was_typed(tmp_path):
    c, _root, _d = seeded_client(tmp_path, browser=True)

    def values(q: str) -> list[str]:
        return [m["value"] for m in c.get(f"{ENG}/mentions", params={"q": q}).json()["mentions"]]
    everything = c.get(f"{ENG}/mentions").json()["mentions"]
    assert {(m["kind"], m["value"]) for m in everything} == {("target", "10.0.0.5"), ("finding", "F1")}
    assert values("WEAK") == ["F1"] and values("10.0") == ["10.0.0.5"] and values("nothing") == []


def test_on_a_secret_gated_type_a_message_is_stored_redacted_and_the_client_reads_the_stored_form(tmp_path):
    """The model reads the stored, redacted form too."""
    planner_session_in_shadow()
    root, d = seed_bounty(tmp_path)
    rt = ScriptedRt({"opus": f"The leak shows {SECRET}."})
    base = "/api/e/bugbounty/prog"
    with signed_in(root, runs=Core(rt)) as c:
        tid = _thread(c, base)
        sent = c.post(f"{base}/threads/{tid}/messages", json={"text": f"is {SECRET} still valid?"}).json()
        [operator] = sent["messages"]
        done = stream_events(c, _stream_of(tid, _turn_of(c, tid, operator["id"], base), base))[-1][1]
        read = c.get(f"{base}/threads/{tid}").json()["messages"]
        whole = [m for line in read for m in _whole(c, tid, line["id"], base)]
    assert "Hunter2" not in operator["text"] and operator["text"] != f"is {SECRET} still valid?"
    assert "Hunter2" not in done["text"] and "Hunter2" not in done["html"]
    assert len(read) == len(whole) == 2 and "Hunter2" not in str([read, whole])
    assert "Hunter2" not in (d / "threads" / f"{tid}.jsonl").read_text()
    assert "Hunter2" not in rt.texts[0]


# ---------------------------------------------------------------- the pod's terminal and desktop
def test_the_terminal_entry_is_the_manual_control_warning_asked_again_at_every_call(tmp_path):
    """The warning's button connects to the socket that acknowledges it (`?ack=1`); the plain one is refused before
    accept."""
    c, _root, d = seeded_client(tmp_path, browser=True, docker_client=Containers())
    plain, ack = "/ws/labs/box1/terminal", "/ws/labs/box1/terminal?ack=1"
    quiet = {"pod": "exegol-box1", "ws_path": plain, "ws_ack_path": ack, "runs": []}
    assert c.get(f"{ENG}/terminal").json() == quiet
    live_heartbeat(d, "running", running=TARGETS, age_s=600)        # a heartbeat that stopped ticking is no run
    assert c.get(f"{ENG}/terminal").json() == quiet
    live_heartbeat(d, "running", running=TARGETS)
    runs = [{"ref": "labs/box1", "status": "running", "workers": [f"handler:{t}" for t in TARGETS]}]
    assert c.get(f"{ENG}/terminal").json() == {**quiet, "runs": runs}          # the workers of every target, not one's
    assert c.get("/api/term/exegol-box1").json() == {"pod": "exegol-box1", "ws_path": "/ws/term/exegol-box1",
                                                    "ws_ack_path": "/ws/term/exegol-box1?ack=1", "runs": runs}
    assert c.get("/api/term/magi-runner-pi").json()["runs"] == []
    for url in (plain, "/ws/term/exegol-box1"):                     # the sockets the entry names refuse without it
        assert closed_with(c, url) == 4409, url
    live_heartbeat(d, "stopped")
    assert c.get(f"{ENG}/terminal").json() == quiet                 # the run ended: the entry follows it


def test_the_terminal_entries_name_only_the_containers_the_allowlist_admits(tmp_path):
    """The allowlist is exact: a configured runner and the pods of the root's engagements, never an infra container."""
    c, root, _d = seeded_client(tmp_path, browser=True, docker_client=Containers())
    new_engagement(root / "labs" / "lab-box", "lab-box", "lab")
    for name in ("magi-runner-pi", "exegol-box1", "exegol-lab-box"):
        assert c.get(f"/api/term/{name}").status_code == 200, name
    for name in ("magi-docker-proxy", "magi-docker-proxy-web", "magi-core", "magi-web", "exegol-other", "magi-whatever",
                 "lab-box", "magi-runner-lab"):
        assert c.get(f"/api/term/{name}").status_code == 404, name
    assert c.get("/api/e/labs/lab-box/terminal").status_code == 200


@contextlib.contextmanager
def _heartbeat_run(d):
    """A run live on `d` by its ticking heartbeat, which reads `stopped` once the block ends."""
    live_heartbeat(d, "running", running=TARGETS)
    yield
    live_heartbeat(d, "stopped")


def _desktop_entry_follows_the_run(c, monkeypatch, live) -> None:
    """box1's desktop entry against the run `live()` holds: a redirect without one, the warning during it, a page for
    `vnc://` and a 404 for a pod with no desktop."""
    status = pod_status_is(monkeypatch, {"container": "exegol-box1", "status": "running", "mode": "wrapper",
                                         "desktop_url": DESKTOP})
    entry = c.get(f"{ENG}/desktop").json()
    assert entry == {"type": "labs", "slug": "box1", "pod": "exegol-box1", "url": DESKTOP, "runs": [], "redirect": True}
    with live():
        warned = c.get(f"{ENG}/desktop").json()
        assert warned["redirect"] is False and warned["url"] == DESKTOP and [r["ref"] for r in warned["runs"]] == ["labs/box1"]
    assert c.get(f"{ENG}/desktop").json()["redirect"] is True                        # the run ended: the entry follows it
    status["desktop_url"] = "vnc://127.0.0.1:5901"
    vnc = c.get(f"{ENG}/desktop").json()
    assert vnc["url"] == "vnc://127.0.0.1:5901" and vnc["redirect"] is False and vnc["runs"] == []
    del status["desktop_url"]
    gone = c.get(f"{ENG}/desktop")
    assert gone.status_code == 404 and "publishes no desktop" in gone.json()["detail"]


def test_the_desktop_entry_says_whether_the_client_goes_on_at_once_and_the_runs_that_warn(tmp_path, monkeypatch):
    c, _root, d = seeded_client(tmp_path, browser=True, docker_client=Containers())
    _desktop_entry_follows_the_run(c, monkeypatch, lambda: _heartbeat_run(d))


_PLAIN, _ACK = "/ws/labs/box1/terminal", "/ws/labs/box1/terminal?ack=1"


# ---------------------------------------------------------------- a pod's manual entries while a run is live
@pytest.mark.security
@pytest.mark.parametrize("evidence", ["lock", "heartbeat", "process"])
def test_a_run_live_on_a_pod_holds_every_way_into_its_shell_until_the_operator_acknowledges(tmp_path, monkeypatch, evidence):
    """The sockets are refused before accept, so not even a probe reaches the container; only `ack=1` on the socket
    itself acknowledges."""
    c, d, pod, _runner = pod_app(tmp_path, monkeypatch, evidence)
    with run_live(d, evidence):
        for url, plain, ack in ((f"{ENG}/terminal", _PLAIN, _ACK),
                                (f"{ENG}/terminal?ack=1&id=10.0.0.5", _PLAIN, _ACK),       # nothing the entry's URL carries acknowledges
                                ("/api/term/exegol-box1", "/ws/term/exegol-box1", "/ws/term/exegol-box1?ack=1")):
            entry = c.get(url).json()
            assert [r["ref"] for r in entry["runs"]] == ["labs/box1"], url
            assert (entry["pod"], entry["ws_path"], entry["ws_ack_path"]) == ("exegol-box1", plain, ack), url
        if evidence != "process":                                          # the workers of every target, not one's
            [run] = c.get(f"{ENG}/terminal", params={"id": TARGETS[0]}).json()["runs"]
            assert run["workers"] == [f"handler:{t}" for t in TARGETS]
        for url in (_PLAIN, "/ws/term/exegol-box1", f"{_PLAIN}?ack=", f"{_PLAIN}?ack=0", "/ws/term/exegol-box1?ack=yes"):
            assert closed_with(c, url) == 4409, url
        assert pod.execs == {} and pod.shells == []
        shell_echo(c, _ACK)
        assert len(pod.shells) == 1
        shell_echo(c, "/ws/term/exegol-box1?ack=1")
        assert len(pod.shells) == 2


@pytest.mark.parametrize("state", ["paused", "stale heartbeat only"])
def test_with_no_run_live_the_terminal_opens_at_once_and_a_stale_heartbeat_alone_is_no_run(tmp_path, monkeypatch, state):
    """A heartbeat that stopped ticking, with no lock held and no process, is no run."""
    c, d, pod, _runner = pod_app(tmp_path, monkeypatch)
    if state != "paused":
        live_heartbeat(d, "running", running=TARGETS, age_s=600)
    for url, ws in ((f"{ENG}/terminal", _PLAIN), ("/api/term/exegol-box1", "/ws/term/exegol-box1")):
        entry = c.get(url).json()
        assert entry["runs"] == [] and entry["ws_path"] == ws, url
        shell_echo(c, ws)
    assert len(pod.shells) == 2


def test_a_runner_terminal_never_waits_for_a_run(tmp_path, monkeypatch):
    c, d, pod, runner = pod_app(tmp_path, monkeypatch)
    live_heartbeat(d, "running", running=TARGETS)
    entry = c.get("/api/term/magi-runner-pi").json()
    assert entry["runs"] == [] and entry["ws_path"] == "/ws/term/magi-runner-pi"
    shell_echo(c, entry["ws_path"])
    assert len(runner.shells) == 1 and pod.execs == {}


def test_the_desktop_entry_goes_on_at_once_with_no_run_live_and_holds_the_link_behind_the_warning_while_one_is(
        tmp_path, monkeypatch):
    """The pod's noVNC is its own endpoint, outside MAGI, so the entry asks again at every visit."""
    c, d, _pod, _runner = pod_app(tmp_path, monkeypatch)
    _desktop_entry_follows_the_run(c, monkeypatch, lambda: run_live(d, "lock"))
    anon = BrowserClient(create_app(d.parents[1], token="s3cret"))
    r = anon.get(f"{ENG}/desktop")
    assert r.status_code == 401 and r.json() == {"error": "login required"}


# ---------------------------------------------------------------- a decision picks its one gate; the grammar
def test_a_decision_picks_the_one_gate_it_names_or_the_only_one_pending_and_a_step_ignores_the_spacing(tmp_path):
    c, _root, d = seeded_client(tmp_path / "bare", browser=True)
    assert _typed(c, "/approve").json()["ok"] is True                              # the only gate pending needs no name
    admitted(d)                                                                    # no run live: the next run's pass
    assert EventStore(d).state["gates"]["open"][0]["status"] == "approved"
    c, _root, d = seeded_client(tmp_path / "spaced", browser=True)
    r = command(c, "approve", target="10.0.0.5", step="write  marker")   # a line break posts as CRLF
    admitted(d)
    assert r.json()["ok"] is True and EventStore(d).state["gates"]["open"][0]["status"] == "approved"
    c, _root, d = seeded_client(tmp_path / "other", browser=True)
    r = command(c, "deny", target="10.0.0.5", step="another step")
    assert r.status_code >= 400 and "write marker" in r.json()["error"]            # the refusal names what is pending
    assert EventStore(d).state["gates"]["open"][0]["status"] == "pending"


@pytest.mark.parametrize(("line", "arg", "items"), [
    ("/stage 10.0.0.5 --facets=FT-1,F-002 map the panel --stop it is mapped", "facets", ["FT-1", "F-002"]),
    ('/open-surface git.example/acme/shop crypto --refs="taint-triage, crypto-token-validation" keys', "refs",
     ["taint-triage", "crypto-token-validation"]),
    ("/set --reset=mode,budgets.target_budget", "reset", ["mode", "budgets.target_budget"]),
    ("/inventory promote a.example,b.example they answer", "asset", ["a.example", "b.example"])])
def test_a_typed_line_joins_the_items_of_a_list_with_commas_in_one_word(line, arg, items):
    """The words after the list are the next argument's, and the line written back from the arguments reads the same."""
    slug, raw, _ = CON.parse(line)
    args = REGISTRY[slug].parse(raw)
    assert getattr(args, arg) == items
    again, raw, _ = CON.parse(REGISTRY[slug].line(args))
    assert (again, REGISTRY[slug].parse(raw)) == (slug, args)


def test_console_grammar_flags_bare_words_two_word_names_and_confirmations():
    assert CON.parse("/stop") == ("stop", {}, None) and CON.parse("/stop now --yes") == ("stop", {"now": True}, "yes")
    assert CON.parse("/start once --no-planner") == ("start", {"once": True, "no_planner": True}, None)   # a flag's bare word
    assert CON.parse("/pod up no-wait") == ("pod-up", {"no_wait": True}, None)
    assert CON.parse("/steer 10.0.0.5 interrupt") == ("steer", {"target": "10.0.0.5", "text": "interrupt"}, None)   # positionals: --flag only
    assert CON.parse("/cancel reviewer:deliverable --yes") == ("cancel", {"target": "reviewer:deliverable"}, "yes")
    assert CON.parse("/steer! 10.0.0.5 use --script here") == ("steer!", {"target": "10.0.0.5", "text": "use --script here"},
                                                              None)
    assert CON.parse("/steer --interrupt 10.0.0.5 use --script here") == (
        "steer", {"interrupt": True, "target": "10.0.0.5", "text": "use --script here"}, None)
    assert CON.parse("/start --no-planner --max-spawns=3") == ("start", {"no_planner": True, "max_spawns": "3"}, None)
    assert CON.parse("/scope rule allow api.example.net program  FAQ") == (
        "scope-rule", {"action": "allow", "host": "api.example.net", "note": "program  FAQ"}, None)
    assert CON.parse("/pod down") == ("pod-down", {}, None) and CON.parse("/pod remove --yes") == ("pod-remove", {}, "yes")
    assert CON.parse("/delete --confirm=box1") == ("delete", {}, "box1")
    assert CON.parse("/status") == ("status", {}, None) and CON.parse("/help") == ("help", {}, None)
    assert CON.parse("/retire 10.0.0.5") == ("retire", {"target": "10.0.0.5"}, None)
    assert CON.parse("/approve") == ("approve", {}, None)
    assert CON.parse("/deny 10.0.0.5 too noisy") == ("deny", {"target": "10.0.0.5", "note": "too noisy"}, None)
    for bad, token in (("/cancel", "cancel"), ("/retire 10.0.0.5 now", "now"), ("/start --max-spawns", "max-spawns"),
                       ("/stop --bogus", "bogus"), ("/pod down --rm", "rm"), ("/scope", "scope"), ("/steer", "steer"),
                       ("/steer 10.0.0.5", "steer"), ("/nope", "nope")):
        with pytest.raises(CommandError, match=token):
            CON.parse(bad)
    with pytest.raises(CommandError):
        CON.parse("what now?")
    helptext = CON.help_text()
    assert all(f"/{c.name}" in helptext for c in REGISTRY.values()) and "/steer!" in helptext and "/status" in helptext
