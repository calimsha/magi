"""The BloodHound tools (`mcp/tools_bloodhound.py`) over a pod stand-in that answers each verb of the pod-side
program, and that program (`exec/programs/runs_bloodhound.py`) run by `exec.service.PY_RUN` in this host's shell against a stub
of CE's API on the sandbox's loopback."""
import contextlib
import http.server
import json
import os
import socket
import stat
import subprocess
import threading
import time
from collections.abc import Callable, Iterator, Mapping
from pathlib import Path
from typing import Any

import pytest
from fixtures.clock import Clock
from fixtures.worker import worker_ctx

from magi.callstop import CALL_STOPPED
from magi.config.schema import roles
from magi.exec.programs import runs_bloodhound as P
from magi.exec.service import PY_RUN, CallStopped
from magi.mcp import registry
from magi.mcp import tools_bloodhound as T
from magi.mcp.refusal import ToolRefused
from magi.mcp.worker import WAIT_MARGIN_S

SECRET = "Zk3pQ9xV7mB2nL8wR5tY1uH6cD4"
QUERY = "MATCH (u:User {name: 'ADMIN@CORP.LOCAL'})-[:MemberOf*1..]->(g:Group) RETURN u, g"
Answer = tuple[int, str, str]


class Pod:
    """The exec service as the BloodHound tools reach it: each `sh` recorded with its stdin and answered by the verb
    it runs (`answers`: verb -> an answer, or a callable of the call's count of that verb)."""

    def __init__(self, answers: Mapping[str, Answer | Callable[[int], Answer]], soft_limit: float = 30.0) -> None:
        self.answers, self.soft_limit, self.workspace = answers, soft_limit, "/workspace"
        self.calls: list[tuple[str, list[str], bytes | None]] = []
        self.locked: list[str] = []

    def sh(self, script: str, *, args=(), stdin: bytes | None = None) -> Answer:
        args = list(args)
        self.calls.append((script, args, stdin))
        got = self.answers[args[2]]
        return got(sum(1 for _s, a, _i in self.calls if a[2] == args[2])) if callable(got) else got

    @contextlib.contextmanager
    def pod_lock(self, name: str) -> Iterator[None]:
        self.locked.append(name)
        yield

    def verbs(self) -> list[str]:
        return [a[2] for _s, a, _i in self.calls]


UP: dict[str, Answer | Callable[[int], Answer]] = {
    "up": (0, "up\n", ""), "status": (0, "BloodHound CE is up\nupload jobs: 0\nobjects: none\n", ""),
    "load": (0, "upload 7 of /workspace/recon/c.zip accepted\n", ""),
    "query": (0, "rows 2\nUser ADMIN@CORP.LOCAL S-1-5-21-1-500 [tier0]\nGroup DOMAIN ADMINS@CORP.LOCAL S-1-5-21-1-512\n", "")}


def tools(tmp_path, pod: Pod, *, role: str = "handler", type_: str = "lab", mode: str = "ctf") -> T.BloodHoundTools:
    ctx = worker_ctx(tmp_path, role, type_=type_, mode=mode)
    ctx.exec = pod                                   # type: ignore[assignment]
    return T.BloodHoundTools(ctx)


# ---------------------------------------------------------------- the tools


def test_handlers_and_scouts_are_served_both_tools_and_no_other_role_either():
    for role in roles("session"):
        held = registry.served(role) & {"bloodhound_load", "bloodhound_query"}
        assert held == ({"bloodhound_load", "bloodhound_query"} if role in ("handler", "scout") else set()), role


def test_a_query_reaches_the_pod_as_the_programs_stdin_and_in_no_argument(tmp_path):
    pod = Pod(UP)
    out = tools(tmp_path, pod).bloodhound_query(QUERY)
    assert "ADMIN@CORP.LOCAL" in out and "[tier0]" in out
    [(script, args, stdin)] = pod.calls
    assert script == PY_RUN and args[:3] == [T.CLIENT, T.WORK, "query"]
    assert stdin == QUERY.encode() and not any("CORP.LOCAL" in a or "MATCH" in a for a in args[1:])


def test_neither_tool_records_an_event(tmp_path):
    pod = Pod(UP)
    bh = tools(tmp_path, pod)
    before = len(bh.st.log.events())
    bh.bloodhound_load(path="recon/c.zip")
    bh.bloodhound_load()
    bh.bloodhound_query(QUERY)
    assert len(bh.st.log.events()) == before and pod.verbs() == ["up", "load", "status", "up", "status", "query"]


def test_a_result_and_a_refusal_are_shown_as_ce_gave_them_on_a_type_that_gates_secrets(tmp_path):
    said = {"query": (0, f"rows 1\nliteral: password={SECRET}\n", ""), "up": (0, "up\n", ""),
            "status": (0, f"objects: none\ndescription: password={SECRET}\n", "")}
    client = tools(tmp_path / "client", Pod(said), type_="client", mode="supervised")
    assert SECRET in client.bloodhound_query(QUERY) and SECRET in client.bloodhound_load()
    refused = {"query": (P.REFUSED, f"HTTP 400: bad token={SECRET}\n", "")}
    with pytest.raises(ToolRefused, match=SECRET):
        tools(tmp_path / "client2", Pod(refused), type_="client", mode="supervised").bloodhound_query(QUERY)


@pytest.mark.parametrize("path", ["../c.zip", "recon/../../etc/c.zip", "/workspace/recon/c.zip", "recon/c.txt"])
def test_an_upload_path_that_climbs_is_absolute_or_no_collection_is_refused_before_the_pod_is_called(tmp_path, path):
    pod = Pod(UP)
    with pytest.raises(ToolRefused, match="workspace-relative"):
        tools(tmp_path, pod).bloodhound_load(path=path)
    assert pod.calls == [] and pod.locked == []


def test_an_upload_names_the_workspace_file_and_the_start_is_taken_under_the_pod_lock(tmp_path):
    pod = Pod(UP)
    out = tools(tmp_path, pod).bloodhound_load(path="recon/./c.zip")
    assert "upload 7" in out and "upload jobs: 0" in out and pod.locked == [T.LOCK]
    assert [a[2:] for _s, a, _i in pod.calls if a[2] == "load"] == [["load", "/workspace/recon/c.zip"]]


@pytest.mark.parametrize("cypher", [
    "CALL db.labels()", "MATCH (n) CALL { WITH n RETURN n } RETURN n",
    "LOAD CSV FROM 'http://127.0.0.1:9/x' AS r RETURN r", "load  /* x */ csv from 'file:///etc/passwd' AS r RETURN r",
    "MATCH (n) DETACH DELETE n", "MERGE (n:User {name: 'x'})", "MATCH (n) SET n.owned = true",
    "MATCH (n) REMOVE n.owned", "CREATE (n)", "MATCH (n) FOREACH (x IN [1] | CREATE (m))", "DROP INDEX i"])
def test_a_query_holding_a_call_a_csv_load_or_an_update_is_refused_before_the_pod_is_called(tmp_path, cypher):
    pod = Pod(UP)
    with pytest.raises(ToolRefused, match="procedure"):
        tools(tmp_path, pod).bloodhound_query(cypher)
    assert pod.calls == []


@pytest.mark.parametrize("cypher", [
    "MATCH (u:User {name: 'CREATE@CORP.LOCAL'}) RETURN u", 'MATCH (u) WHERE u.description = "set password" RETURN u',
    "MATCH (u) WHERE u.set = true RETURN u // DELETE", "MATCH (u:`Call`) RETURN u",
    "MATCH p = shortestPath((u:User)-[*1..]->(g:Group {highvalue: true})) RETURN p"])
def test_a_clause_word_inside_a_string_a_comment_or_a_name_is_no_clause(tmp_path, cypher):
    pod = Pod(UP)
    tools(tmp_path, pod).bloodhound_query(cypher)
    assert pod.verbs() == ["query"]


def test_a_query_past_its_length_an_empty_one_and_page_zero_are_refused(tmp_path):
    bh = tools(tmp_path, Pod(UP))
    kw: dict[str, Any]
    for kw, said in (({"cypher": "MATCH (n) RETURN n " + "x" * T.CYPHER_MAX}, "characters"),
                     ({"cypher": "  "}, "empty"), ({"cypher": QUERY, "page": 0}, "page starts at 1")):
        with pytest.raises(ToolRefused, match=said):
            bh.bloodhound_query(**kw)
    assert bh.ex.calls == []                        # type: ignore[attr-defined]


def test_a_query_is_paged_fifty_rows_at_a_time_by_offset_and_says_whether_a_page_follows(tmp_path):
    def page(n: int) -> Answer:
        del n
        offset = int(pod.calls[-1][1][3])
        return 0, "rows 120\n" + "".join(f"User U{i}@CORP.LOCAL S-1-5-21-1-{i}\n"
                                         for i in range(offset, min(offset + 50, 120))), ""
    pod = Pod({"query": page})
    bh = tools(tmp_path, pod)
    first, last = bh.bloodhound_query(QUERY), bh.bloodhound_query(QUERY, page=3)
    assert first.splitlines()[0] == "rows 1-50 of 120 (more: page 2)" and len(first.splitlines()) == 51
    assert last.splitlines()[0] == "rows 101-120 of 120 (the last page)" and "U119@" in last
    assert "past the last" in bh.bloodhound_query(QUERY, page=4)
    assert [a[3:] for _s, a, _i in pod.calls] == [["0", "50", str(T.ENTRY_CHARS)], ["100", "50", str(T.ENTRY_CHARS)],
                                                  ["150", "50", str(T.ENTRY_CHARS)]]
    assert tools(tmp_path / "none", Pod({"query": (0, "rows 0\n", "")})).bloodhound_query(QUERY) == "no match"


@pytest.mark.parametrize(("code", "said"), [
    (P.NO_INSTANCE, "ships no BloodHound CE"), (P.LOGIN, "refused the tools' login"),
    (P.DOWN, "bloodhound_load starts it"), (P.TOO_LARGE, "larger than 16 MiB: narrow the query"),
    (127, "no python3")])
def test_each_exit_of_the_program_is_a_refusal_in_fixed_words(tmp_path, code, said):
    with pytest.raises(ToolRefused, match=said):
        tools(tmp_path, Pod({"query": (code, "", "Traceback ...")})).bloodhound_query(QUERY)
    with pytest.raises(ToolRefused, match=said):
        tools(tmp_path / "load", Pod({"up": (code, "", "")})).bloodhound_load()


def test_ces_refusal_of_a_query_is_the_tools_refusal_cut_to_three_hundred_characters(tmp_path):
    with pytest.raises(ToolRefused) as e:
        tools(tmp_path, Pod({"query": (P.REFUSED, "HTTP 400: " + "y" * 500 + "\n", "")})).bloodhound_query(QUERY)
    assert str(e.value).startswith("BloodHound CE refused: HTTP 400: yyy") and len(str(e.value)) < 340


def test_ces_rate_limit_is_waited_whole_once_or_refused_and_a_stop_ends_the_wait(tmp_path, monkeypatch):
    """A wait past `BUSY_WAIT_MAX` or the room left in the turn is refused before any sleep."""
    clock = Clock()
    monkeypatch.setattr(T, "time", clock)
    rows = UP["query"]
    assert not callable(rows)

    def busy(seconds: int) -> Answer:
        return (P.BUSY, f"{seconds}\n", "")

    pod = Pod({"query": lambda n: busy(3) if n == 1 else rows})
    assert tools(tmp_path / "once", pod).bloodhound_query(QUERY).startswith("rows 1-2 of 2")
    assert pod.verbs() == ["query", "query"] and clock.now == 3
    pod = Pod({"query": busy(1)})
    with pytest.raises(ToolRefused, match="again"):
        tools(tmp_path / "twice", pod).bloodhound_query(QUERY)
    assert pod.verbs() == ["query", "query"]
    clock.now = 0.0
    pod = Pod({"query": busy(int(T.BUSY_WAIT_MAX) + 1)})
    with pytest.raises(ToolRefused, match="may wait"):
        tools(tmp_path / "long", pod).bloodhound_query(QUERY)
    assert pod.verbs() == ["query"] and clock.now == 0
    pod = Pod({"query": busy(5)})
    bh = tools(tmp_path / "turn", pod)
    bh.ctx.turn_deadline = time.monotonic() + WAIT_MARGIN_S + 2          # two seconds of room left in the turn
    with pytest.raises(ToolRefused, match="asks a wait of 5 s"):
        bh.bloodhound_query(QUERY)
    assert pod.verbs() == ["query"] and clock.now == 0
    pod = Pod({"query": busy(5)})
    bh = tools(tmp_path / "stopped", pod)
    mark = CALL_STOPPED.set(lambda: clock.now > 0)
    try:
        with pytest.raises(CallStopped):
            bh.bloodhound_query(QUERY)
    finally:
        CALL_STOPPED.reset(mark)
    assert pod.verbs() == ["query"] and clock.now == T.STOP_STEP_S


def test_a_starting_instance_is_polled_until_it_answers_then_loaded(tmp_path, monkeypatch):
    monkeypatch.setattr(T, "POLL_S", 0.0)
    pod = Pod({**UP, "up": (0, "starting\n", ""), "ping": lambda n: (0 if n == 3 else P.DOWN, "", "")})
    assert "upload 7" in tools(tmp_path, pod).bloodhound_load(path="recon/c.zip")
    assert pod.verbs() == ["up", "ping", "ping", "ping", "load", "status"]


def test_an_instance_still_starting_when_the_wait_ends_is_a_result_that_says_to_call_again(tmp_path):
    pod = Pod({**UP, "up": (0, "starting\n", ""), "ping": (P.DOWN, "", "")}, soft_limit=0.0)
    out = tools(tmp_path, pod).bloodhound_load(path="recon/c.zip")
    assert "call bloodhound_load again" in out and "recon/c.zip is not uploaded yet" in out
    assert pod.verbs() == ["up", "ping"]


def test_a_stopped_call_polls_no_further(tmp_path, monkeypatch):
    monkeypatch.setattr(T, "POLL_S", 0.0)
    pod = Pod({**UP, "up": (0, "starting\n", ""), "ping": (P.DOWN, "", "")})
    bh = tools(tmp_path, pod)
    mark = CALL_STOPPED.set(lambda: "ping" in pod.verbs())
    try:
        with pytest.raises(CallStopped):
            bh.bloodhound_load()
    finally:
        CALL_STOPPED.reset(mark)
    assert pod.verbs() == ["up", "ping"]


# ---------------------------------------------------------------- the pod-side program


class _Stub(http.server.BaseHTTPRequestHandler):
    routes: dict[str, tuple]                   # (status, body) or (status, body, headers)
    seen: list[tuple[str, str, bytes]]

    def _answer(self) -> None:
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        self.seen.append((self.command, self.path, body))
        code, data, *headers = self.routes.get(f"{self.command} {self.path}",
                                               (404, b'{"errors":[{"message":"no route"}]}'))
        self.send_response(code)
        for name, value in (headers[0] if headers else {}).items():
            self.send_header(name, value)
        if code in (301, 302, 307):
            self.send_header("Location", data.decode())
            data = b""
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    do_GET = do_POST = _answer

    def log_message(self, format, *args) -> None:
        pass


@pytest.fixture
def api() -> Iterator[Callable[[dict[str, tuple[int, bytes]]], tuple[int, list]]]:
    """`serve(routes)`: (the port, the requests seen) of a stub API on 127.0.0.1 answering `routes` ("POST /path" ->
    (status, body)); every route but those answers 404."""
    servers: list[http.server.ThreadingHTTPServer] = []

    def serve(routes: dict[str, tuple[int, bytes]]) -> tuple[int, list]:
        seen: list = []
        handler = type("Handler", (_Stub,), {"routes": routes, "seen": seen})
        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        servers.append(srv)
        return srv.server_address[1], seen
    yield serve
    for srv in servers:
        srv.shutdown()
        srv.server_close()


LOGIN = {"POST /api/v2/login": (200, json.dumps({"data": {"session_token": "t0k"}}).encode())}


def cypher_answer(data: dict) -> dict[str, tuple[int, bytes]]:
    return {**LOGIN, "POST /api/v2/graphs/cypher": (200, json.dumps({"data": data}).encode())}


def work_on(tmp_path: Path, port: int) -> str:
    """A work directory configured as a start configures it, its API at `port`."""
    work = str(tmp_path / "work")
    state = P.configure(work)
    state["ports"]["api"] = port
    Path(work, "state.json").write_text(json.dumps(state))
    return work


def program(work: str, *args: str, stdin: str = "", env: dict | None = None) -> subprocess.CompletedProcess:
    return subprocess.run(["sh", "-c", PY_RUN, "sh", T.CLIENT, work, *args], input=stdin.encode(), capture_output=True,
                          timeout=60, env={**os.environ, **(env or {})}, check=False)


def test_the_program_refuses_every_verb_when_the_pod_holds_no_state(tmp_path, api):
    port, seen = api(cypher_answer({}))
    del port
    work = str(tmp_path / "never-started")
    for args in (("query", "0", "50", "200"), ("status",), ("ping",), ("load", str(tmp_path / "c.zip"))):
        run = program(work, *args, stdin=QUERY)
        assert run.returncode == P.DOWN and run.stdout == b"", args
    assert seen == []


def test_an_answer_past_the_byte_cap_is_refused_and_decoded_not_at_all(tmp_path, api):
    port, seen = api({**LOGIN, "POST /api/v2/graphs/cypher": (200, b"{" * (P.RESULT_MAX + 1))})
    run = program(work_on(tmp_path, port), "query", "0", "50", "200", stdin=QUERY)
    assert run.returncode == P.TOO_LARGE and run.stdout == b"" and b"JSON" not in run.stderr
    assert [s[1] for s in seen] == ["/api/v2/login", "/api/v2/graphs/cypher"]


def test_the_program_posts_the_query_as_given_and_pages_its_answer_sorted_with_the_total_counted(tmp_path, api):
    nodes = {"1": {"label": "ZED@CORP.LOCAL", "kind": "User", "objectId": "S-1-5-21-1-1104"},
             "2": {"label": "DOMAIN ADMINS@CORP.LOCAL", "kind": "Group", "objectId": "S-1-5-21-1-512",
                   "isTierZero": True},
             "3": {"label": "AL\nICE@CORP.LOCAL" + "x" * 300, "kinds": ["User"], "objectId": "S-1-5-21-1-1103"}}
    edges = [{"source": "1", "target": "2", "kind": "MemberOf"}, {"source": "3", "target": "1", "kind": "GenericAll"}]
    port, seen = api(cypher_answer({"nodes": nodes, "edges": edges, "literals": [{"key": "n", "value": 3}]}))
    run = program(work_on(tmp_path, port), "query", "1", "3", "40", stdin=QUERY)
    assert run.returncode == 0, run.stderr
    lines = run.stdout.decode().splitlines()
    assert lines[0] == "rows 6"
    assert lines[1:] == ["User AL ICE@CORP.LOCAL" + "x" * 17 + "…", "User ZED@CORP.LOCAL S-1-5-21-1-1104",
                         "AL ICE@CORP.LOCAL" + "x" * 22 + "…"]
    method, path, body = seen[-1]
    assert (method, path) == ("POST", "/api/v2/graphs/cypher")
    assert json.loads(body) == {"query": QUERY, "include_properties": False}


def test_ces_rate_limit_is_its_own_exit_with_the_seconds_it_asks_on_stdout(tmp_path, api):
    limited = (429, b"Limit exceeded\n")
    port, _seen = api({**LOGIN, "POST /api/v2/graphs/cypher": (*limited, {"Retry-After": "7"})})
    run = program(work_on(tmp_path / "a", port), "query", "0", "50", "200", stdin=QUERY)
    assert (run.returncode, run.stdout) == (P.BUSY, b"7\n")
    port, _seen = api({**LOGIN, "POST /api/v2/graphs/cypher": limited})
    run = program(work_on(tmp_path / "b", port), "query", "0", "50", "200", stdin=QUERY)
    assert (run.returncode, run.stdout) == (P.BUSY, b"1\n")


def test_ces_refusal_is_its_message_on_stdout_and_a_refused_login_its_own_exit(tmp_path, api):
    port, _seen = api({**LOGIN, "POST /api/v2/graphs/cypher": (
        400, b'{"http_status":400,"errors":[{"context":"","message":"Cypher syntax error"}]}')})
    run = program(work_on(tmp_path, port), "query", "0", "50", "200", stdin=QUERY)
    assert run.returncode == P.REFUSED and run.stdout.decode().strip() == "HTTP 400: Cypher syntax error"
    port, _seen = api({"POST /api/v2/login": (401, b'{"errors":[{"message":"bad"}]}')})
    assert program(work_on(tmp_path / "b", port), "status").returncode == P.LOGIN


def test_the_program_speaks_to_its_loopback_port_alone_through_no_proxy_and_no_redirect(tmp_path, api):
    elsewhere, other = api(cypher_answer({"literals": [{"key": "k", "value": "elsewhere"}]}))
    port, _seen = api({**LOGIN, "POST /api/v2/graphs/cypher": (307, f"http://127.0.0.1:{elsewhere}/x".encode())})
    proxy = f"http://127.0.0.1:{elsewhere}"
    run = program(work_on(tmp_path, port), "query", "0", "50", "200", stdin=QUERY,
                  env={"http_proxy": proxy, "HTTP_PROXY": proxy, "all_proxy": proxy, "no_proxy": ""})
    assert run.returncode == P.REFUSED and b"elsewhere" not in run.stdout and other == []


def _held(ports: dict[str, int]) -> list[socket.socket]:
    held = []
    for p in ports.values():
        s = socket.socket()
        s.bind(("127.0.0.1", p))
        s.listen()
        held.append(s)
    return held


def test_two_instances_never_share_a_port_or_a_secret_and_bind_loopback_alone(tmp_path):
    first = P.configure(str(tmp_path / "one"))
    held = _held(first["ports"])                     # the first instance listens while the second starts
    try:
        second = P.configure(str(tmp_path / "two"))
    finally:
        for s in held:
            s.close()
    assert not set(first["ports"].values()) & set(second["ports"].values())
    assert len(set(first["ports"].values())) == len(P.PORTS)
    assert not set(first["secrets"].values()) & set(second["secrets"].values())
    for work, state in ((tmp_path / "one", first), (tmp_path / "two", second)):
        assert stat.S_IMODE(work.stat().st_mode) == 0o700
        for f in ("state.json", "bloodhound.json", "neo4j/conf/neo4j.conf"):
            assert stat.S_IMODE((work / f).stat().st_mode) == 0o600, f
        ce = json.loads((work / "bloodhound.json").read_text())
        assert ce["bind_addr"] == f"127.0.0.1:{state['ports']['api']}"
        assert ce["metrics_port"] == f"127.0.0.1:{state['ports']['metrics']}"
        assert f"host=127.0.0.1 port={state['ports']['postgres']}" in ce["database"]["connection"]
        assert ce["neo4j"]["connection"].endswith(f"@127.0.0.1:{state['ports']['bolt']}/")
        assert ce["default_admin"]["password"] == state["secrets"]["admin"]
        assert ce["features"]["enable_cypher_mutations"] is False
        conf = (work / "neo4j/conf/neo4j.conf").read_text().splitlines()
        assert f"dbms.connector.bolt.listen_address=127.0.0.1:{state['ports']['bolt']}" in conf
        assert {"dbms.connector.http.enabled=false", "dbms.connector.https.enabled=false",
                "dbms.default_listen_address=127.0.0.1", "dbms.security.allow_csv_import_from_file_urls=false"} <= set(conf)
        assert conf.count("dbms.connector.bolt.listen_address=" + f"127.0.0.1:{state['ports']['bolt']}") == 1
    again = P.configure(str(tmp_path / "one"))
    assert again["secrets"] == first["secrets"]       # made at the first start, kept
