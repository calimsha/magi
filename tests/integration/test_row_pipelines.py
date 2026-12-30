"""Each row pipeline on an application served on the pod's own address, in a throwaway container of the pod image, and
the table each leaves (needs Docker + the image). The files and the command are the harness's own (`plan`), run as a
job the way a run starts it."""
import itertools
import json
import re
from typing import ClassVar

import pytest
from fixtures.scope import scope_check

from magi.engagement import endpoints as EP
from magi.engagement.models import Probe, ScanPolicy
from magi.exec.extract.walk import walk
from magi.exec.pipelines import VARIABLES, Built, Policy, load_pipelines, plan, resolve_seed
from magi.exec.service import ExecService
from magi.pods.provisioning import manifest

PORT, HIGH_PORT = 8000, 39217          # 39217 is in no top-1,000 list
SESSION, OTHER = "/workspace/evidence/session.txt", "/workspace/evidence/other.txt"

# `/admin` is linked nowhere; `/account` and the description are for an account alone; `/graphql` gives its schema
# to a POST alone. `/north/` and `/south/` are one body, whose link and form lead under each. Every request is logged with who sent it, and so is a datagram to the port.
APP = r'''
import http.server
import socket
import sys
import threading
import time

PAGE = """<html><body><a href="/item?id=1">item</a> <a href="/logout">leave</a> <a href="/north/">north</a> <a href="/south/">south</a>
<form method="post" action="/login"><input name="user"><input name="pass" type="password"></form><form method="post" action="/avatar" enctype="multipart/form-data"><input name="caption"><input name="pic" type="file"></form>
<script src="/app.js"></script>"""
SCRIPT = """fetch("/api/users?page=1");
document.body.append(Object.assign(document.createElement("button"), {textContent: "Pay", onclick: () =>
  fetch(["", "api", "pay", 7].join("/"), {method: "POST", body: "card=saved"})}));
new Worker(URL.createObjectURL(new Blob([`fetch("${location.origin}/api/worker", {method: "DELETE"})`])));
var peer = new RTCPeerConnection({iceServers: [{urls: ["stun", location.host].join(":")}]});
peer.createDataChannel("x");
peer.createOffer().then((offer) => peer.setLocalDescription(offer));
function lines(id, p) {
  return fetch("/api/orders/" + id + "/lines?page=" + p + "&key=abc", {method: "PUT", headers: {"Content-Type":
    "application/json"}, body: JSON.stringify({qty: 1})});
}
$.post("/api/save", {name: 1, note: 2});
fetch("https://cdn.example.com/away");
fetch("/api/tenants", {headers: {"X-Tenant": "eu", "Authorization": "Bearer " + key}});
new WebSocket("/live");
var later = "/api/held", keys = {accessKeyId: "AKIA" + "x", id: "%s"};
""" % ("AKIA" + "Q3EGRWMSBNXZ7KTD")
TWIN = '<html><body><a href="more?page=2">more</a><form action="find"><input name="q"></form></body></html>'
SESSIONS = {"s3cr3t", "0th3r"}


SCHEMA = """{"data": {"__schema": {"queryType": {"name": "Q"}, "mutationType": null, "types": [{"kind": "OBJECT", "name": "Q",
  "fields": [{"name": "invoice", "args": [{"name": "id", "type": {"kind": "NON_NULL", "ofType": {"kind": "SCALAR", "name": "ID"}}}],
              "type": {"kind": "SCALAR", "name": "String"}}]}]}}}"""


class App(http.server.BaseHTTPRequestHandler):
    def reply(self, code, body, kind="text/html"):
        self.send_response(code)
        self.send_header("Content-Type", kind)
        self.send_header("Content-Length", str(len(body.encode())))
        if self.path == "/":
            self.send_header("Set-Cookie", "lang=en; Path=/; Expires=Wed, 21 Oct 2037 07:28:00 GMT")
            self.send_header("Set-Cookie", 'prefs=O:8:"stdClass":0:{}; HttpOnly')
        self.end_headers()
        self.wfile.write(body.encode())

    def do_GET(self):
        path, _, query = self.path.partition("?")
        account = any(f"sid={s}" in self.headers.get("Cookie", "") for s in SESSIONS)
        print(self.command, path, "account" if account else "nobody", flush=True)
        if self.headers["Host"].startswith("dev.box.test"):
            self.reply(200, "the tracker")
        elif self.headers["Host"].partition(":")[0].endswith("box.test"):
            self.reply(200, "welcome to " + self.headers["Host"])
        elif path == "/":
            self.reply(200, PAGE + ('<a href="/account?tab=keys">account</a>' if account else "") + "</body></html>")
        elif path == "/app.js":
            self.reply(200, SCRIPT, "application/javascript")
        elif path == "/v3/api-docs":
            self.reply(*((200, '{"openapi": "3.0.1", "paths": {}}') if account else (401, "log in")), "application/json")
        elif path == "/graphql":
            self.reply(*((200, SCHEMA) if self.command == "POST" else (405, "POST alone")), "application/json")
        elif path == "/live" and self.headers.get("Upgrade") == "websocket":
            self.send_response(101)
            self.end_headers()
            self.wfile.flush()
            time.sleep(8)
            self.close_connection = True
        elif path in ("/north/", "/south/"):
            self.reply(200, TWIN)
        elif path == "/robots.txt":
            self.reply(200, "User-agent: *\nDisallow: /hidden\n", "text/plain")
        elif path == "/item":
            self.reply(*((500, "syntax error") if "%27" in query else (200, "one item")))
        elif path == "/account":
            self.reply(*((200, "your keys") if account else (401, "log in")))
        elif path == "/logout":
            if account:
                SESSIONS.clear()
            self.reply(200, "bye")
        elif path in ("/admin", "/hidden", "/login") or path.startswith("/api/"):
            self.reply(200, path)
        else:
            self.reply(404, "not found")

    do_POST = do_DELETE = do_GET

    def log_message(self, *args):
        pass


def datagrams():
    heard = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    heard.bind(("0.0.0.0", int(sys.argv[1])))
    while heard.recv(2048):
        print("DATAGRAM", flush=True)


threading.Thread(target=datagrams, daemon=True).start()
http.server.ThreadingHTTPServer(("0.0.0.0", int(sys.argv[1])), App).serve_forever()
'''


class Pod:
    dirs: ClassVar[dict[str, tuple[str, str]]] = {}

    def __init__(self, box, svc: ExecService, ip: str) -> None:
        self.box, self.svc, self.ip = box, svc, ip
        self.web = f"{ip}:{PORT}"
        self.scope = scope_check(f"host {ip}")
        self.scope.bind_pod(svc)

    def write(self, path: str, content: str) -> None:
        code, _out, err = self.svc.sh('mkdir -p "$(dirname "$1")" && cat > "$1"', args=[path], stdin=content.encode())
        assert code == 0, err

    def read(self, path: str) -> str:
        code, out, err = self.svc.sh('cat "$1"', args=[path])
        assert code == 0, err
        return out

    def table(self, name: str, items: tuple[str, ...] = (), rows: tuple[dict, ...] = (),
              probe: Probe = "safe", names: tuple[str, ...] = (), accounts: tuple[str, ...] = ()) -> list[dict]:
        """The lines, by column, of the table pipeline `name` leaves on `items` and `rows`; `dirs` then holds the
        run's output and work directories."""
        p = load_pipelines()[name]
        # depth 3: the endpoint a script names is two links from the index
        policy = Policy(scan=ScanPolicy(tcp_pps=5000, http_rps=50, crawl_depth=3, probe=probe))
        planned = plan(p, resolve_seed(self.scope, self.ip), Built(items, rows=rows, names=names, accounts=accounts), self.scope,
                       policy, session=SESSION if p.session else None)
        for path, content in planned.files.items():
            self.write(path, content)
        ended = self.svc.job_wait(self.svc.job_start(planned.command), 1200)
        assert (ended.status, ended.exit_code) == ("done", 0), f"{name}: {ended.stdout}\n{ended.stderr}"
        self.dirs[name] = planned.out, planned.work
        header, *lines = self.read(f"{planned.out}/{p.table}").splitlines()
        return [dict(zip(header.split("\t"), line.split("\t"), strict=True)) for line in lines]

    def requests(self) -> list[str]:
        return self.read("/workspace/app.log").splitlines()


@pytest.fixture(scope="module")
def pod(docker_client, exegol_image):
    box = docker_client.containers.run(exegol_image, entrypoint=["sleep", "infinity"], detach=True,
                                       name="magi-test-rows", labels={"source": "magi-test"}, auto_remove=True,
                                       init=True)
    try:
        box.reload()
        ip = next(n["IPAddress"] for n in box.attrs["NetworkSettings"]["Networks"].values() if n.get("IPAddress"))
        svc = ExecService(box.name, client=docker_client)
        made = Pod(box, svc, ip)
        made.write("/workspace/app.py", APP)
        made.write(SESSION, "Cookie: sid=s3cr3t\n")
        made.write(OTHER, "Cookie: sid=0th3r\n")
        box.exec_run(["sh", "-c", f"python3 /workspace/app.py {PORT} > /workspace/app.log 2>&1"], detach=True)
        box.exec_run(["python3", "-m", "http.server", str(HIGH_PORT)], detach=True)
        code, _out, err = svc.sh(f"for i in $(seq 50); do curl -s -o /dev/null {ip}:{PORT}/ && "
                                 f"curl -s -o /dev/null {ip}:{HIGH_PORT}/ && exit 0; sleep 0.2; done; exit 1")
        assert code == 0, f"the application never answered: {err}"
        yield made
    finally:
        box.remove(force=True)


@pytest.fixture(scope="module")
def listed(pod) -> list[dict]:
    return pod.table("app-inputs", (pod.web,))


@pytest.fixture(scope="module")
def listed_as(pod) -> list[dict]:
    return pod.table("app-inputs-as", (pod.web,))


def by_input(lines: list[dict]) -> dict[tuple[str, str], dict]:
    return {(line["method"], line["path"]): line for line in lines}


def test_the_image_holds_every_program_the_pipelines_run(pod):
    """The programs of a step's line as the scope check reads it, less shell words, the line's functions and what
    `content/tools.yaml` installs."""
    lines = [walk(s.run.format_map(dict.fromkeys(VARIABLES, "x"))) for p in load_pipelines().values() for s in p.steps]
    run = {i.words[i.invocation.word] for line in lines for i in line.invocations() if i.words[i.invocation.word] not in line.defined}
    names = {n for n in run if re.fullmatch(r"[a-z][\w-]*", n)} - {t.command for t in manifest().values()} | {"chromium", "openssl"}
    assert {"httpx", "jsluice", "xargs", "timeout"} <= names
    ended = pod.svc.job_wait(pod.svc.job_start(f"for p in {' '.join(sorted(names))}; do command -v $p > /dev/null || echo $p; done"), 60)
    assert (ended.status, ended.stdout.split()) == ("done", [])


def open_ports(pod: Pod, name: str) -> set[str]:
    lines = pod.table(name, (pod.ip,))
    assert all(line["host"] == pod.ip and line["proto"] == "tcp" and line["state"] == "open" for line in lines), lines
    return {line["port"] for line in lines}


def test_host_ports_lists_the_common_ports_that_answer(pod):
    ports = open_ports(pod, "host-ports")
    assert str(PORT) in ports and str(HIGH_PORT) not in ports


def test_host_ports_all_lists_every_port_that_answers(pod):
    assert {str(PORT), str(HIGH_PORT)} <= open_ports(pod, "host-ports-all")


def test_host_udp_lists_each_common_udp_port_with_what_became_of_it(pod):
    """The container's own port 161 is bound and never answers."""
    silent = "import socket, time; s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind(('', 161)); time.sleep(600)"
    pod.box.exec_run(["python3", "-c", silent], detach=True)
    state = {line["port"]: line["state"] for line in pod.table("host-udp", (pod.ip,))}
    assert len(state) == 100 and state["161"] == "no answer" and state["53"] == "closed"


def test_app_vhosts_lists_the_one_name_with_a_site_of_its_own(pod):
    lines = pod.table("app-vhosts", (pod.web,), names=("*.box.test", "box.test"))
    assert [line["name"] for line in lines if line["state"] == "differs"] == ["dev.box.test"]
    assert len(lines) > 4000 and {line["state"] for line in lines} == {"differs", "same", "baseline"}


def test_app_inputs_lists_links_forms_script_endpoints_and_discovered_paths(listed, listed_as):
    found = by_input(listed)
    assert (found["GET", "/item"]["params"], found["GET", "/item"]["query"]) == ("id", "id=1")
    assert (found["POST", "/login"]["params"], found["POST", "/login"]["seen"]) == ("pass,user", "browser,form")
    assert (found["GET", "/api/users"]["seen"], found["GET", "/api/users"]["query"]) == ("browser,script", "page=1")
    assert found["GET", "/admin"]["seen"] == "discovery"
    assert [line["status"] for line in listed if line["seen"] == "baseline"] == ["404"]
    assert found["POST", "/login"]["state"] == "login", "a form with a password field"
    assert (found["GET", "/account"]["status"], found["GET", "/account"]["params"]) == ("401", ""), "nobody may read it"
    for each, at in itertools.product((found, by_input(listed_as)), ("/north/", "/south/")):       # two pages of one body
        assert (each["GET", f"{at}more"]["params"], each["GET", f"{at}find"]["params"]) == ("page", "q")
        assert "link" in each["GET", f"{at}more"]["seen"] and "form" in each["GET", f"{at}find"]["seen"]


def test_app_inputs_reads_what_a_script_asks_and_holds(pod, listed):
    found = by_input(listed)
    at = f"http://{pod.web}/app.js"
    lines = found["PUT", "/api/orders/{p1=1}/lines"]
    assert [lines[c] for c in ("query", "params", "data", "seen", "from")] == ["key=1&page=1", "key,p1,page", "{}", "script", at]
    assert [found["POST", "/api/save"][c] for c in ("params", "data", "seen")] == ["name,note", "name=1&note=1", "script"]
    assert "string" in found["GET", "/api/held"]["seen"]
    assert {line["host"] for line in listed} == {pod.ip} and ("GET", "/lines") not in found
    assert [line["method"] for line in listed].count("POST") == 4, "a call jsluice lists twice is one line"
    (secret,) = map(json.loads, pod.read(f"{pod.dirs['app-inputs'][0]}/jsluice-secrets.json").splitlines())
    assert secret.pop("filename") == f"{pod.dirs['app-inputs'][1]}/scripts/{pod.ip}_{PORT}/1.js"
    assert secret == {"kind": "AWSAccessKey", "severity": secret["severity"]}


@pytest.mark.parametrize("name", ["app-inputs", "app-inputs-as"])
def test_a_listing_presses_what_its_pages_show_and_sends_none_of_it(pod, listed, listed_as, name):
    """The image's Chromium: an address joined as the page runs, a worker thread's request, and a peer connection,
    which no proxy carries."""
    found = by_input(listed if name == "app-inputs" else listed_as)
    assert [found["POST", "/api/pay/7"][c] for c in ("params", "data", "seen", "status")] == ["card", "card=1", "browser", ""]
    assert found["DELETE", "/api/worker"]["seen"] == "browser"
    assert not [x for x in pod.requests() if x.startswith(("POST /api/pay", "DELETE", "DATAGRAM"))]
    assert "loaded" in pod.read(f"{pod.dirs[name][1]}/loads-pages.log")


def test_app_inputs_lists_what_stands_outside_a_url_and_a_body(pod, listed):
    """katana's own spelling of two `Set-Cookie`, jsluice's of a header, and curl's of a socket that stays open."""
    at = {(line["path"], line["params"], line["state"]): line for line in listed}
    assert {("/", "cookie:lang", "listed"), ("/", "cookie:prefs", "object"), ("/api/tenants", "header:X-Tenant", "listed"),
            ("/avatar", "caption,pic", "upload"), ("/live", "", "socket")} <= at.keys()
    assert at["/live", "", "socket"]["status"] == "101"


def test_app_inputs_asks_a_graphql_endpoint_that_refuses_a_get_for_its_schema_by_post(pod, listed):
    kept = f"{pod.dirs['app-inputs'][1]}/described"
    [(file, status, url)] = [line.split("\t") for line in pod.read(f"{kept}/index.tsv").splitlines()]
    assert (status, url) == ("200", f"http://{pod.web}/graphql")
    [line] = EP.described(url, pod.read(f"{kept}/{file}")).lines
    rows = ({**{c: "" for c in listed[0]}, **{k: v for k, v in line._asdict().items() if k != "found"}, "host": pod.ip},)
    got = pod.table("app-react", ("x",), rows, probe="forms")
    assert {(x["path"], x["param"]) for x in got} == {("/graphql#invoice", ""), ("/graphql#invoice", "variables.id")}


@pytest.mark.parametrize("name, served", [("app-inputs", False), ("app-inputs-as", True)])
def test_a_listing_keeps_the_description_the_port_serves_it(pod, listed, listed_as, name, served):
    kept = f"{pod.dirs[name][1]}/described"
    index = [line.split("\t") for line in pod.read(f"{kept}/index.tsv").splitlines() if "graphql" not in line]
    assert [line[1:] for line in index] == [["200", f"http://{pod.web}/v3/api-docs"]] * served
    assert [json.loads(pod.read(f"{kept}/{line[0]}"))["openapi"] for line in index] == ["3.0.1"] * served


def test_app_inputs_as_reads_the_account_pages_and_keeps_the_session(pod, listed_as):
    assert by_input(listed_as)["GET", "/account"]["params"] == "tab"
    assert ("GET", "/hidden") in by_input(listed_as), "robots.txt names it, and no word list runs here"
    assert "GET /logout account" not in pod.requests()


def test_app_react_says_which_answers_differ(pod, listed):
    lines = pod.table("app-react", tuple(line["origin"] + line["path"] for line in listed), tuple(listed))
    states: dict[tuple[str, str], set[str]] = {}
    for line in lines:
        states.setdefault((line["method"], line["path"]), set()).add(line["state"])
    assert "differs" in states["GET", "/item"], "the quote breaks it"
    assert states["POST", "/login"] == {"not probed: changes state"}
    assert states["GET", "/logout"] == {"not probed: ends a session"}
    assert not {"blocked", "logged out"} & {line["state"] for line in lines}


def test_app_react_reads_what_a_document_and_a_description_name(pod, listed):
    """As the lines a known table gives the probe: a path's parameter and a JSON body, under the level `forms`."""
    known = {c: "" for c in listed[0]} | {"host": pod.ip, "origin": f"http://{pod.web}"}
    rows = ({**known, "method": "GET", "path": "/api/invoices/{id=42}", "params": "id", "seen": "document"},
            {**known, "method": "POST", "path": "/api/notes", "params": "text", "data": '{"text":"1"}', "seen": "described"},
            {**known, "method": "DELETE", "path": "/api/notes/{id=1}", "params": "id", "seen": "source"})
    lines = pod.table("app-react", ("x",), rows, probe="forms")
    read = {(line["path"], line["seen"]) for line in lines if line["state"] == "read" and line["base_status"] == "200"}
    assert read == {("/api/invoices/{id=42}", "document"), ("/api/notes", "described")}
    assert {line["state"] for line in lines if line["seen"] == "source"} == {"not probed: changes state"}
    assert "GET /api/invoices/42 nobody" in pod.requests()


def test_app_react_as_asks_every_listed_input_as_the_account(pod, listed, listed_as):
    rows = (*listed, *listed_as)
    lines = pod.table("app-react-as", tuple(line["origin"] + line["path"] for line in rows), rows)
    read = {(line["path"], line["base_status"]) for line in lines if line["class"] == "base"}
    assert ("/account", "200") in read
    assert "logged out" not in {line["state"] for line in lines}
    assert "GET /logout account" not in pod.requests()


def test_app_access_compares_what_two_accounts_and_nobody_read(pod, listed_as):
    """The one page of the application that is an account's alone, which it shows to any account."""
    at = {(line["path"], line["seen"]): line for line in listed_as}
    own = next(line for (path, _), line in at.items() if path == "/account")
    gone = next(line for line in listed_as if line["seen"] == "baseline")
    refs = tuple(path.removeprefix("/workspace/") for path in (SESSION, OTHER))
    rows = ({**own, "ask": "own", "by": refs[0], "place": "/account?tab=keys"}, {**gone, "ask": "gone", "by": ""},
            *({**own, "ask": "check", "by": ref} for ref in refs))
    lines = pod.table("app-access", ("x",), rows, accounts=refs)
    assert {(line["asker"], line["state"], line["status"]) for line in lines} == {
        ("nobody", "refused", "401"), (refs[1], "owner's", "200")}
    assert "your keys" not in pod.read(f"{pod.dirs['app-access'][0]}/access.tsv")
