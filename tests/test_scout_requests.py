"""Requests given as data (`request`, `lookup`; `docs/security.md` S3, G1, G3): what goes at once, what waits for
the operator and what is never sent, through the tools as served over a shell pod whose real `curl` is led to a
server of the test's, which keeps the bytes it was sent."""
import re
import shutil
import socket
import ssl
import subprocess
import threading
from datetime import UTC, datetime, timedelta
from urllib.parse import unquote

import pytest
from fixtures.checks import HOST, OTHER, WHY, ReconScout
from fixtures.scope import scope_check

from magi.engagement.models import Roe, Window
from magi.exec import requests as RQ
from magi.exec.ratebucket import RateBucket
from magi.mcp import proofcheck, registry
from magi.state import gate_ask as GA
from magi.state import models as M

pytestmark = pytest.mark.security

CURL = shutil.which("curl")
AGENT = "Mozilla/5.0 (X11; Linux x86_64) Test/1"
GONE = "HTTP/1.1 404 Not Found\r\nContent-Length: 5\r\n\r\ngone\n"
ANSWERS = {"/list": "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 14\r\n\r\ninvoices of 26",
           "/moved": f"HTTP/1.1 302 Found\r\nLocation: {HOST}/list\r\nContent-Length: 0\r\n\r\n"}


class Target:
    """A loopback server that keeps each request's bytes (`got`) and answers by path (`ANSWERS`, else `GONE`)."""

    def __init__(self, tls: ssl.SSLContext | None = None) -> None:
        self.got: list[bytes] = []
        self.tls, self.sock = tls, socket.create_server(("127.0.0.1", 0))
        self.port = self.sock.getsockname()[1]
        threading.Thread(target=self._serve, daemon=True).start()

    def _serve(self) -> None:
        while True:
            try:
                conn, _ = self.sock.accept()
            except OSError:
                return
            with conn if self.tls is None else self.tls.wrap_socket(conn, server_side=True) as c:
                data = b""
                while b"\r\n\r\n" not in data and (more := c.recv(65536)):
                    data += more
                head, _, body = data.partition(b"\r\n\r\n")
                if m := re.search(rb"(?i)\r\ncontent-length: (\d+)", head):
                    while len(body) < int(m[1]):
                        body += c.recv(65536)
                self.got.append(head + b"\r\n\r\n" + body)
                path = head.split(b" ")[1].decode().partition("?")[0]
                answer = ANSWERS.get(path, GONE)
                c.sendall((answer.partition("\r\n\r\n")[0] + "\r\n\r\n" if head.startswith(b"HEAD") else answer).encode())


class Scout(ReconScout):
    """A scout whose pod's `curl` reaches `target` whatever name it is given, with its arguments kept."""

    def __init__(self, tmp_path, monkeypatch, target: Target) -> None:
        super().__init__(tmp_path, monkeypatch)
        self.target, self.log = target, self.w.home / "curl.txt"
        self.log.touch()
        self.leads()
        self.named()

    def leads(self, change: str = "") -> None:
        self.w.tool("curl", f'printf "%s\\n" "$@" >> {self.log}\n{change}\n'
                            f'exec {CURL} "$@" --connect-to ::127.0.0.1:{self.target.port}\n')

    def named(self) -> None:
        policy = self.w.ctx.pipeline_policy
        self.w.ctx.pipeline_policy = type(policy)(scan=policy.scan.model_copy(update={"user_agent": AGENT, "http_rps": 1000}))

    def settles(self, host: str = "www.acme.test"):
        super().settles(host)
        self.named()
        return self

    def sends(self, *requests: dict, **more) -> str:
        return self.w.call("request", requests=list(requests), **more)

    def refused(self, *requests: dict, **more) -> str:
        """The refusal of a call, which sent nothing, started no job and left no gate."""
        jobs, sent = set(self.w.pod.jobs.iterdir()), len(self.target.got)
        said = self.sends(*requests, **more)
        assert said.startswith("REFUSED: "), said
        assert len(self.target.got) == sent and set(self.w.pod.jobs.iterdir()) == jobs
        assert self.w.st.state["gates"]["open"] == []
        return said


@pytest.fixture
def scout(tmp_path, monkeypatch) -> Scout:
    return Scout(tmp_path, monkeypatch, Target())


def ask(path: str = "/list", method: str = "GET", host: str = "http://www.acme.test", **more) -> dict:
    return {"method": method, "address": host + path, **more}


def wire(line: str, *headers: str, host: str = "www.acme.test", body: str = "") -> bytes:
    return "\r\n".join((f"{line} HTTP/1.1", f"Host: {host}", f"User-Agent: {AGENT}", "Accept: */*", *headers, "", body)).encode()


def test_s3_a_request_that_reads_and_a_post_of_nothing_go_at_once_as_given_and_no_redirect_is_followed(scout):
    said = scout.sends(ask("/list?a=1&$b=[2]"), ask("/a%2db!$&()*+,-.:;=@[]^_{}~?x=%2d"), ask("/moved"), ask(method="HEAD"), ask(method="OPTIONS", headers={"Origin": "https://x.example"}),
                       ask(method="POST"), ask(method="POST", body="{ }"), ask("", headers={"accept": "text/html"}),
                       ask(method="POST", host=OTHER.replace("https", "http")))
    assert "exit=0" in said and scout.w.st.state["gates"]["open"] == []
    assert scout.target.got == [
        wire("GET /list?a=1&$b=[2]"), wire("GET /a%2db!$&()*+,-.:;=@[]^_{}~?x=%2d"), wire("GET /moved"), wire("HEAD /list"), wire("OPTIONS /list", "Origin: https://x.example"),
        wire("POST /list", "Content-Length: 0"), wire("POST /list", "Content-Type: application/json", "Content-Length: 3", body="{ }"),
        wire("GET /", "accept: text/html").replace(b"Accept: */*\r\n", b""),
        wire("POST /list", "Content-Length: 0", host="api.acme.test:8443")]


def test_each_request_carries_the_headers_that_identify_the_tester_and_the_operator_reads_them(scout):
    scout.settles()
    policy = scout.w.ctx.pipeline_policy
    scout.w.ctx.pipeline_policy = type(policy)(scan=policy.scan.model_copy(update={"headers": ["X-Bug-Bounty: me, too"]}))
    assert "exit=0" in scout.sends(ask())
    assert scout.target.got == [wire("GET /list", "X-Bug-Bounty: me, too")]
    scout.sends(ASKED["a form"], reason=WHY)
    assert "X-Bug-Bounty: me, too\n" in {x["label"]: x["value"] for x in GA.shown(scout.gate)}["Sends"]


def test_s3_an_answer_says_what_was_asked_beside_the_made_up_address_of_its_host_and_is_a_proof(scout):
    said = scout.sends(ask(), ask("/nope-7", made_up=True), ask("/none"), ask("/list", host="http://api.acme.test"))
    lines = said.splitlines()
    first = lines.index("1. GET http://www.acme.test/list: 200, 14 bytes, from 127.0.0.1")
    assert lines[first + 1] == "   beside the made-up GET http://www.acme.test/nope-7: 404, 5 bytes, from 127.0.0.1"
    assert lines[first + 4].endswith("404, 5 bytes, from 127.0.0.1 (the same answer)")
    assert lines[first + 5] == "4. GET http://api.acme.test/list: 200, 14 bytes, from 127.0.0.1" and "beside" not in lines[first + 6]
    rows = [line.split("\t") for line in (scout.w.ws / RQ.TABLE).read_text().splitlines()]
    assert [r[1:6] for r in rows] == [[scout.w.ctx.worker_id, "GET", f"http://{h}.acme.test{p}", s, n] for h, p, s, n in (
        ("www", "/list", "200", "14"), ("www", "/nope-7", "404", "5"), ("www", "/none", "404", "5"), ("api", "/list", "200", "14"))]
    kept = open(rows[0][6]).read()
    assert "# anonymous: GET http://www.acme.test/list\nGET /list HTTP/1.1\nHost: www.acme.test\n" in kept
    assert kept.endswith("\n\ninvoices of 26")
    jid = said.partition("[job ")[2].split()[0]
    for proof in ({"kind": "exec_marker", "ref": jid}, {"kind": "evidence_file", "ref": rows[0][6].partition("/workspace/")[2] or rows[0][6][len(scout.w.pod.workspace) + 1:]}):
        got = proofcheck.check(M.FindingProof(marker="invoices of 26", **proof), scout.w.ctx.exec, scout.w.st, scout.w.ctx.scope)
        assert got.state == "checked", got


@pytest.mark.parametrize("change", ["", 'for a; do shift; set -- "$@" "${a%\'%{certs}\'}"; done'], ids=["certs", "a curl that knows no certs"])
def test_the_certificate_a_host_showed_stands_with_its_answer_and_a_host_that_gives_none_is_said(tmp_path, monkeypatch, change):
    key, cert = tmp_path / "k.pem", tmp_path / "c.pem"
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", key, "-out", cert, "-days", "9", "-subj",
                    "/CN=shown.acme.test", "-addext", "subjectAltName=DNS:other.acme.test"], check=True, capture_output=True)
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.load_cert_chain(cert, key)
    scout = Scout(tmp_path, monkeypatch, Target(tls))
    scout.leads(change)
    said = scout.sends(ask(host=HOST))
    assert re.search(r"# subject: CN ?= ?shown\.acme\.test", said) and "200, 14 bytes" in said
    assert ("DNS:other.acme.test" in said) == (not change)
    said = scout.sends(ask(host="http://www.acme.test"))
    assert "exit=1" in said and "no answer: curl: (" in said


ASKED = {"a form": ask(method="POST", body="q=a&page=1"), "json": ask(method="POST", body='{"query":"{ invoices { id } }"}'),
         "lines and letters": ask(method="POST", body="<a>\n\t<b>é</b>\n</a>\n", headers={"Content-Type": "text/xml"}),
         "a get": ask(body='{"size":1}'), "an array": ask(method="POST", body="[]")}


@pytest.mark.parametrize("name", ASKED)
def test_g1_a_request_with_a_body_waits_for_the_operator_who_reads_the_bytes_that_go_out(scout, name):
    asked = (ask("/nope-7", made_up=True), ASKED[name])
    assert "record_lead" in scout.refused(*asked, reason=WHY)
    scout.settles()
    assert "reason" in scout.refused(*asked)
    for _ in range(2):              # asked again while he has not answered, it is the same question
        assert scout.sends(*asked, reason=WHY).startswith("parked: gate recorded.")
    assert scout.target.got == []
    shown = [(x["label"], x["value"]) for x in GA.shown(scout.gate)]
    read, kept = [v for label, v in shown if label == "Sends"], dict(shown)["Whole text"]
    assert [v for label, v in shown if label == "Goes to"] == ["1: http://www.acme.test/nope-7", "2: http://www.acme.test/list"]
    assert ("Why", WHY) in shown and "F-001" in dict(shown)["Lead"]
    scout.decides("approved")
    assert "exit=0" in scout.w.call("request", kept=kept)
    heads = [got.partition(b"\r\n\r\n") for got in scout.target.got]
    assert [head.replace(b"\r\n", b"\n").decode() + "\n\n" + body.decode() for head, _, body in heads] == read
    assert "exit=0" in scout.sends(*asked)


def test_g3_his_word_stands_for_that_list_at_those_addresses_alone(scout):
    body = ASKED["a form"]
    scout.settles().sends(body, reason=WHY)
    kept = scout.gate["facts"]["kept"]
    scout.decides("approved")
    for other in ({**body, "body": "q=b&page=1"}, {**body, "at": "203.0.113.5"}, {**body, "headers": {"X-A": "1"}},
                  {**body, "address": HOST + "/list"}):
        scout.w.ctx.scope = scope_check("domain *.acme.test", "host 203.0.113.5", rules=scout.w.st)
        assert scout.sends(other, reason=WHY).startswith("parked: "), other
        scout.decides("denied")
        assert "refused" in scout.refused(other, reason=WHY)
    path = scout.w.ws / kept
    path.write_text(path.read_text().replace("q=a", "q=c"))
    assert scout.w.call("request", kept=kept, reason=WHY).startswith("parked: ")
    assert scout.target.got == []


JWT = "eyJhbGciOiJub25lIn0.eyJzdWIiOiIxIn0.c2lnbmVk"
NEVER = {
    "it sends PUT": ask(method="PUT"), "it sends PATCH": ask(method="PATCH", body="{}"), "it sends DELETE": ask(method="DELETE"),
    "its method is one word": ask(method="GET /list HTTP/1.1\r\nCookie: sid=1\r\nX:"), "it sends post": ask(method="post"),
    "another method than the one": ask(method="POST", headers={"X-HTTP-Method-Override": "DELETE"}),
    "another method than the one it": ask("/list?_method=PUT", method="POST"),
    "DELETE in a batch": ask(method="POST", body="--b\nContent-Type: application/http\n\nDELETE Invoices(1) HTTP/1.1\n\n--b--"),
    "it uploads a file": ask(method="POST", body='--x\nContent-Disposition: form-data; name="f"; filename="a.txt"\n\na\n--x--'),
    "a GraphQL mutation": ask(method="POST", body='{"query":"mutation Drop {\\n drop(id: 1) { ok } }"}'),
    "a GraphQL mutation ": ask("/graphql?query=mutation%20x%7Ba%7D"),
    "a password's field": ask("/enter", method="POST", body="user=a&password=b"),
    "a password's field ": ask("/enter?user=a&password=b"),
    "a form sent to a sign-in": ask("/login", method="POST", body='{"name":"a"}'),
    "header Authorization": ask(headers={"Authorization": "Basic YTpi"}), "header Cookie": ask(headers={"Cookie": "sid=1"}),
    "header Ocp-Apim-Subscription-Key": ask(headers={"Ocp-Apim-Subscription-Key": "x"}),
    "a token: access_token": ask("/list?access_token=abc"), "JWT": ask(f"/list?v={JWT}"), "provider key": ask("/list?v=ghp_" + "a1B2" * 9),
    "reads as a secret": ask(method="POST", body="v=Zk3q9XbT7wL0pRf5Vn8sHy2Dg6JcQ"), "with no account": ask(host="http://u:p@www.acme.test"),
    "recorded credential": ask("/list?owner=j.doe"), "recorded credential ": ask(method="POST", body='{"owner":"j.doe"}'),
    "its address carries a climb": ask("/a/../../etc/passwd"), "its address carries a quote": ask("/a?id=1%2527%20or%201=1"),
    "its headers carries a script": ask(headers={"Referer": "https://x.example/<script>"}),
    "its headers carries the server's own address": ask(headers={"X-Forwarded-For": "127.0.0.1"}),
    "its body carries a quote": ask(method="POST", body='{"a":{"id":"1\' or 1=1"}}'),
    "its body carries a script": ask(method="POST", body="q=%3Cscript%3E"),
    "its body carries an address of the server's own files": ask(method="POST", body='<!DOCTYPE a [<!ENTITY b SYSTEM\n"file:///etc/passwd">]>'),
    "its body carries a template's expression": ask(method="POST", body='{"a":["\\u007b\\u007b7*7}}"]}'),
    "the harness writes its header Content-Length": ask(headers={"Content-Length": "1"}),
    "the harness writes its header host": ask(headers={"host": "dev.acme.test"}),
    "printable ASCII on one line": ask(headers={"X-A": "1\r\nX-B: 2"}), "gives a header twice": ask(headers={"X-A": "1", "x-a": "2"}),
    "the operator can read": ask(method="POST", body="a=1\u202e2"), "the operator can read ": ask(method="POST", body="a\r\nb"),
    "its address is none": ask("/a b"), "its address is none ": ask(host="ftp://www.acme.test"), "its address is none  ": ask("/a#b"),
    "its address is none   ": ask("\\@dev.acme.test/"), "its address is none    ": ask(host="http://-www.acme.test", at="203.0.113.5"),
}


@pytest.mark.parametrize("settles", [False, True], ids=["any scout", "a picked lead's"])
def test_s3_what_changes_signs_in_or_attacks_is_never_sent_and_nobody_is_asked(scout, settles):
    """One request refused sends none of the call; the refusal repeats no secret of an address."""
    if settles:
        scout.settles()
    scout.w.st.apply({"kind": "cred.set", "cred": "loot/portal.txt", "type": "password", "username": "j.doe", "found_on": scout.w.row})
    for why, asked in NEVER.items():
        said = scout.refused(ask(), asked, reason=WHY)
        assert why.strip() in said and JWT not in said and "a1B2a1B2" not in said, (why, said)
    said = scout.refused(ask("/list?v=Zk3q9XbT7wL0pRf5Vn8sHy2Dg6JcQ"), ASKED["a form"], reason=WHY)     # he would read both
    assert "request 1" in said and "reads as a secret" in said and not [*scout.w.ws.rglob("requests-*.json")]


# The ends of an address on a target: those that carry an attack, a sequence of each form's, and those an ordinary read has.
ATTACKS = (
    "/a?id=1' or 1=1", "/a?u=' or ''='", "/a?u=1' and 1=1", "/a?id=sleep(5)", "/a?q=<script>alert(1)</script>",
    "/a?q=<body onload=x>", "/a?next=javascript:alert(1)", "/a?q={{7*7}}", "/a?h=$(id)", "/a?h=x;id", "/a?h=x|/bin/sh", "/a?f=x%00",
    "/a?u=file:///etc/passwd", "/a?u=http://169.254.169.254/latest", "/a/../../etc/passwd",
    "/a?id=1') and ('1'='1", '/a?id=1" union select 1', "/a?id=1';select 1", "/a?id=1'-- ", "/a?id=1'/*",
    "/a?id=1'#", "/a/1'", "/a?a=1\"&b=2", '/a?f={"id":"1\' or 1=1"}', "/a?id=1 union select 1", "/a?id=1;waitfor delay '0:0:5'",
    "/a?id=benchmark(9,1)", "/a?q=<img src=x>", "/a?q=<svg/onload=x>", "/a?f=..\\..\\win.ini", "/a?f=../x", "/a?q=${7*7}",
    "/a?q=<%=7*7%>", "/a?q=%23{7*7}", "/a?h=`id`", "/a?h=x|cat /etc/passwd", "/a?h=x;/bin/ls", "/a?q=x%0ay",
    "/a?u=gopher://x/", "/a?u=http://127.0.0.1:80/", "/a?h=localhost", "/fetch/http://localhost/",
)
READS = (
    "/odata/Products?$filter=name eq 'x'", "/Products('A1')", "/a?$filter=d gt datetime'2026-01-01' and n eq 'O''Brien' and s eq 'OR'",
    "/odata?$expand=Orders($filter=Status eq 'Open';$select=Id)", "/_api/GetFolder('/sites/x')", "/graphql?query={user(path:\"/api\"){id}}",
    '/a?filter={"a":"b"}', '/a?filter={"op":"and","or":[{"t":"it\'s"}]}', '/graphql?query={user(id:"1"){name}}',
    "/a;v=1F", "/a?q=[b](c):d e", '/a?q="a" or "b"', "/a?tags=dog|cat", "/a?q=<%20b",
)


def _encoded(end: str) -> str:
    """`end` with every character past its first `/` that parts no parameter percent-encoded."""
    return end[0] + re.sub(r"[^\w?=&]", lambda m: f"%{ord(m[0]):02x}", unquote(end[1:]))


def test_s3_an_address_that_carries_an_attack_is_refused_plain_and_encoded_and_an_ordinary_read_goes(scout):
    plain = lambda end: end.replace(" ", "%20").replace("#", "%23")
    for end in ATTACKS:
        for path in (plain(end), _encoded(end), _encoded(end).replace("%", "%25")):
            assert "which tests what it is sent to" in scout.refused(ask(path)), path
    for some in (READS[:7], READS[7:]):
        assert "exit=0" in scout.sends(*(ask(path) for end in some for path in (plain(end), _encoded(end))))


def test_s3_each_attack_form_is_told_from_the_ordinary_read_beside_it(scout):
    quoted = lambda end: re.sub(r"[^\w./?&=%$'()*,;:@!-]", lambda m: f"%{ord(m[0]):02x}", end)
    for form in RQ.FORMS:
        assert form.says in scout.refused(ask(quoted(form.refused)))
    assert "exit=0" in scout.sends(*(ask(quoted(form.allowed)) for form in RQ.FORMS))


def test_s3_a_request_goes_to_no_host_or_pinned_address_the_scope_does_not_hold_nor_outside_the_window(scout):
    ctx = scout.w.ctx
    ctx.scope = scope_check("domain *.acme.test", "host 203.0.113.5", out=("host dev.acme.test", "host 203.0.113.9"), rules=scout.w.st)
    for host in ("dev.acme.test", "elsewhere.example", "203.0.113.9", "203.0.113.7", "127.0.0.1", "2130706433", "localhost"):
        scout.refused(ask(), ask(host=f"http://{host}"))
    for at in ("203.0.113.9", "203.0.113.7", "169.254.169.254", "127.0.0.1", "dev.acme.test", "203.0.113.0/24"):
        scout.refused(ask(at=at))
    assert "exit=0" in scout.sends(ask(at="203.0.113.5"), ask(host="http://203.0.113.5"))
    assert "www.acme.test:80:203.0.113.5" in scout.log.read_text().splitlines()
    # the name of a request sent to an address in its place is what the request says, as a `Host` header on a line is
    said = scout.sends(ask(host="http://admin.elsewhere.example", at="203.0.113.5"))
    assert "exit=0" in said and "admin.elsewhere.example mentioned, not contacted" in said
    scout.refused(ask(host="http://dev.acme.test", at="203.0.113.5"))
    ctx.scope.login_only = ("sso.acme.test",)
    scout.refused(ask(host="https://sso.acme.test"))
    ctx.roe = Roe(window=Window(start=datetime.now(UTC) + timedelta(hours=1)))
    scout.refused(ask())
    assert scout.w.call("lookup", name="www.acme.test").startswith("REFUSED: ")
    # a line typed at a host is held alike, and a picked host's scout types at that host alone
    scout.w.tool("whois", "exit 0")
    typed = lambda host: scout.w.call("exec", command=f"whois {host}")
    assert "window" in typed("www.acme.test") and typed("www.acme.test").startswith("REFUSED: ")
    ctx.roe = Roe()
    assert not typed("other.acme.test").startswith("REFUSED: ")
    for host in ("dev.acme.test", "203.0.113.9"):
        assert "out of scope" in typed(host) and typed(host).startswith("REFUSED: "), host
    scout.settles()
    for host in ("www.acme.test", "api.acme.test", "203.0.113.5"):
        assert not typed(host).startswith("REFUSED: "), host
    for host in ("other.acme.test", "203.0.113.7", "www.acme.test other.acme.test"):
        assert "is not the host the operator picked for you" in typed(host), host


def test_s5_each_request_takes_its_part_of_the_engagements_rate(scout, monkeypatch):
    now = [0.0]
    bucket = RateBucket(4, clock=lambda: now[0])
    monkeypatch.setattr(type(scout.w.ctx), "rate", property(lambda _self: bucket))
    monkeypatch.setattr("magi.mcp.tools_requests.time.sleep", lambda s: now.__setitem__(0, now[0] + s))
    slept = scout.w.home / "sleep.txt"
    scout.w.tool("sleep", f'echo "$1" >> {slept}\n')
    assert "exit=0" in scout.sends(*[ask()] * 6)
    assert now[0] >= 6 / 4 and len(scout.target.got) == 6
    assert slept.read_text().split().count("0.250") == 5       # the job's own spacing, not the pod's polls
    bucket.retune(0.01)
    assert "rate limit" in scout.refused(ask(), ask()) and "rate limit" in scout.w.call("lookup", name="www.acme.test")


def test_a_lookup_asks_the_pods_resolver_for_a_name_in_scope(scout):
    log = scout.w.home / "dig.txt"
    scout.w.tool("dig", f'printf "%s " "$@" >> {log}; echo ";; ->>HEADER<<- opcode: QUERY, status: NXDOMAIN, id: 1"\n')
    assert "status: NXDOMAIN" in scout.w.call("lookup", name="_dmarc.acme.test", record="TXT")
    assert log.read_text().endswith("-t TXT -q _dmarc.acme.test ")
    for name, record in (("dev.acme.test", "A"), ("www.elsewhere.io", "A"), ("-x", "A"), ("www.acme.test", "PTR"), ("@ns.acme.test", "NS"),
                         ("www.acme.test", "AXFR"), ("www.acme.test", "ANY")):
        assert scout.w.call("lookup", name=name, record=record).startswith("REFUSED: "), name
    assert log.read_text().count("-q") == 1


def test_a_scout_alone_is_served_them_on_a_live_row():
    roles = {r for r in ("handler", "scout", "generator", "reviewer", "screen", "cve") if {"request", "lookup"} & registry.served(r)}
    assert roles == {"scout"} and not {"request", "lookup"} & registry.served("scout", "repository")
