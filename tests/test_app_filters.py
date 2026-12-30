"""What the listings of a web port read of its scripts and served descriptions, and `ext-js` of many hosts'
scripts. Each run is the pipeline's own command: bash, jq, curl and grep are real, against a loopback
server; httpx, katana, ffuf, trufflehog and jsluice are stand-ins writing what the real ones write (jsluice
as the pod image's build, katana 1.8.0)."""

import http.client
import http.server
import itertools
import json
import os
import re
import runpy
import shutil
import signal
import socket
import subprocess
import sys
import threading
import time
from collections.abc import Iterator, Mapping, Sequence
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from urllib.parse import quote

import pytest
from fixtures import chromium
from fixtures.autoingest import Worker
from fixtures.hostile_inputs import NAMED
from fixtures.pipelines import scope_of
from fixtures.scope import scope_check

from magi.engagement.endpoints import LINE, PARAMETER, as_sent, json_body
from magi.engagement.models import Probe, ScanPolicy, Window
from magi.engagement.render import inventory
from magi.exec import pipelines
from magi.exec.pipelines import (
    Built,
    Given,
    Plan,
    Policy,
    _build,
    _key,
    load_pipelines,
    pipelines_dir,
    plan,
    requests_file,
    resolve_seed,
    run_input,
)
from magi.exec.programs import PROGRAMS, loads_pages
from magi.mcp.recording import ran
from magi.state import rows as RW
from magi.state.not_tested import not_tested

pytestmark = pytest.mark.skipif(
    not all(map(shutil.which, ("jq", "curl"))), reason="no jq or no curl on this host"
)

AGENT = "Mozilla/5.0 (one browser)"
SESSION = "Cookie: sid=alice\nX-Tenant: 7\n"
LISTINGS = ("app-inputs", "app-inputs-as")
READERS = (*LISTINGS, "ext-js")
DESCRIBED = (pipelines_dir() / "app-described.txt").read_text().splitlines()
SPEC = '{"openapi":"3.0.1","paths":{}}'
# jsluice is given the name of one file. The text of a file is, line by line, the mode and the object
# jsluice would write of it, less its `filename`; at one that holds `stop` it ends in the middle of a line
JSLUICE = """printf '%s\\n' "$*" >> "$TOLD/jsluice"
mode=$1 f=${!#}
printf '%s\\n' "$f" >> "$TOLD/read"
if grep -qx stop "$f"; then printf '{"url":"/cu'; exit 255; fi
jq -Rc --arg mode "$mode " --arg f "$f" 'select(startswith($mode)) | ltrimstr($mode) | fromjson + {filename: $f}' "$f"
"""


def spelled(url: str, kind: str = "fetch", method: str = "", content: str = "", headers: Mapping[str, str] | None = None, **more: list[str]) -> str:
    """A line of a script jsluice reads as a use of `url`."""
    told = {
        "url": url,
        "queryParams": more.get("query", []),
        "bodyParams": more.get("body", []),
        "method": method,
    }
    return "urls " + json.dumps(told | ({"contentType": content} if content else {}) | ({"headers": headers} if headers else {}) | {"type": kind})


def script(*lines: str) -> tuple[int, str, str]:
    return 200, "application/javascript", "\n".join(lines) + "\n"


class Requests(list[tuple[str, str, str | None]]):
    """The requests a server was sent, the browser names they came under and the session's other header."""

    def __init__(self) -> None:
        super().__init__()
        self.names: set[str | None] = set()
        self.tenants: set[str | None] = set()


@contextmanager
def served(
    pages: Mapping[str, tuple[int, str, str]], other: tuple[int, str, str] = (404, "text/html", "no"), at: str = "127.0.0.1"
) -> Iterator:
    """A loopback server answering `pages` (path or `METHOD path`) with (status, type, body), any other with
    `other`. Yields its origin and each request as (method, path and body, cookie)."""
    asked = Requests()

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            sent = self.rfile.read(int(self.headers["content-length"] or 0)).decode()
            asked.names.add(self.headers["user-agent"])
            asked.tenants.add(self.headers["x-tenant"])
            asked.append((self.command, self.path + (f" {sent}" if sent else ""), self.headers["cookie"]))
            status, kind, body = pages.get(f"{self.command} {self.path.partition('?')[0]}") or pages.get(self.path, other)
            self.send_response(status)
            self.send_header("Content-Type", kind)
            if status == 302:
                self.send_header("Location", body if body.startswith("http") else "/moved")
            if len(body) <= 4 << 20:
                self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            try:
                self.wfile.write(body.encode())
            except OSError:
                self.close_connection = True

        do_POST = do_PUT = do_HEAD = do_OPTIONS = do_GET

        def log_message(self, format: str, *args: object) -> None: ...

    server = http.server.ThreadingHTTPServer((at, 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        yield f"http://{at}:{server.server_port}", asked
    finally:
        server.shutdown()
        server.server_close()


def descriptions(asked: list[tuple[str, str, str | None]]) -> list[tuple[str, str, str | None]]:
    """The requests of `asked` for a path of the list an API description is served at."""
    return [x for x in asked if x[1].removeprefix("/") in DESCRIBED]


def crawled(url: str, page: tuple[int, str, str] | None = None, source: str = "", tag: str = "a") -> dict:
    """A line of katana: an endpoint, what named it and, where it was fetched, the reply."""
    line: dict = {
        "request": {
            "method": "GET",
            "endpoint": url,
            "tag": tag,
            "attribute": "href",
            "source": source or url,
        }
    }
    if page is not None:
        status, kind, body = page
        line["response"] = {
            "status_code": status,
            "headers": {"Content-Type": kind},
            "content_length": len(body),
        }
        line["response"] |= {"body": body} if body else {}
    return line


class Run:
    """One run of pipeline `name` on `live`, over what `crawl`, `found`, `leaks` and `index` leave; `browser` holds
    its pages (None: none is loaded), `ended` where each endpoint redirected to."""

    def __init__(
        self,
        tmp_path: Path,
        name: str,
        live: list[str],
        crawl: list[dict],
        found: Sequence[dict] = (),
        leaks: Sequence[dict] = (),
        index: str = "",
        ended: Mapping[str, str] | None = None,
        probe: Probe = "safe",
        browser: dict | None = None,
        scope: Sequence[str] = (),
        policy: Mapping[str, Any] | None = None,
        session: str = SESSION,
        chrome: bool = True,
        own: Sequence[str] = (),
    ) -> None:
        self.probe: Probe = probe
        self.inside, self.policy, self.own = scope, policy or {}, own
        self.name, self.root, bins = name, tmp_path / "pod", tmp_path / "bin"
        self.told = tmp_path / "told"
        for d in (self.root, bins, self.told):
            d.mkdir()
        (self.root / "session.txt").write_text(session)
        if browser is not None:
            chromium.install(bins, browser)
        (tmp_path / "live").write_text(
            "".join(
                json.dumps({"url": u} | ({"final_url": ended[u]} if ended and u in ended else {})) + "\n" for u in live
            )
        )
        (tmp_path / "gone").write_text(
            "".join(json.dumps({"url": f"{u}/magi-not-here-7f3a9c", "status_code": 404}) + "\n" for u in live)
        )
        (tmp_path / "crawl").write_text("".join(json.dumps(line) + "\n" for line in crawl))
        (tmp_path / "found").write_text(json.dumps({"results": [*found]}))
        (tmp_path / "leaks").write_text("".join(json.dumps(leak) + "\n" for leak in leaks))
        (tmp_path / "index").write_text(index)
        leaves = (
            'printf "%s\\n" "$*" >> "$TOLD/{0}"\nwhile [ "$1" != -o ]; do shift; done\ncat "{1}" > "$2"\n'
        )
        fakes = {
            "httpx": f'case " $* " in *" -path "*) from={tmp_path}/gone;; *) from={tmp_path}/live;; esac\n'
            + leaves.format("httpx", "$from"),
            "katana": f"""printf '%s\\n' "$*" >> "$TOLD/katana"; cat {tmp_path}/crawl
while [ $# -gt 0 ]; do case $1 in -srd) mkdir -p "$2"; cp {tmp_path}/index "$2/index.txt";; -list) cp "$2" "$TOLD/starts";; -o) cat {tmp_path}/crawl > "$2";; esac; shift; done
""",
            "trufflehog": f"cat {tmp_path}/leaks\n",
            "ffuf": leaves.format("ffuf", tmp_path / "found"),
            "jsluice": JSLUICE,
        }
        for tool, body in fakes.items():
            (bins / tool).write_text("#!/bin/bash\n" + body)
            (bins / tool).chmod(0o755)
        self.plan = self._planned(name, live)
        for path, content in self.plan.files.items():
            self.under(path).parent.mkdir(parents=True, exist_ok=True)
            unread = browser is None and chrome and path.endswith("/loads_pages.py")
            self.under(path).write_text("" if unread else content.replace("/workspace", str(self.root)))
        self.env = {**os.environ, "PATH": f"{bins}:{os.environ['PATH']}", "TOLD": str(self.told)}
        self.command = self.plan.command.replace("/workspace", str(self.root))
        self.said = subprocess.run(
            ["bash", "-c", self.command], check=True, env=self.env, cwd=self.root, timeout=60, stdout=subprocess.PIPE
        ).stdout.decode()

    def _planned(self, name: str, live: list[str]) -> Plan:
        check = scope_check("host 127.0.0.1", "host app.acme.test", *(x for x in self.inside if not x.startswith("-")),
                            out=tuple(x[1:] for x in self.inside if x.startswith("-")))
        check.self_addresses = lambda max_age=None: frozenset(self.own)
        p = load_pipelines()[name]
        policy = Policy(ScanPolicy(http_rps=1000, probe=self.probe, user_agent=AGENT), **self.policy)
        session = "/workspace/session.txt" if p.session else None
        return plan(
            p,
            resolve_seed(check, "127.0.0.1"),
            Built(tuple(live) or ("127.0.0.1:81",)),
            check,
            policy,
            session=session,
        )

    def under(self, path: str) -> Path:
        return Path(path.replace("/workspace", str(self.root), 1))

    def text(self, where: str, name: str) -> str:
        return (self.under(getattr(self.plan, where)) / name).read_text()

    def recorded(self, tmp_path: Path, monkeypatch, *hosts: str) -> Worker:
        """The session, its scope `hosts`, a job of which left the run's output."""
        w = Worker(
            tmp_path / "w", monkeypatch, "scout", scope=tuple(f"host {h}" for h in hosts), row=hosts[0]
        )
        w.call("exec", command=f"cp -r {self.under(self.plan.out)} recon/")
        return w

    def ended(self, tmp_path: Path, monkeypatch, port: str) -> tuple[Worker, str]:
        """The session on `app.acme.test` that a job of the run on `port` of it ended in, with what that wait said."""
        w = Worker(tmp_path / "w", monkeypatch, "scout", scope=("host app.acme.test",), row="app.acme.test")
        w.st.apply({"kind": "map.upsert_host", "host": "app.acme.test", "ports": [f"{port}:http"]})
        jid = w.ctx.exec.job_start(
            f"cp -r {self.root}/recon {self.root}/pipelines {w.ws}/", cwd=str(w.ws), worker_id=w.ctx.worker_id
        )
        monkeypatch.setattr(pipelines, "RECON", f"{w.ws}/recon")
        monkeypatch.setattr(pipelines, "WORK", f"{w.ws}/pipelines")
        out = self.plan.out.replace("/workspace", str(w.ws))
        assert ran(w.ctx, self.name, "app.acme.test", "started", subject=port, job=jid, path=out) is None
        return w, w.call("job_wait", job_id=jid, max_seconds=30)


def scripts_told(w: Worker) -> dict[str, list[str]]:
    """The `scripts` facts of each host of the map."""
    return {
        h["host"]: [f["value"] for f in h["facts"] if f["what"] == "scripts" and f["method"] == "jsluice"]
        for h in RW.hosts(w.st.map)
    }


class Listing(Run):
    """A run of a listing: the lines of its table by column (`lines`)."""

    def __init__(
        self, tmp_path: Path, name: str, live: list[str], crawl: list[dict], found: Sequence[dict] = (), probe: Probe = "safe", **more
    ) -> None:
        super().__init__(tmp_path, name, live, crawl, found, probe=probe, **more)
        header, *lines = self.text("out", "inputs.tsv").splitlines()
        assert tuple(header.split("\t")) == LINE
        self.lines: list[dict[str, str]] = [dict(zip(LINE, line.split("\t"), strict=True)) for line in lines]

    def by_input(self) -> dict[tuple[str, str], dict[str, str]]:
        return {(line["method"], line["path"]): line for line in self.lines if line["seen"] != "baseline"}


# the lines jsluice gave of a script on the pod (the call, the call again with no method, the pieces of its URL; a jQuery
# post; an assignment; a call named for its verb; a host of another's)
ORDERS = "/api/orders/MAGIEXPR/lines?page=MAGIEXPR&key=abc"
BUNDLE = script(
    spelled(ORDERS, "fetch", "PUT", "application/json", query=["key", "page"]),
    spelled(ORDERS, "fetch", query=["page", "key"]),
    spelled("/api/orders/", "stringLiteral"),
    spelled("/lines?page=", "stringLiteral", query=["page"]),
    spelled(
        "/legacy/save.php",
        "$.post",
        "POST",
        "application/x-www-form-urlencoded; charset=UTF-8",
        body=["a", "b"],
    ),
    spelled("/legacy/save.php", "$.post"),
    spelled("/go?next=MAGIEXPR", "locationAssignment", "GET", query=["next"]),
    spelled("/api/axios/1", "axios.get"),
    spelled("/api/axios/1", "e.default.delete"),
    spelled("//cdn.example.com/x", "fetch", "GET"),
    spelled("/only/a/string", "stringLiteral"),
)


def test_the_replies_of_the_three_tools_become_one_line_an_input(tmp_path):
    web = "http://app.acme.test:8080"
    page = crawled(web, (200, "text/html", "x" * 512))
    page["response"]["forms"] = [
        {"method": "post", "action": f"{web}/login", "parameters": ["user", "pass", "a,b"]},
        {"method": "", "action": f"{web}/find", "parameters": ["q"]},
        {"method": "post", "action": "http://pay.example.net/charge", "parameters": ["card"]},
    ]
    item = (200, "text/html", "x" * 100)
    crawl = [
        page,
        crawled(f"{web}/item?id=7", item),
        crawled(f"{web}/item?id=9", item),
        crawled(f"{web}/find?q=books"),
        crawled("http://evil.example.net/api?t=1", source=f"{web}/app.js", tag="js"),
        crawled(f"{web}/api/users?sort=name&page=2", source=f"{web}/app.js", tag="js"),
        crawled(f'{web}/a\tb"c?x=1 2&y'),
        crawled("mailto:root@acme.test"),
    ]
    found = [
        {"url": f"{web}/item?id=1", "status": 200, "length": 5},
        {"url": f"{web}/admin", "status": 301, "length": 0, "redirectlocation": "/admin/"},
    ]
    run = Listing(tmp_path, "app-inputs", [web], crawl, found)
    columns = ("method", "path", "query", "params", "seen", "status", "length")
    assert {(line["host"], line["origin"], line["data"], line["from"]) for line in run.lines} == {
        ("app.acme.test", web, "", "")
    }
    assert [tuple(line[c] for c in columns) for line in run.lines] == [
        ("GET", "/", "", "", "link", "200", "512"),
        ("GET", '/a%09b"c', "x=1%202&y", "x,y", "link", "", ""),
        ("GET", "/admin", "", "", "discovery", "301", "0"),
        ("GET", "/api/users", "sort=name&page=2", "page,sort", "script", "", ""),
        ("GET", "/find", "q=books", "q", "form,link", "", ""),
        ("GET", "/item", "id=7", "id", "discovery,link", "200", "100"),
        ("GET", "/magi-not-here-7f3a9c", "", "", "baseline", "404", ""),
        ("POST", "/login", "", "a%2Cb,pass,user", "form", "", ""),
    ]


@pytest.mark.parametrize("name", LISTINGS)
def test_a_form_with_a_password_field_is_a_login_one_with_a_file_field_an_upload_and_no_other_line_is(tmp_path, name):
    """katana names a form's fields without their types, so the page's HTML tells them. A form with both is an
    upload, which nothing sends; a page of open tags is read in the time of its length."""
    web = "http://app.acme.test:8080"
    page = crawled(web, (200, "text/html", """<form action=/find><input name="password_hint" data-type="password" type=text></form>
        <form action=/in method=post><INPUT class='x' TYPE='Password' name=pw><input name=user></form>
        <form action=/new method=post><input type=text name=email> type="password" name="email"</form>
        <form action=/avatar method=post><input name="caption"><input name="pic" TYPE='File'></form>
        <form action=/join method=post><input name=secret type=password><input name=scan type=file></form>""" + "<input" * 200_000))
    page["response"]["forms"] = [
        {"method": "GET", "action": f"{web}/find", "parameters": ["password_hint"]},
        {"method": "POST", "action": f"{web}/in", "parameters": ["pw", "user"]},
        {"method": "POST", "action": f"{web}/new", "parameters": ["email"]},
        {"method": "POST", "action": f"{web}/avatar", "parameters": ["caption", "pic"]},
        {"method": "POST", "action": f"{web}/join", "parameters": ["secret", "scan"]}]
    lines = Listing(tmp_path, name, [web], [page, crawled(f"{web}/in")]).lines
    states = {(line["method"], line["path"]): line["state"] for line in lines}
    assert states == {("GET", "/"): "listed", ("GET", "/find"): "listed", ("GET", "/in"): "listed", ("POST", "/in"): "login",
                      ("POST", "/new"): "listed", ("POST", "/avatar"): "upload", ("POST", "/join"): "upload",
                      ("GET", "/magi-not-here-7f3a9c"): "listed"}


@pytest.mark.parametrize("name", LISTINGS)
def test_a_listing_names_what_the_ports_scripts_ask(tmp_path, name):
    with served({}) as (web, _):
        run = Listing(tmp_path, name, [web], [crawled(web), crawled(f"{web}/static/app.js", BUNDLE)])
        at = f"{web}/static/app.js"
    found = {
        k: tuple(line[c] for c in ("query", "params", "data", "seen", "from"))
        for k, line in run.by_input().items()
    }
    assert found == {
        ("GET", "/"): ("", "", "", "link", ""),
        ("GET", "/static/app.js"): ("", "", "", "link", ""),
        ("PUT", "/api/orders/{p1=1}/lines"): ("key=1&page=1", "key,p1,page", "{}", "script", at),
        ("POST", "/legacy/save.php"): ("", "a,b", "a=1&b=1", "script", at),
        ("GET", "/go"): ("next=1", "next", "", "script", at),
        ("GET", "/api/axios/1"): ("", "", "", "script", at),
        ("DELETE", "/api/axios/1"): ("", "", "", "script", at),
        ("GET", "/only/a/string"): ("", "", "", "string", at),
    }
    assert [line["path"] for line in run.lines if line["seen"] == "baseline"] == ["/magi-not-here-7f3a9c"]
    assert len(run.lines) == len(found) + 1, "a call jsluice lists twice is one line"


def test_an_input_the_crawl_and_a_script_both_name_is_one_line_with_the_reply_the_crawl_read(tmp_path):
    page = (200, "text/html", "seven")
    text = script(
        spelled("/item/MAGIEXPR?id=9", query=["id"]),
        spelled("/item/1?id=MAGIEXPR", "stringLiteral", query=["id"]),
        spelled("/item/1", "axios.post", body=["id"]),
    )
    with served({}) as (web, _):
        crawl = [
            crawled(f"{web}/a.js", text),
            crawled(f"{web}/item/1?id=7", source=web),
            crawled(f"{web}/item/1?id=8", page, web),
        ]
        run = Listing(tmp_path, "app-inputs", [web], crawl)
    line = run.by_input()["GET", "/item/{p1=1}"]
    assert [line[c] for c in ("query", "params", "seen", "from", "status", "length")] == [
        "id=8", "id,p1", "link,script,string", f"{web}/a.js", "200", "5"]  # fmt: skip
    assert run.by_input()["POST", "/item/1"]["params"] == "id" and ("GET", "/item/1") not in run.by_input()


def test_a_scripts_path_is_asked_where_the_script_was_served_and_only_on_an_origin_that_answered(tmp_path):
    text = script(
        spelled("/api"),
        spelled("MAGIEXPR/joined"),
        spelled("MAGIEXPR//twice"),
        spelled("relative/x.php"),
        spelled("MAGIEXPRx/y"),
        spelled("https://evil.test/a"),
        spelled("//evil.test/b"),
        spelled("https://app.acme.test:8443@evil.test/c"),
        spelled("https://evil.test\\@app.acme.test:8443/d"),
        spelled("//MAGIEXPR/e"),
        spelled("http://app.acme.test:9000/f"),
        spelled("https://app.acme.test/g"),
        spelled("mailto:root@app.acme.test"),
    )
    live = ["https://app.acme.test:8443", "https://app.acme.test:443"]
    pages = [
        crawled(f"{live[0]}/x/app.js", text),
        crawled("http://app.acme.test:9000/late.js", script(spelled("/late"))),
    ]
    run = Listing(tmp_path, "app-inputs", live, pages)
    named = {line["origin"] + line["path"] for line in run.lines if line["seen"] == "script"}
    assert named == {
        "https://app.acme.test:8443/api",
        "https://app.acme.test:8443/joined",
        "https://app.acme.test:8443//twice",
        "https://app.acme.test:8443/d",
        "https://app.acme.test/g",
    }
    assert {line["host"] for line in run.lines} == {"app.acme.test"}


@pytest.mark.parametrize("name", READERS)
def test_what_a_hosts_scripts_ask_for_is_counted_once_a_method_and_path_and_told_on_the_host(
    tmp_path, monkeypatch, name
):
    """Twelve requests with a parameter: six of the host itself at whichever port, four repeats of those, two to
    another host."""
    web = "http://app.acme.test:8080"
    one = script(
        spelled("/api/orders?page=1", method="GET", query=["page"]),
        spelled("/api/orders", method="POST", body=["sku"]),
        spelled("/api/orders/MAGIEXPR", method="DELETE"),
        spelled("/api/find?q=MAGIEXPR", "stringLiteral", query=["q"]),
        spelled("https://app.acme.test/v2/users?id=1", method="GET", query=["id"]),
        spelled("//app.acme.test:9000/admin?tab=1", "locationAssignment", "GET", query=["tab"]),
        spelled("/api/orders?page=2", method="GET", query=["page"]),
        spelled("/api/orders", body=["sku"]),
        spelled("https://pay.other.test/v1/charge?card=1", method="GET", query=["card"]),
        spelled("https://pay.other.test:8443/v1/refund", method="POST", body=["id"]),
        spelled("/api/health", method="GET"),
        spelled("https://MAGIEXPR.acme.test/v1?id=1", method="GET", query=["id"]),
    )
    two = script(
        spelled("/api/orders?sort=1", method="GET", query=["sort"]),
        spelled("/api/orders", method="POST", body=["sku"]),
    )
    crawl = [
        crawled(web, (200, "text/html", "<p>")),
        crawled(f"{web}/a.js", one),
        crawled(f"{web}/b.js", two),
    ]
    run = Run(tmp_path, name, [web], crawl)
    w = run.recorded(tmp_path, monkeypatch, "app.acme.test")
    assert scripts_told(w) == {"app.acme.test": ["requests 6, endpoints 7, hosts 1 pay.other.test"]}
    assert not any("pay.other.test" in e["asset"] for e in w.st.inventory.entries())
    w.st.apply(
        {"kind": "inventory.upsert", "asset": "app.acme.test", "sources": ["dnsx"]}, actor="coordinator"
    )
    told = inventory.document(w.st)
    assert told is not None and "Nothing the runs recorded looks wrong." in told.text


@pytest.mark.parametrize("name", READERS)
def test_a_script_the_crawl_cut_is_told_in_the_table_at_the_runs_end_and_among_what_was_not_tested(
    tmp_path, monkeypatch, name
):
    """A script as long as the bytes the crawl keeps of a reply counts as cut; one a byte shorter does not."""
    web, port, bound = "http://app.acme.test:8080", "8080/tcp", 10 << 20

    def padded(line: str, size: int) -> tuple[int, str, str]:
        return 200, "application/javascript", f"{line}\n".ljust(size, "x")
    crawl = [
        crawled(f"{web}/main.js?v=2", padded(spelled("/api/early?id=1", method="GET", query=["id"]), bound)),
        crawled(f"{web}/vendor.js", padded(spelled("/api/whole", method="GET"), bound - 1)),
    ]
    run = Run(tmp_path, name, [web], crawl)
    assert f" -mrs {bound} " in (run.told / "katana").read_text()
    w, said = run.ended(tmp_path, monkeypatch, port)
    header, *lines = run.text("out", load_pipelines()[name].table or "").splitlines()
    state = {row["path"]: row["state"] for row in (dict(zip(header.split("\t"), x.split("\t"), strict=True)) for x in lines)}
    in_part = "read in part: a script cut at the byte limit"
    assert state.pop("/main.js") == in_part and {"/api/early", "/api/whole"} <= state.keys() and {*state.values()} == {"listed"}
    at = "app.acme.test" if name == "ext-js" else web
    assert re.search(rf"1 script read in part[^:]*: {re.escape(at)}/main.js", said) and "vendor.js" not in said
    assert any("1 script read in part" in e["text"] for e in w.st.log.events(kinds=("journal",)))
    assert scripts_told(w) == {"app.acme.test": ["requests 1, endpoints 2, hosts 0, cut"]}
    [host] = not_tested(w.st, *w.st.snapshot()).hosts
    assert [g.said.partition(": ")[2] for g in host.parts["runs"]] == [f"1 line(s) {in_part}"]


def test_ext_js_tells_each_of_many_hosts_apart_and_gives_the_ingest_no_body(tmp_path, monkeypatch):
    """A host whose scripts hold up the reader is told as cut and costs no other its own. A secret is named once a
    host, with the URL it was served at unless that URL holds it."""
    key, other, third = "AKIA" + "QWERTYUIOPASDFGH", "AIza" + "0" * 35, "AIza" + "1" * 35
    app, api, bad = "http://app.acme.test", "https://api.acme.test", "http://bad.acme.test"

    def held(kind: str, value: str) -> str:
        return "secrets " + json.dumps(
            {"kind": kind, "data": {"key": value}, "severity": "high", "context": None}
        )

    crawl = [
        crawled(
            f"{app}/a.js", script(spelled("/a?x=1", query=["x"]), spelled("/b"), held("AWSAccessKey", key))
        ),
        crawled(f"{app}:8443/c.js", script(spelled("/a?x=1", query=["x"]), spelled("/c?y=1", query=["y"]))),
        crawled(f"{api}/a.js", script(spelled(f"{app}/a?x=1", query=["x"]), held("AWSAccessKey", key))),
        crawled(f"{api}/b.js", script(held("gcpKey", other))),
        crawled(f"{api}/{third}/scripts/c.js", script(held("firebase", third))),
        crawled(f"{bad}/a.js", script(spelled("/seen"))),
        crawled(f"{bad}/b.js", script("stop")),
        crawled("http://plain.acme.test/", (200, "text/html", "<p>no script</p>")),
        crawled("http://cdn.other.test/a.js", script(spelled("/z")), app),
    ]
    stored = "/w/responses/api.acme.test_443/ab.txt"
    leak = {
        "SourceMetadata": {
            "Data": {"Filesystem": {"file": stored, "line": 1}}
        },
        "DetectorName": "AWS",
        "Verified": False,
        "Raw": key,
    }
    run = Run(tmp_path, "ext-js", [app], crawl, leaks=[leak], index=f"{stored} {api}/a.js (200 OK)\n")
    assert run.said == "" and "body" not in run.text("out", "katana.jsonl")
    assert key not in run.text("out", "jsluice-secrets.json")
    hosts = [f"{h}.acme.test" for h in ("app", "api", "bad", "plain")]
    w = run.recorded(tmp_path, monkeypatch, *hosts)
    told = scripts_told(w)
    (stopped,) = told.pop("bad.acme.test")
    assert stopped.startswith("requests 0, endpoints ") and stopped.endswith(", hosts 0, cut")
    assert told == {
        "app.acme.test": ["requests 2, endpoints 3, hosts 0"],
        "api.acme.test": ["requests 0, endpoints 0, hosts 1 app.acme.test"],
        "plain.acme.test": [],
        "cdn.other.test": [],
    }
    leaked = {
        h["host"]: sorted(
            (f["method"], f["value"].split()[1], f["value"].partition(", at ")[2])
            for f in h["facts"]
            if f["what"] == "leaked-secret"
        )
        for h in RW.hosts(w.st.map)
    }
    assert leaked["app.acme.test"] == [("jsluice", "AWSAccessKey", f"{app}/a.js")]
    assert leaked["api.acme.test"] == [
        ("jsluice", "firebase", ""),
        ("jsluice", "gcpKey", f"{api}/b.js"),
        ("trufflehog", "AWS:", f"{api}/a.js"),
    ]
    assert key not in json.dumps(w.st.log.events()) and other not in json.dumps(w.st.log.events())
    assert "to: app.acme.test" in w.call("artifact_query", kind="table", host="api.acme.test")


@pytest.mark.security
@pytest.mark.parametrize("name", READERS)
def test_i5_no_text_of_a_script_splits_its_hosts_fact_or_forges_another(tmp_path, monkeypatch, name):
    """I5: URLs, hosts and names holding a line break, a tab, a quote or a fact's field marks leave one fact of the
    serving host: no other host, method or fact."""
    text = script(
        *(spelled(f"/s{i}{c}t?n{c}m=1", "stringLiteral", query=[f"n{c}m"]) for i, c in enumerate(HOSTILE)),
        *(spelled(f"https://evil{c}x.test/{c}") for c in (*HOSTILE, "|method=operator", ";b.test")),
        spelled(f"/x\n10.0.0.6\tx?{NAMED}", query=[NAMED]),
        spelled(f"https://evil.test/{NAMED}"),
    )
    web = "http://app.acme.test"
    run = Run(tmp_path, name, [web], [crawled(f"{web}/a.js", text)])
    listed = run.text("work", "scripts.tsv").splitlines()
    assert listed and all(x.count("\t") == 4 and x.startswith("app.acme.test\t") for x in listed)
    assert all(x.replace("\t", "").isprintable() and x.isascii() for x in listed)
    w = run.recorded(tmp_path, monkeypatch, "app.acme.test")
    ((host, (value,)),) = scripts_told(w).items()
    assert host == "app.acme.test"
    assert re.fullmatch(r"requests \d+, endpoints \d+, hosts 2 evil;evil\.test", value), value
    facts = [f for h in RW.hosts(w.st.map) for f in h["facts"]]
    assert "operator" not in {f["method"] for f in facts} and "finding" not in {f["what"] for f in facts}


@pytest.mark.security
def test_c1_a_scripts_line_keeps_no_value_and_a_secret_it_holds_stays_in_the_script(tmp_path):
    """C1: no value a script spells reaches a table, and a secret jsluice reads is listed by its kind and file
    alone."""
    value = "AKIAIOSFODNN7EXAMPLE"
    held = {"kind": "AWSAccessKey", "data": {"key": value}, "severity": "high", "context": {"secret": value}}
    call = {
        "url": f"/export?key={value}&fmt=csv",
        "queryParams": ["key", "fmt"],
        "bodyParams": ["token"],
        "method": "POST",
    }
    headers = {"Authorization": f"Bearer {value}"}
    text = script(
        "urls " + json.dumps(call | {"headers": headers, "contentType": "application/json", "type": "fetch"}),
        spelled(f"/feed?key={value}", "stringLiteral", query=["key"]),
        "secrets " + json.dumps(held),
    )
    with served({}) as (web, _):
        run = Listing(tmp_path, "app-inputs", [web], [crawled(f"{web}/a.js", text)])
    assert value not in run.text("out", "inputs.tsv") + run.text("out", "jsluice-secrets.json")
    found = run.by_input()
    assert [found["POST", "/export"][c] for c in ("query", "data")] == ["fmt=1&key=1", '{"token":"1"}']
    assert found["GET", "/feed"]["query"] == "key=1"
    (line,) = map(json.loads, run.text("out", "jsluice-secrets.json").splitlines())
    assert line.pop("filename").endswith(f"/scripts/{web.removeprefix('http://').replace(':', '_')}/1.js")
    assert line == {"kind": "AWSAccessKey", "severity": "high"}


def test_a_port_whose_scripts_hold_no_secret_leaves_no_file_of_them(tmp_path):
    run = Listing(
        tmp_path, "app-inputs", ["http://app.acme.test"], [crawled("http://app.acme.test/a.js", script("x"))]
    )
    assert not (run.under(run.plan.out) / "jsluice-secrets.json").exists()


HOSTILE = (
    '"',
    "\\",
    "%0a",
    "\t",
    "\n",
    "\r",
    "\x00",
    "\x1b",
    "\u2028",
    "\x85",
    "é",
    " ",
    "{",
    "}",
    "'",
    "$(id)",
    ",",
    "#",
    "%",
)


@pytest.mark.security
def test_s1_no_text_of_a_target_adds_a_line_to_an_index_a_table_or_a_config_and_jsluice_is_given_no_address(
    tmp_path,
):
    """S1: a target's text is one line of an index and a table and stands in no `curl` config, which holds only the
    listed paths on the run's origins. jsluice fetches an address, so it is given file names."""
    texts = [f"/x{i}/a{c}b?n{c}m=1" for i, c in enumerate(HOSTILE)]
    names = [f"n{c}m" for c in HOSTILE]
    text = script(
        *(
            spelled(t.replace("/x", "/s"), "stringLiteral", query=[n])
            for t, n in zip(texts, names, strict=True)
        ),
        spelled("/save", "$.ajax", "POST", "application/json", body=names),
        spelled("/send", "$.ajax", "POST", body=names),
        spelled("http://evil.test/x.js"),
    )
    with served({}) as (web, asked):
        crawl = [
            *(crawled(web + t, (200, "text/html", "x")) for t in texts),
            *(crawled(f"{web}/a{c}.js?v={c}", text) for c in HOSTILE),
            *(crawled(f"{web}/swagger{c}?v={c}", (200, "application/json", SPEC)) for c in HOSTILE),
            crawled("http://evil.test/a.js", text, web),
        ]
        run = Listing(tmp_path, "app-inputs", [web], crawl)
    index = run.text("work", "scripts/index.tsv").split("\n")
    assert [line.count("\t") for line in index] == [2] * len(HOSTILE) + [0]
    config = run.text("work", "described.curl").splitlines()
    assert config == [
        x for n, path in enumerate(DESCRIBED) for x in (f'url = "{web}/{path}"', f'output = "{n}"')
    ]
    assert descriptions(asked) == [("GET", f"/{path}", None) for path in DESCRIBED]
    told = [line.rsplit(" ", 1) for line in (run.told / "jsluice").read_text().splitlines()]
    assert {given for given, _ in told} == {"urls -P MAGIEXPR", "secrets"}
    assert all(Path(f).is_absolute() for _, f in told)
    read = (run.told / "read").read_text().splitlines()
    assert read and all(Path(f).is_relative_to(run.under(run.plan.work) / "scripts") for f in read)

    assert "evil.test" not in run.text("out", "inputs.tsv") + run.text("work", "scripts/index.tsv")
    assert all(v.isascii() and v.isprintable() for line in run.lines for v in line.values())
    for line in run.lines:
        assert line["path"].startswith("/") and {"{", "}"}.isdisjoint(as_sent(line["path"]))
        assert not line["data"].startswith("{") or json_body(line["data"])
    assert set(json_body(run.by_input()["POST", "/save"]["data"]) or ()) == set(names)
    assert len({_key(line) for line in run.lines}) == len(run.lines)
    _, order = requests_file(run.lines, [("quote", "'")], "all", None, "", "Name")
    assert {line.split("\t")[6] for line in order.splitlines()} <= {"", "over the bound"}


@pytest.mark.security
@pytest.mark.parametrize("name", READERS)
def test_s1_a_crawl_starts_where_a_redirect_ended_only_on_an_endpoint_the_run_was_given(tmp_path, name):
    """S1: a redirect's end starts a crawl only where scheme, host and port are an endpoint's of the run. A listing
    crawls each endpoint's root too, and as an account no sign-out address."""
    app = "http://app.acme.test"
    ended = {
        f"{app}:8001": f"{app}:8001/login?next=%2F&a=b c#top",
        f"{app}:8002": "http://u:p@APP.acme.test:8002/in",
        f"{app}:8003": "https://app.acme.test:8443/shared",
        "https://app.acme.test:8443": "https://app.acme.test:8443/shared",
        "http://[2001:db8::1]:8080": "http://[2001:db8::1]:8080/v6",
        app: "https://app.acme.test:443/tls",
        "https://app.acme.test": "https://app.acme.test/",
        f"{app}:8004": f"{app}:9999/unlisted-port",
        f"{app}:8005": "https://app.acme.test:8005/unlisted-scheme",
        f"{app}:8006": "http://evil.test/other-host",
        f"{app}:8007": f"{app}:8007@evil.test/userinfo",
        f"{app}:8008": f"{app}:8008/a\nhttp://evil.test/b",
        f"{app}:8009": f"{app}:8009/logout?expired=1",
    }
    plain = f"{app}:8010"
    run = Run(tmp_path, name, [*ended, plain], [], ended=ended)
    starts = {
        f"{app}:8001/login?next=%2F&a=b%20c",
        f"{app}:8002/in",
        "https://app.acme.test:8443/shared",
        "http://[2001:db8::1]:8080/v6",
        "https://app.acme.test/tls",
        "https://app.acme.test",
        *(f"{app}:{port}" for port in range(8004, 8008)),
        f"{app}:8008/a%0Ahttp://evil.test/b",
        f"{app}:8009/logout?expired=1",
        plain,
    }
    if name != "ext-js":
        starts |= {*ended}
    if name == "app-inputs-as":
        starts -= {f"{app}:8009/logout?expired=1"}
    assert sorted((run.told / "starts").read_text().splitlines()) == sorted(starts)


def test_a_listing_stands_when_the_reader_of_scripts_is_stopped(tmp_path):
    web = "http://app.acme.test"
    crawl = [
        crawled(f"{web}/a.js", script(spelled("/a"), spelled("/b"))),
        crawled(f"{web}/b.js", script("stop")),
    ]
    run = Listing(tmp_path, "app-inputs", [web], crawl)
    assert (
        {"/a.js", "/b.js"}
        <= {line["path"] for line in run.lines}
        <= {"/a.js", "/b.js", "/a", "/b", "/magi-not-here-7f3a9c"}
    )


@pytest.mark.security
def test_s1_a_cookies_and_a_headers_name_are_listed_without_a_value_and_never_one_that_carries_or_signs(tmp_path):
    """S1: cookie and header names are listed and no value; a header that carries or signs its request is left out,
    and a name of the page's own that looks like one stays in the query."""
    web, secret = "http://app.acme.test:8080", "s3cr3tvalue"
    jwt = f"eyJhbGciOiJIUzI1NiJ9.eyJhIjoxfQ.{secret}"
    # as katana 1.8.0 joins the `Set-Cookie` lines of a reply
    first = (f"lang={secret}; Path=/; Expires=Wed, 21 Oct 2027 07:28:00 GMT;jwt={jwt}; HttpOnly;prefs=O:8:\"{secret}\":0:{{}}; Secure;"
             f"cart=rO0AB{secret};pre=O%3A4%3A{secret};Path=/x;flag;a\tb={secret};a b={secret};x,y={secret};c&d={secret}")
    pages = [crawled(web, (200, "text/html", "x")), crawled(f"{web}/later?q=1&cookie:z=1", (302, "text/html", "x"))]
    pages[0]["response"]["headers"]["Set-Cookie"] = first
    pages[1]["response"]["headers"]["set-cookie"] = f"lang={secret};late={secret}.abcdef.{'x' * 27}"
    sent = {"X-Tenant": secret, "x-shop!": "", "Content-Type": "a/b", "Authorization": secret, "X-CSRF-Token": secret, "Host": "evil.test",
            "X-Api-Key": secret, "X-Signature": secret, "X-HTTP-Method-Override": "PUT", "a\tb": "", "a:b": "", "X-MAGIEXPR": "", "é": ""}
    text = script(spelled("/api/orders?page=MAGIEXPR", method="GET", query=["page"], headers=sent),
                  spelled("/api/save", method="POST", body=["header:X"], headers={"X-Shop": secret}))
    run = Listing(tmp_path, "app-inputs", [web], [*pages, crawled(f"{web}/a.js", text), crawled(f"{web}/api/orders?page=3")])
    found = [tuple(line[c] for c in ("method", "path", "query", "params", "seen", "state")) for line in run.lines]
    assert [x for x in found if x[4] == "cookie"] == [
        ("GET", "/", "", f"cookie:{name}", "cookie", state) for name, state in (
            ("c%26d", "listed"), ("cart", "object"), ("jwt", "token"), ("lang", "listed"), ("pre", "object"), ("prefs", "object"))
    ] + [("GET", "/later", "q=1&cookie:z=1", "cookie:late", "cookie", "token")]
    assert ("GET", "/later", "q=1&cookie:z=1", "cookie%3Az,q", "link", "listed") in found
    assert ("GET", "/api/orders", "page=3", "header:X-Tenant,header:x-shop%21,page", "link,script", "listed") in found
    assert ("POST", "/api/save", "", "header%3AX,header:X-Shop", "script", "listed") in found
    assert secret not in run.text("out", "inputs.tsv") and len(run.lines) == 13


@pytest.mark.security
@pytest.mark.parametrize(("name", "cookie"), [("app-inputs", None), ("app-inputs-as", "sid=alice")])
def test_s1_a_socket_a_script_names_is_asked_for_its_handshake_once_and_on_an_origin_of_the_run_alone(
    tmp_path, name, cookie
):
    """S1: a whole WebSocket address a script names is one GET to an origin that answered, twenty at most; its
    line's state is `socket`, and no text of the script adds a line to the config."""
    with served({"/live": (101, "", ""), "/chat?room=7": (403, "text/html", "no")}) as (web, asked):
        ws = web.replace("http", "ws", 1)
        named = [
            f'a = new WebSocket("{ws}/live"); b = "{ws}/live";',
            f"c = '{ws}/chat?room=7'",
            'new WebSocket("/feed"); new  WebSocket( `/${v}/x`)',
            'd = "ws://evil.test/live"; e = "wss://" + location.host + "/joined"; new WebSocket(url)',
            f'f = "{ws}@evil.test/u"; g = "{ws}/a\\nurl=x"; h = "{web}/no"',
            *(f'"{ws}/n/{n}"' for n in range(30)),
        ]
        run = Listing(tmp_path, name, [web], [crawled(f"{web}/app.js", script(*named))])
    lines = {line["path"]: line for line in run.lines if line["state"] == "socket"}
    assert {line["seen"] for line in lines.values()} == {"socket"}
    assert {line["method"] for line in lines.values()} == {"GET"}
    assert {line["from"] for line in lines.values()} == {f"{web}/app.js"}
    assert (lines["/live"]["status"], lines["/chat"]["status"], lines["/feed"]["status"]) == ("101", "403", "404")
    assert (lines["/chat"]["query"], lines["/chat"]["params"]) == ("room=7", "room")
    assert not {"/live2", "/joined", "/no", "/u"} & lines.keys() and len([p for p in lines if p.startswith("/n/")]) == 30
    shaken = [(method, path, sent) for method, path, sent in asked if path.strip("/") not in DESCRIBED and "query" not in path]
    assert len(shaken) == len(set(shaken)) == 20 and {(m, c) for m, _, c in shaken} == {("GET", cookie)}
    config = run.text("work", "sockets.curl").splitlines()
    assert [x.partition(" = ")[0] for x in config] == ["url", "output"] * 20
    assert "evil.test" not in "".join(config) + run.text("out", "inputs.tsv")


def test_an_expression_in_a_path_is_a_parameter_the_probe_replaces(tmp_path):
    text = script(
        spelled("/u/MAGIEXPR/f/x-MAGIEXPR.json?ids[MAGIEXPR]=1", method="GET", query=["ids[MAGIEXPR]"])
    )
    with served({}) as (web, _):
        run = Listing(tmp_path, "app-inputs", [web], [crawled(f"{web}/a.js", text)])
    (line,) = [line for line in run.lines if line["seen"] == "script"]
    assert (line["path"], line["params"], line["query"]) == (
        "/u/{p1=1}/f/x-{p2=1}.json", "ids%5B1%5D,p1,p2", "ids%5B1%5D=1")  # fmt: skip
    assert [m[1] for m in PARAMETER.finditer(line["path"])] == ["p1", "p2"]
    text, _ = requests_file([line], [("quote", "'")], "safe", None, "", "Name")
    urls = [x.split('"')[1].removeprefix(web) for x in text.splitlines() if x.startswith("url")]
    assert urls[2:] == [
        "/u/1/f/x-1.json?ids%5B1%5D=%27",
        "/u/%27/f/x-1.json?ids%5B1%5D=1",
        "/u/1/f/x-%27.json?ids%5B1%5D=1",
    ]


@pytest.mark.parametrize(("name", "cookie"), [("app-inputs", None), ("app-inputs-as", "sid=alice")])
def test_a_served_description_is_kept_whole_for_the_harness_and_is_no_input(tmp_path, name, cookie):
    """The paths of the list are asked on each origin, with the session's headers as an account, and no redirect is
    followed. The index names the replies that hold a description and those that were cut, which leave no file."""
    pages = {
        "/openapi.json": (200, "application/json", SPEC),
        "/openapi.yaml": (200, "text/yaml", "openapi: 3.0.0\n" + "#" * (4 << 20)),
        "/swagger.json": (302, "text/html", SPEC),
        "/v3/api-docs": (200, "application/json", '{"message": "log in"}'),
        "/api-docs": (401, "application/json", SPEC),
        "/api/swagger.json": (200, "application/json", '{\n  "swagger" : "2.0"\n}'),
    }
    with served(pages) as (web, asked):
        crawl = [
            crawled(f"{web}/docs/swagger.yaml?v=2", (200, "text/yaml", "swagger: '2.0'\n")),
            crawled(f"{web}/openapi-old.json", (200, "application/json", '{"openapi":"3"' + " " * (10 << 20))),
            crawled(f"{web}/swagger-ui.html", (200, "text/html", "openapi: x")),
            crawled(f"{web}/openapi-v1", (404, "application/json", SPEC)),
        ]
        run = Listing(tmp_path, name, [web], crawl)
    index = [line.split("\t") for line in run.text("work", "described/index.tsv").splitlines()]
    assert [(url.removeprefix(web), status) for _, status, url in index] == [
        ("/docs/swagger.yaml?v=2", "200"),
        ("/openapi-old.json", "200"),
        ("/openapi.json", "200"),
        ("/openapi.yaml", "200"),
        ("/api/swagger.json", "200"),
    ]
    whole = run.under(run.plan.work) / "described"
    assert [(whole / f).exists() for f, *_ in index] == [True, False, True, False, True]
    assert (whole / index[2][0]).read_text() == SPEC and (
        whole / index[0][0]
    ).read_text() == "swagger: '2.0'\n"
    assert descriptions(asked) == [("GET", f"/{path}", cookie) for path in DESCRIBED]
    assert not {f"/{path}" for path in DESCRIBED} & {line["path"] for line in run.lines}
    crawl_as = (run.told / "katana").read_text()
    assert (f"-H {run.root}/session.txt" in crawl_as) is (cookie is not None)
    assert (run.told / "ffuf").exists() is (cookie is None)


def test_a_route_only_a_served_description_names_is_asked_by_the_next_probe_of_the_port(tmp_path, monkeypatch):
    """The loopback server answers for the target as curl's proxy, so it reads the whole URL as the path."""
    web, port = "http://app.acme.test:8080", "8080/tcp"
    spec = {
        "openapi": "3.0.1",
        "servers": [{"url": "/api/v1"}],
        "paths": {
            "/orders/{id}": {
                "get": {
                    "parameters": [
                        {"name": "id", "in": "path", "example": 7},
                        {"name": "page", "in": "query", "schema": {"default": 3}},
                    ]
                },
                "delete": {},
            }
        },
    }
    with served({f"{web}/v3/api-docs": (200, "application/json", json.dumps(spec))}) as (proxy, asked):
        monkeypatch.setenv("http_proxy", proxy)
        listing = Listing(tmp_path, "app-inputs", [web], [crawled(web, (200, "text/html", "x"))])
        assert not any("orders" in line["path"] for line in listing.lines)
        w, said = listing.ended(tmp_path, monkeypatch, port)
        assert "described 1 known table" in said
        scope, probe = scope_of(w.ctx), load_pipelines()["app-react"]
        seed = resolve_seed(scope, "app.acme.test")
        built = run_input(w.st, scope, probe, seed, "app.acme.test", port)
        sent = plan(probe, seed, built, scope, Policy(ScanPolicy(http_rps=1000, probe="safe")))
        for path, text in sent.files.items():
            Path(path).parent.mkdir(parents=True, exist_ok=True)
            Path(path).write_text(text)
        asked.clear()
        subprocess.run(["bash", "-c", sent.command], check=True, cwd=w.ws, timeout=60)
    paths = [path.removeprefix(web) for method, path, _ in asked if method == "GET"]
    assert paths.count("/api/v1/orders/7?page=3") == 2 and "/api/v1/orders/7?page=%27" in paths
    assert "/api/v1/orders/%27?page=3" in paths and {method for method, *_ in asked} == {"GET"}
    replies = (Path(sent.out) / "reactions.tsv").read_text()
    assert "/api/v1/orders/{id=7}" in replies and "described" in replies and "changes state" in replies


USUAL = ("/graphql", "/api/graphql", "/v1/graphql", "/graphql/v1", "/query")
ID, TEXT = {"kind": "SCALAR", "name": "ID"}, {"kind": "SCALAR", "name": "String"}
SCHEMA = json.dumps({"data": {"__schema": {"queryType": {"name": "Q"}, "mutationType": {"name": "M"}, "types": [
    {"kind": "OBJECT", "name": "Q", "fields": [
        {"name": n, "args": [{"name": "id", "type": {"kind": "NON_NULL", "ofType": ID}}], "type": {"kind": "OBJECT", "name": "Q"}}
        for n in ("invoice", "order")]},
    {"kind": "OBJECT", "name": "M", "fields": [{"name": "notify", "args": [{"name": "text", "type": TEXT}], "type": TEXT}]}]}}})
FOUND = (200, "application/json", SCHEMA)


@pytest.mark.security
def test_s1_a_graphql_schema_is_asked_of_an_origin_of_the_run_and_no_text_of_a_target_is_in_the_question(tmp_path):
    """S1: usual paths and those the table names are asked on origins that answered, twenty found at most, with one
    fixed question."""
    with served({"GET /A/gql": FOUND}) as (web, asked):
        text = script(spelled("/A/gql", method="GET"), spelled("/ask", method="GET", query=["query", "variables"]),
                      spelled("/find", method="GET", query=["query"]), spelled("https://evil.test/graphql"),
                      *(spelled(f"/a{c}b/graphql") for c in HOSTILE if c != "%0a"), *(spelled(f"/n{n}/graphql/v2") for n in range(30)))
        run = Listing(tmp_path, "app-inputs", [web], [crawled(f"{web}/a.js", text), crawled(f"{web}/graphqlx")], probe="off")
    questions = [(m, *path.split("?query=")) for m, path, _ in asked if "query=" in path]
    assert {m for m, *_ in questions} == {"GET"} and len({q for *_, q in questions}) == 1
    paths = [path for _, path, _ in questions]
    assert paths[:5] == [*USUAL]
    assert len(paths) == len(set(paths)) == 25 and {"/A/gql", "/ask"} <= {*paths} and not {"/find", "/graphqlx"} & {*paths}
    index = [line.split("\t") for line in run.text("work", "described/index.tsv").splitlines()]
    assert [url.partition("?")[0] for _, _, url in index] == [f"{web}/A/gql"]
    config = run.text("work", "described/schemas.curl").splitlines()
    assert [x.partition(" = ")[0] for x in config] == ["url", "output"] * 25
    assert all(x.startswith((f'url = "{web}/', 'output = "GET')) for x in config)


@pytest.mark.security
@pytest.mark.parametrize(("name", "cookie"), [("app-inputs", None), ("app-inputs-as", "sid=alice")])
def test_s5_a_listing_posts_one_fixed_question_an_endpoint_and_nothing_while_the_probe_is_off_or_under_recon(
    tmp_path, name, cookie
):
    """S5: a listing's one POST is the fixed schema query, once to each endpoint that gave none by GET; under
    `probe: off` none goes."""
    body = '{"query":"query IntrospectionQuery{__schema{'
    levels: tuple[Probe, ...] = ("off", "safe", "forms", "all")
    for probe in levels:
        with served({"GET /graphql": FOUND, "GET /query": (400, "x/y", SCHEMA), "POST /query": FOUND}) as (web, asked):
            (where := tmp_path / probe).mkdir()
            text = script(spelled("/shop/gql", method="POST"))
            run = Listing(where, name, [web], [crawled(f"{web}/a.js", text)], probe=probe)
        posted = [(path.split(" ", 1), sent) for method, path, sent in asked if method != "GET"]
        paths = [path for (path, _), _ in posted]
        assert sorted(paths) == ([] if probe == "off" else sorted({*USUAL, "/shop/gql"} - {"/graphql"})), probe
        assert all(text.startswith(body) and "mutation" not in text.replace("mutationType", "") for (_, text), _ in posted)
        assert {sent for _, sent in posted} <= {cookie} and len({text for (_, text), _ in posted}) <= 1
        index = [line.split("\t")[2].partition("?")[0] for line in run.text("work", "described/index.tsv").splitlines()]
        assert index == [f"{web}/graphql", *([] if probe == "off" else [f"{web}/query"])]
    assert "roe.depth" in (pipelines.gate_refusal(load_pipelines()[name], Policy(ScanPolicy()), True) or "")


@pytest.mark.security
def test_s5_a_graphql_operation_a_schema_names_is_probed_in_its_arguments_and_a_mutation_under_all_alone(tmp_path, monkeypatch):
    """S5: two queries of one path and argument are two inputs, asked by POST under `forms` with each value in the
    argument; the mutation is asked under `all` alone."""
    web, port = "http://app.acme.test:8080", "8080/tcp"
    with served({f"POST {web}/graphql": FOUND}) as (proxy, asked):
        monkeypatch.setenv("http_proxy", proxy)
        listing = Listing(tmp_path, "app-inputs", [web], [crawled(web, (200, "text/html", "x"))])
        w, said = listing.ended(tmp_path, monkeypatch, port)
        assert "described 1 known table" in said
        scope, probe = scope_of(w.ctx), load_pipelines()["app-react"]
        seed = resolve_seed(scope, "app.acme.test")
        built = run_input(w.st, scope, probe, seed, "app.acme.test", port)
        got, out = dict[str, list[str]](), ""
        levels: tuple[Probe, ...] = ("safe", "forms", "all")
        for level in levels:
            sent = plan(probe, seed, built, scope, Policy(ScanPolicy(http_rps=1000, probe=level)))
            for path, text in sent.files.items():
                Path(path).parent.mkdir(parents=True, exist_ok=True)
                Path(path).write_text(text)
            asked.clear()
            out = sent.out
            subprocess.run(["bash", "-c", sent.command], check=True, cwd=w.ws, timeout=60)
            got[level] = [path.partition(" ")[2] for method, path, _ in asked if method == "POST"]
    replies = [line.split("\t") for line in (Path(out) / "reactions.tsv").read_text().splitlines()]
    assert {(line[3], line[4]) for line in replies if line[12] == "described"} >= {
        ("/graphql#invoice", "variables.id"), ("/graphql#order", "variables.id"), ("/graphql#notify", "variables.text")}

    def of(level: str, name: str) -> list[dict]:
        return [doc["variables"] for doc in map(json.loads, got[level]) if f"{{{name}(" in doc["query"]]
    values = [line.split("\t")[1] for line in (pipelines_dir() / "app-react.probes").read_text().splitlines()]
    assert got["safe"] == [] and of("forms", "notify") == []
    for name in ("invoice", "order"):
        assert [x["id"] for x in of("forms", name)][:3] == ["1", "1", "'"] and len(of("forms", name)) == 2 + len(values)
    assert of("all", "notify")[:3] == [{}, {}, {"text": "'"}] and len(of("all", "notify")) == 2 + len(values)
    assert json.loads(got["forms"][0])["query"] == "query invoice($id: ID!){invoice(id: $id){__typename}}"


def test_an_application_that_answers_200_to_every_path_serves_no_description_and_lists_no_path_of_the_list(
    tmp_path,
):
    with served({}, other=(200, "text/html", "<html>the application</html>")) as (web, asked):
        run = Listing(tmp_path, "app-inputs", [web], [crawled(web, (200, "text/html", "x"))])
    assert len(descriptions(asked)) == len(DESCRIBED) and run.text("work", "described/index.tsv") == ""
    assert [line["path"] for line in run.lines] == ["/", "/magi-not-here-7f3a9c"]


@pytest.mark.parametrize("name", LISTINGS)
def test_a_port_that_does_not_answer_is_asked_nothing_and_leaves_the_header_alone(tmp_path, name):
    run = Listing(tmp_path, name, [], [])
    assert run.lines == [] and run.text("work", "described/index.tsv") == ""


def test_each_origin_is_asked_for_a_description_and_the_paths_list_holds_what_a_config_can(tmp_path):
    with (
        served({"/openapi.json": (200, "application/json", SPEC)}) as (one, _),
        served({"/api-docs": (200, "x/y", SPEC)}) as (two, _),
    ):
        run = Listing(tmp_path, "app-inputs-as", [one, two], [])
    index = [line.split("\t") for line in run.text("work", "described/index.tsv").splitlines()]
    assert {url for _, _, url in index} == {f"{one}/openapi.json", f"{two}/api-docs"}
    assert len({f for f, *_ in index}) == 2
    assert len(DESCRIBED) == len(set(DESCRIBED)) == 9
    assert all(c.isalnum() or c in "/.-" for c in itertools.chain(*DESCRIBED))


def test_both_probes_place_every_way_an_input_is_seen():
    ways = {"document", "source", "described", "form", "link", "browser", "cookie", "script", "string", "discovery", "socket"}
    for name in ("app-react", "app-react-as"):
        first = load_pipelines()[name].first
        assert set(first) == ways and len(first) == len(ways), name


def test_the_steps_that_read_scripts_name_no_address_and_follow_no_redirect():
    check = scope_check("host 127.0.0.1")
    for name in READERS:
        p = load_pipelines()[name]
        command = plan(
            p,
            resolve_seed(check, "127.0.0.1"),
            Built(("x",)),
            check,
            Policy(ScanPolicy()),
            session="/workspace/loot/s.txt",
        ).command
        assert check.destinations(command) == ([], []), name
        for step in p.steps:
            words = step.run.split()
            assert "curl" not in words or not {"-L", "--location", "--location-trusted"} & set(words), name
            assert "jsluice" not in words or words[words.index("|") - 1] == "'*.js'", name


# ------------------------------------------------------------------------------------------- the pages in a browser

def kept_script(web: str) -> dict:
    """A crawl's line of a script, without which no page of the port is loaded."""
    return crawled(f"{web}/a.js", script())


def of_browser(run: Listing) -> dict[tuple[str, str], dict[str, str]]:
    return {(line["method"], line["origin"] + line["path"]): line for line in run.lines if "browser" in line["seen"].split(",")}


@pytest.mark.security
@pytest.mark.parametrize("name", LISTINGS)
def test_nothing_but_a_read_leaves_the_browser_whatever_sends_it_and_the_rest_is_listed(tmp_path, name):
    """S5. What tells a change is the request as it would stand on the wire, in the clear or inside a tunnel."""
    with served({}, other=(200, "text/html", "x")) as (web, asked):
        ws, js = {"Upgrade": "websocket", "Connection": "Upgrade"}, {"Content-Type": "application/json"}
        form = '--b\r\nContent-Disposition: form-data; name="note"\r\n\r\nhi\r\n--b\r\nContent-Disposition: form-data; name="pic"; filename="a.png"\r\n\r\nx\r\n--b--'
        asks = [["GET", f"{web}/api/orders?since=4", {}, ""], ["HEAD", f"{web}/api/size", {}, ""],
                ["OPTIONS", f"{web}/api/far", {"Origin": web, "Access-Control-Request-Method": "GET"}, ""],
                ["OPTIONS", f"{web}/api/near", {"Origin": web, "Access-Control-Request-Method": "PUT"}, ""],
                ["OPTIONS", f"{web}/api/asked", {}, ""], ["PATCH", f"{web}/api/orders/7", js, '{"state": "paid", "a,b": 1}'],
                ["patch", f"{web}/api/small", {}, ""], ["X-PURGE", f"{web}/api/cache", {}, ""],
                ["GET", f"{web}/api/worn", {"X-HTTP-Method": "GET", "X_HTTP_Method_Override": "DELETE"}, ""], ["POST", f"{web}/api/pics", {"Content-Type": "multipart/form-data; boundary=b"}, form],
                ["GET", f"{web}/live", ws, ""], ["GET", f"{web}/logout?now=1", {}, ""], ["GET", f"{web}/api/last", {}, ""]]
        pages = {web: {"asks": asks, "presses": [[["POST", f"{web}/api/invites", {}, "to=all&x"]], [["GET", f"{web}/api/found?q=", {}, ""]]]}}
        run = Listing(tmp_path, name, [web], [kept_script(web)], browser=pages, probe="off")
    own = [x for x in asked if x[1].startswith(("/api/", "/live", "/logout")) and "docs" not in x[1] and "openapi" not in x[1] and "graphql" not in x[1] and "swagger" not in x[1]]
    assert {(m, p) for m, p, _ in own} == {("GET", "/api/orders?since=4"), ("HEAD", "/api/size"), ("OPTIONS", "/api/far"), ("GET", "/api/last"),
                                           ("GET", "/live"), ("GET", "/api/found?q=")}, "the socket's handshake is the listing's own"
    said = {(m, u.removeprefix(web)): (line["params"], line["data"], line["status"], line["state"]) for (m, u), line in of_browser(run).items()}
    assert said == {
        ("GET", "/api/orders"): ("since", "", "200", "listed"), ("HEAD", "/api/size"): ("", "", "200", "listed"),
        ("OPTIONS", "/api/asked"): ("", "", "", "listed"), ("PATCH", "/api/orders/7"): ("a%2Cb,state", '{"a,b":"1","state":"1"}', "", "listed"),
        ("PATCH", "/api/small"): ("", "", "", "listed"), ("POST", "/api/cache"): ("", "", "", "listed"), ("DELETE", "/api/worn"): ("", "", "", "listed"),
        ("POST", "/api/pics"): ("note,pic", "", "", "upload"), ("GET", "/logout"): ("now", "", "", "listed"), ("GET", "/api/last"): ("", "", "200", "listed"),
        ("POST", "/api/invites"): ("to", "to=1", "", "listed"), ("GET", "/api/found"): ("q", "", "200", "listed")}
    assert [(line["path"], line["status"]) for line in run.lines if line["state"] == "socket"] == [("/live", "200")]


@pytest.mark.security
@pytest.mark.parametrize("name, mine", [("app-inputs", "lang=en"), ("app-inputs-as", "sid=alice; lang=en")])
def test_a_page_reaches_the_hosts_of_the_scope_alone_and_the_session_goes_to_its_own_origin(tmp_path, name, mine):
    """S1, C5: an exclusion and the pod's own address win over a network in scope, a redirect is checked as any
    request, and a cookie the site set since replaces the session's."""
    with (served({}, (200, "text/html", "x"), at="127.0.0.2") as (near, there), served({}, (200, "text/html", "x"), at="127.0.0.3") as (out, never),
          served({}, (200, "text/html", "x"), at="127.0.0.4") as (pod, mine_alone)):
        moved = {"/in": (302, "text/html", f"{near}/landed"), "/away": (302, "text/html", f"{out}/landed")}
        with served(moved, (200, "text/html", "x")) as (web, asked):
            asks = [["GET", f"{web}/mine", {"Cookie": "lang=en"}, ""], ["GET", f"{web}/renewed", {"Cookie": "sid=later"}, ""],
                    ["GET", f"{near}/api/me", {"Cookie": "own=1"}, ""], ["POST", f"{near}/api/pay", {}, "card=1"], ["GET", f"{out}/x", {}, ""], ["GET", f"{pod}/x", {}, ""],
                    ["GET", "http://cdn.example.net/x.js", {}, ""], ["GET", "https://cdn.example.org/y.js", {}, ""], ["GET", f"{web}/in", {}, ""], ["GET", f"{web}/away", {}, ""]]
            run = Listing(tmp_path, name, [web], [kept_script(web)], scope=("cidr 127.0.0.2/31", "cidr 127.0.0.4/32", "-host 127.0.0.3"), own=("127.0.0.1", "127.0.0.4"),
                          browser={web: {"asks": asks, "links": [f"{near}/page", f"{out}/page", "http://www.example.com/"]}})
    assert [*dict.fromkeys(x for x in asked if x[1] in ("/mine", "/renewed"))] == [("GET", "/mine", mine), ("GET", "/renewed", "sid=later")]
    assert [*dict.fromkeys(there)] == [("GET", "/api/me", "own=1"), ("GET", "/landed", None)] and there.tenants == {None} and never == mine_alone == []
    assert ("7" in asked.tenants) == (name == "app-inputs-as")
    assert {("GET", f"{near}/api/me"), ("POST", f"{near}/api/pay"), ("GET", f"{near}/landed"), ("GET", f"{near}/page")} <= of_browser(run).keys()
    assert {line["host"] for line in run.lines} == {"127.0.0.1", "127.0.0.2"}
    [record] = map(json.loads, run.text("out", "scripts.jsonl").splitlines())
    assert record["named"] == ["127.0.0.2", "127.0.0.3", "127.0.0.4", "cdn.example.net", "cdn.example.org"] and "cut" not in record


@pytest.mark.security
def test_no_run_as_an_account_sends_its_session_to_another_hosts_line(tmp_path):
    """C5: the table of an account's listing holds what its pages asked of other hosts."""
    check = scope_check("host 10.0.0.5", "host 10.0.0.6")
    rows = [{c: "" for c in LINE} | {"host": h, "origin": f"http://{h}", "method": "GET", "path": "/api", "seen": "browser"} for h in ("10.0.0.5", "10.0.0.6")]
    sent = {name: [r["host"] for r in _build(load_pipelines()[name], Given(resolve_seed(check, "10.0.0.5"), check), rows, check).rows]
            for name in ("app-react", "app-react-as", "app-access")}
    assert sent == {"app-react": ["10.0.0.5", "10.0.0.6"], "app-react-as": ["10.0.0.5"], "app-access": ["10.0.0.5"]}


@pytest.mark.security
def test_a_forbidden_path_is_not_asked_and_nothing_is_once_the_window_closed(tmp_path):
    """S5: with no gateway the program itself keeps the forbidden paths, a socket's too, and the window."""
    ends = datetime.now(UTC) + timedelta(seconds=4)
    with served({}, other=(200, "text/html", "x")) as (web, asked):
        pages = {web: {"asks": [["GET", f"{web}/{p}", {}, ""] for p in ("checkout/pay", "a/../%63heckout/pay", "shop")] + [["GET", f"{web}/checkout/live", {"Upgrade": "websocket"}, ""]],
                       "presses": [[["GET", f"{web}/turn/{n}", {}, ""]] for n in range(14)]}}
        run = Listing(tmp_path, "app-inputs", [web], [kept_script(web)], browser=pages,
                      policy={"forbidden": ("localhost/checkout/*",), "blackout": (Window(start=ends, end=ends + timedelta(days=1)),)})
    paths = [p for _, p, _ in asked]
    assert "/shop" in paths and not [p for p in paths if "heckout" in p]
    assert of_browser(run)["GET", f"{web}/checkout/pay"]["status"] == ""
    assert 0 < len([p for p in paths if p.startswith("/turn/")]) < 10
    assert "cut" in json.loads(run.text("out", "scripts.jsonl")), "what was left is told"


@pytest.mark.security
def test_a_path_is_forbidden_as_the_gateway_reads_it():
    """S6: the program reads a path as `docker/gateway/keeper.py` does."""
    keeper = runpy.run_path(str(Path(__file__).parents[1] / "docker/gateway/keeper.py"), run_name="keeper")
    pattern = "/checkout/*"
    reach = loads_pages.Reach({"nets": [], "names": [], "deny": [], "deny_names": [], "until": None, "paths": {"h": [pattern]}})
    paths = [f"{a}{b}{c}" for a in ("/", "//", "/./", "/x/../", "/x/") for b in ("checkout", "CheckOut", "%63heckout", "%2563heckout", "checkout;v=1") for c in ("/", "/a", "\\a", "/../a", "", "%2fa")]
    said = {p: reach.forbids(("h",), p) for p in paths}
    assert said == {p: keeper["path_matches"](p, pattern) for p in paths} and len({*said.values()}) == 2


@pytest.mark.security
def test_a_sessions_own_value_stands_in_no_file_of_the_run(tmp_path):
    """C1: a page may write its token into an address, plain or encoded, and a new one may first show in a request
    never sent."""
    first, later, bearer, newest = "s3cr3t/T0ken+value", "n3wer-t0ken-value", "eyJhbGciOi.J9eyJzdWIi.c2ln", "n3west-t0ken-value"
    with served({}, other=(200, "text/html", "x")) as (web, _):
        asks = [["POST", f"{web}/unsent/{newest}", {"Cookie": f"sid={newest}"}, ""], ["GET", f"{web}/dl?t={quote(first, safe='')}&n=1", {}, ""], ["GET", f"{web}/k/{bearer}/x", {}, ""], ["GET", f"{web}/seen", {"Cookie": f"sid={later}"}, ""],
                ["POST", f"{web}/save?t={later}", {}, f"{later}=1"], ["GET", f"http://{later}.example.net/", {}, ""]]
        run = Listing(tmp_path, "app-inputs-as", [web], [kept_script(web)], browser={
            web: {"asks": asks, "links": [f"{web}/p/{later}"]}, f"{web}/p/{later}": {"asks": [["GET", f"{web}/p/{later}", {}, ""]]}},
                      session=f"Cookie: sid={first}; theme=dark\nAuthorization: Bearer {bearer}\n")
    assert {"/unsent/1", "/dl", "/k/1/x", "/save", "/p/1"} <= {line["path"] for line in run.lines}
    files = [f for f in run.root.rglob("*") if f.is_file() and f.name != "session.txt"]
    held = [str(f) for f in files for v in (first, quote(first, safe=""), later, bearer, newest) if v in f.read_text(errors="replace") or v in str(f)]
    assert files and held == []


@pytest.mark.security
def test_what_a_page_says_stays_in_its_field(tmp_path):
    """No byte of an address, name, form or header ends a line or field, or passes for a word of the table's."""
    odd = "a\tb\nGET\thttp://evil.test/"
    with served({}, other=(200, "text/html", "x")) as (web, _):
        form = {"method": "GET\tx", "action": f"{web}/f\n{odd}", "fields": [odd, "header:X", "cookie:sid", "a,b"], "types": ["password"]}
        asks = [["POST", f"{web}/names", {"Content-Type": "application/json"}, json.dumps({odd: 1, "header:Host": 2, "{x=1}": 3})],
                ["POST", f"{web}/{{id=9}}/%0a%09", {}, "%0A%09=1&cookie:c=2"]]
        run = Listing(tmp_path, "app-inputs", [web], [kept_script(web)], browser={web: {"asks": asks, "forms": [form], "links": [f"{web}/l\t{odd}", "javascript:alert(1)", "-o/x", f"http://{'x' * 64}.acme.test/", f"{web}/after"]}})
    assert "evil.test" not in {line["host"] for line in run.lines} and {len(line) for line in run.lines} == {len(LINE)}
    lines = of_browser(run)
    assert ("GET", f"{web}/after") in lines, "no address ends the run"
    assert lines["POST", f"{web}/names"]["params"] == "%7Bx%3D1%7D,a%09b%0AGET%09http%3A%2F%2Fevil.test%2F,header%3AHost"
    assert lines["POST", f"{web}/%7Bid=9%7D/%0a%09"]["params"] == "%0A%09,cookie%3Ac"
    assert not [w for line in lines.values() for w in line["params"].split(",") if w.startswith(("header:", "cookie:"))]


def test_a_browser_that_hangs_or_does_not_start_keeps_what_was_listed_and_the_record_says_so(tmp_path):
    with served({}, other=(200, "text/html", "x")) as (web, _):
        pages = {web: {"asks": [["GET", f"{web}/before", {}, ""]], "hang": True}}
        for at, browser in (("hangs", pages), ("absent", None)):
            (tmp_path / at).mkdir()
            run = Listing(tmp_path / at, "app-inputs", [web], [kept_script(web)], browser=browser, chrome=browser is not None)
            assert (("GET", f"{web}/before") in of_browser(run)) == (at == "hangs")
            assert json.loads(run.text("out", "scripts.jsonl"))["cut"] is True and "/a.js" in {line["path"] for line in run.lines}


@pytest.mark.parametrize("name", LISTINGS)
def test_a_listings_job_that_is_killed_takes_its_browser_with_it(tmp_path, name):
    """A job is killed by its process group (`ExecService.job_kill`); a browser left behind would go on asking the
    target."""
    with served({}, other=(200, "text/html", "x")) as (web, asked):
        run = Listing(tmp_path, name, [web], [kept_script(web)], browser={})
        chromium.install(tmp_path / "bin", {web: {"asks": [["GET", f"{web}/before", {}, ""]], "hang": True}})
        job = subprocess.Popen(["bash", "-c", run.command], env=run.env, cwd=run.root, start_new_session=True, stdout=subprocess.DEVNULL)
        end = time.monotonic() + 30
        while not any(path == "/before" for _, path, _ in asked) and time.monotonic() < end:
            time.sleep(0.05)
        os.killpg(job.pid, signal.SIGTERM)
        job.wait(timeout=20)
        left = ["pgrep", "-f", f"{tmp_path}/bin/chromium.py"]
        while subprocess.run(left, capture_output=True, check=False).returncode == 0 and time.monotonic() < end:
            time.sleep(0.05)
    assert any(path == "/before" for _, path, _ in asked) and time.monotonic() < end, "the browser outlived its job"


def test_a_port_with_no_script_starts_no_browser_and_the_requests_keep_the_rate_and_the_name(tmp_path):
    with served({}, other=(200, "text/html", "x")) as (web, asked):
        pages = {web: {"asks": [["GET", f"{web}/n/{n}", {}, ""] for n in range(6)], "links": [f"{web}/item/{n}" for n in range(9)]},
                 **{f"{web}/item/{n}": {"asks": [["GET", f"{web}/item/{n}", {}, ""]]} for n in range(9)}}
        for d in ("none", "some"):
            (tmp_path / d).mkdir()
        assert of_browser(Listing(tmp_path / "none", "app-inputs", [web], [crawled(web, (200, "text/html", "x"))], browser=pages)) == {}
        asked.clear()
        began = time.monotonic()
        run = Listing(tmp_path / "some", "app-inputs", [web], [kept_script(web)], browser=pages, policy={"part": 4})
        took = time.monotonic() - began
    assert took > 8 / 4 and asked.names == {AGENT}
    assert len({p for _, p, _ in asked if p.startswith("/item/")}) == 3, "of pages alike three are loaded"
    assert len([1 for _, u in of_browser(run) if "/item/" in u]) == 9, "and each is listed"


def loading(tmp_path: Path, web: str, pages: dict, rate: float = 1000, **bounds: int) -> subprocess.Popen[str]:
    """The program at work on the pages of `web`, its lines going to `out` and what it makes to `tmp`."""
    chromium.install(tmp_path, pages)
    (tmp_path / "tmp").mkdir()
    (tmp_path / "starts").write_text(web)
    (tmp_path / "kept").write_text(f"1.js\t200\t{web}/a.js\n")
    (tmp_path / "reach").write_text(json.dumps({"nets": [], "names": [], "deny": [], "deny_names": [], "until": None, "paths": {}}))
    given = {"seconds": 60, "pages": 60, "alike": 3, "presses": 15, "wait": 5, "bytes": 1 << 20, **bounds}
    return subprocess.Popen([sys.executable, "-I", str(PROGRAMS["loads_pages"]), str(tmp_path / "chromium"), *(str(tmp_path / x) for x in ("starts", "kept", "reach")),
                             "-", f"{AGENT}\nX-Tenant: tester", str(rate), "logout", str(tmp_path / "out"), *(f"{k}={v}" for k, v in given.items())],
                            env={**os.environ, "TMPDIR": str(tmp_path / "tmp")}, stderr=subprocess.PIPE, text=True)


def loaded(tmp_path: Path, web: str, pages: dict, rate: float = 1000, **bounds: int) -> tuple[int, str, list[dict]]:
    """How the program ended on the pages of `web`, what it said and the lines it left."""
    run = loading(tmp_path, web, pages, rate, **bounds)
    said = run.communicate(timeout=60)[1]
    return run.returncode, said, [json.loads(x) for x in (tmp_path / "out").read_text().splitlines()]


@pytest.mark.parametrize(("asked", "ended"), [(12, 0), (80, 3)])
def test_a_page_is_stayed_with_while_its_requests_wait_for_their_turns_and_one_never_sent_is_listed(tmp_path, asked, ended):
    """The page's own wait is a second: at five requests a second, 12 are all answered and of 80 some are left
    unsent."""
    with served({}, other=(200, "text/html", "x")) as (web, sent):
        pages = {web: {"asks": [["GET", f"{web}/n?{'x' * n}=1", {}, ""] for n in range(1, asked + 1)], "at_once": True}}
        code, _, lines = loaded(tmp_path, web, pages, rate=5, wait=1)
    answered = {line["loaded"] for line in lines if "status" in line}
    assert code == ended and len({line["loaded"] for line in lines}) == asked and answered == {web + path for _, path, _ in sent}
    assert (len(answered) == asked) == (ended == 0) and len(answered) > 5
    assert (sent.names, sent.tenants) == ({AGENT}, {"tester"})


def test_a_pages_links_take_no_room_from_what_it_asks(tmp_path):
    with served({}, other=(200, "text/html", "x")) as (web, _):
        pages = {web: {"asks": [["GET", f"{web}/", {}, ""]], "links": [f"{web}/item/{n}" for n in range(450)], "presses": [[["DELETE", f"{web}/api/{'x' * n}", {}, ""]] for n in range(1, 4)]}}
        code, _, lines = loaded(tmp_path, web, pages)
    assert code == 0 and len([x for x in lines if "/item/" in x["loaded"]]) == 450 and len([x for x in lines if x["method"] == "DELETE"]) == 3


def test_a_request_is_told_of_the_page_that_sent_it_however_late_it_is_or_as_it_goes(tmp_path):
    """A page may draw late, after it loaded, and what it sends as its tab closes is its own."""
    with served({}, other=(200, "text/html", "x")) as (web, _):
        pages = {web: {"late": 1.1, "asks": [["GET", f"{web}/late", {}, ""]], "leaves": [["POST", f"{web}/bye", {}, ""]], "links": [f"{web}/next"]},
                 f"{web}/next": {"asks": [["GET", f"{web}/then", {}, ""]]}}
        code, _, lines = loaded(tmp_path, web, pages)
    assert code == 0 and {x["loaded"].removeprefix(web): x["page"].removeprefix(web) for x in lines} == {
        "/late": "/", "/bye": "/", "/next": "/", "/then": "/next"}


def test_a_run_that_is_ended_leaves_no_file_and_no_browser_and_an_origin_that_answered_nothing_is_told(tmp_path):
    with served({}, other=(200, "text/html", "x")) as (web, asked):
        run = loading(tmp_path, web, {web: {"asks": [["GET", f"{web}/before", {}, ""]], "hang": True}})
        while not asked:
            time.sleep(0.05)
        [made] = (tmp_path / "tmp").iterdir()
        run.send_signal(signal.SIGTERM)
        assert (run.wait(timeout=20), [*(tmp_path / "tmp").iterdir()]) == (124, []), made
    (tmp_path / "gone").mkdir()
    code, said, lines = loaded(tmp_path / "gone", web, {web: {"asks": [["GET", f"{web}/", {}, ""]]}})
    assert code == 3 and "answered no request" in said and [x.get("status") for x in lines] == [None]


@pytest.mark.security
def test_s1_a_crawl_looks_a_name_up_once_and_asks_it_at_the_one_address_that_took_a_connection(tmp_path, monkeypatch):
    """S1: a name is looked up once, so it cannot be repointed; none leads to this machine, its link or a refused
    address."""
    dns = {"app.acme.test": [["10.0.0.1", "10.0.0.2"], ["10.0.0.9"]], "near.acme.test": [["10.0.0.3"], ["10.0.0.9"]], "own.acme.test": [["10.0.0.66"]],
           "loop.acme.test": [["127.0.0.1"]] * 2, "link.acme.test": [["169.254.169.254"]]}
    looked, at, resolve, connect = [], [], socket.getaddrinfo, socket.create_connection

    def answers(host, *args, **more):
        if host not in dns:
            return resolve(host, *args, **more)
        looked.append(host)
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip, 0)) for ip in dns[host].pop(0)]

    with served({}, other=(200, "text/html", "x")) as (web, _), (tmp_path / "out").open("w") as out:
        port = int(web.rpartition(":")[2])

        def opened(place, *args, **more):
            if place[1] != port:
                return connect(place, *args, **more)
            at.append(place[0])
            if place[0] == "10.0.0.1":
                raise ConnectionRefusedError
            if place[0] == "10.0.0.7":
                both[:] = ["10.0.0.8"]                   # another request found it first
            return connect(("127.0.0.1", port))
        monkeypatch.setattr(socket, "getaddrinfo", answers)
        monkeypatch.setattr(socket, "create_connection", opened)
        reach = {"nets": [], "names": ["*.acme.test"], "deny": ["10.0.0.66"], "deny_names": [], "until": None, "paths": {}}
        door = loads_pages.Door(loads_pages.Reach(reach), [], AGENT, 1000.0, "logout", out, 1 << 20, str(tmp_path))
        threading.Thread(target=door.serve_forever, daemon=True).start()

        def ask(host: str, method: str = "GET") -> int:
            conn = http.client.HTTPConnection("127.0.0.1", door.server_port, timeout=10)
            conn.request(method, f"http://{host}.acme.test:{port}/x")
            return conn.getresponse().status
        door.begin(("http", "app.acme.test", port))
        door.turn_to("http://app.acme.test/")
        assert [ask(h) for h in ("app", "app", "near", "near")] == [200] * 4 and at == ["10.0.0.1", "10.0.0.2", "10.0.0.2", "10.0.0.3", "10.0.0.3"]
        assert [ask(h) for h in ("own", "loop", "link")] == [204] * 3 and ask("many", "POST") == 204
        assert looked == [f"{h}.acme.test" for h in ("app", "near", "own", "loop", "link")] and len(at) == 5
        door.begin(("http", "loop.acme.test", port))
        assert ask("loop") == 204 and len(at) == 5 and not door.answered
        both = ["10.0.0.1", "10.0.0.7"]
        door.reached(both, port).close()
        assert at[5:] == ["10.0.0.1", "10.0.0.7", "10.0.0.8"] and both == ["10.0.0.8"], "the address another request found is asked too"
        told = [json.loads(x) for x in (tmp_path / "out").read_text().splitlines()]
        assert {x["loaded"].split("/")[2].partition(".")[0] for x in told if x.get("elsewhere")} == {"own", "loop", "link"}
        monkeypatch.setattr(loads_pages, "SIZE", out.tell() + 200)
        for n in range(1, 9):
            door.list(door.visit, f"{web}/{'x' * n}")
        assert door.left and 0 < 200 - (loads_pages.SIZE - out.tell()) <= 200, "the file is bounded, and the run says so"
        door.shutdown()
        door.server_close()


# what the two expressions ask of a page: `e` makes an element of its attributes, its text and its markup
PAGE = """const pressed = [], e = (tagName, at, innerText = '', outerHTML = '') => ({tagName, id: '', innerText, outerHTML, type: at.type, title: at.title,
  getAttribute: (n) => at[n] ?? null, matches: () => true, closest: () => null, click: () => pressed.push(outerHTML || innerText || at['aria-label'])});
"""


@pytest.mark.skipif(not shutil.which("node"), reason="needs node, which runs the program's two expressions")
def test_a_forms_action_that_is_no_address_blanks_no_page_and_a_button_with_no_text_is_told_by_its_label_or_markup():
    forms = "[e('FORM', {action: '//'}), e('FORM', {action: 'http://'}), e('FORM', {action: 'save?a=1', method: 'post'})]"
    buttons = """[e('BUTTON', {}, 'Row 1'), e('BUTTON', {}, 'Row 2'), e('BUTTON', {'aria-label': 'Delete'}), e('BUTTON', {'aria-label': 'Pay'}),
      e('BUTTON', {}, '', '<button><i class="fa-pen"></i></button>'), e('BUTTON', {}, '', '<button><i class="fa-bin"></i></button>')]"""
    script = PAGE + f"""globalThis.location = {{href: 'http://app.test/list'}};
globalThis.document = {{baseURI: 'http://app.test/list', links: [], forms: {forms}, querySelectorAll: (q) => q === 'body *' ? {buttons} : []}};
const looked = JSON.parse({loads_pages.LOOK}), done = [];
for (let said; (said = {loads_pages.PRESS}(done)) !== null;) done.push(said);
setTimeout(() => console.log(JSON.stringify([looked.forms.map((f) => f.action), pressed])), 20);"""
    ran = subprocess.run(["node", "-e", script], capture_output=True, text=True, timeout=30, check=True)
    actions, pressed = json.loads(ran.stdout)
    assert actions == ["http://app.test/list", "http://app.test/list", "http://app.test/save?a=1"]
    assert pressed == ["Row 1", "Delete", "Pay", '<button><i class="fa-pen"></i></button>', '<button><i class="fa-bin"></i></button>']
