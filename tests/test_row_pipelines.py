"""The tables the scans of a host's row leave (`content/pipelines`): a pipeline's steps run by bash and the real jq on
hand-made tool outputs, and the look for virtual hosts against a web server started on this machine."""

import contextlib
import http.server
import json
import os
import shutil
import socket
import ssl
import string
import subprocess
import sys
import threading
from collections.abc import Callable, Iterator
from pathlib import Path

import pytest
from fixtures.pipelines import host
from fixtures.scope import scope_check
from fixtures.worker import worker_ctx

from magi import yamlio
from magi.config import paths
from magi.engagement.models import ScanPolicy
from magi.exec.pipelines import (
    Built,
    NoInput,
    Pipeline,
    Policy,
    load_pipelines,
    plan,
    resolve_seed,
    run_input,
)
from magi.ingest import ingest
from magi.ingest import table as TB
from magi.state import rows as RW

pytestmark = pytest.mark.skipif(shutil.which("jq") is None, reason="no jq on this host")


def table_of(tmp_path, pipeline: str, table: str, found: dict[str, list[dict]]) -> list[str]:
    """The lines of `table` after the step of `pipeline` that writes it.
    `found` (file under `out/` or `work/`: its JSON lines) stands for what the earlier steps left."""
    out, work = tmp_path / "out", tmp_path / "work"
    out.mkdir()
    work.mkdir()
    for name, lines in found.items():
        (tmp_path / name).write_text("".join(json.dumps(line) + "\n" for line in lines))
    steps = yamlio.load((paths.content_dir() / "pipelines" / f"{pipeline}.yaml").read_text())["steps"]
    step = next(s["run"] for s in steps if f"{{out}}/{table}" in s["run"])
    command = string.Formatter().vformat(step, (), {"out": out, "work": work})
    subprocess.run(["bash", "-c", command], check=True)
    return (out / table).read_text().splitlines()


@pytest.mark.parametrize(
    ("pipeline", "table"), [("host-ports", "ports.tsv"), ("host-ports-all", "ports-all.tsv")]
)
def test_the_open_ports_naabu_names_are_listed(tmp_path, pipeline, table):
    found = [
        {"host": "app.acme.test", "ip": "10.0.0.5", "port": 22, "protocol": "tcp"},
        {"ip": "10.0.0.5", "port": 8080, "protocol": "tcp"},
    ]
    assert table_of(tmp_path, pipeline, table, {"out/ports.json": found}) == [
        "host\tport\tproto\tstate",
        "app.acme.test\t22\ttcp\topen",
        "10.0.0.5\t8080\ttcp\topen",
    ]


SHOWN = {"User-Agent": "One/1.0", "X-Bug-Bounty": "me, too"}          # what a run gives each request, else `site` answers none


class Ran:
    """The job of row pipeline `name`, run here with the programs `tools` first on PATH: its exit `code`,
    its table's `lines` by column (None: no table) and its output directory `out`."""

    def __init__(self, tmp_path: Path, name: str, built: Built, tools: dict[str, str], words: str = "",
                 out: tuple[str, ...] = ()) -> None:
        root, bins = tmp_path / "pod", tmp_path / "bin"
        root.mkdir()
        bins.mkdir()
        for tool, body in tools.items():
            (bins / tool).write_text(f"#!/bin/bash\n{body}\n")
            (bins / tool).chmod(0o755)
        (tmp_path / "words").write_text(words)
        check, p = scope_check("host 127.0.0.1", out=out), load_pipelines()[name]
        made = plan(p, resolve_seed(check, "127.0.0.1"), built, check, Policy(ScanPolicy(http_rps=1000, user_agent=SHOWN["User-Agent"], headers=[f"X-Bug-Bounty: {SHOWN['X-Bug-Bounty']}"])))
        for path, content in made.files.items():
            at = Path(path.replace("/workspace", str(root)))
            at.parent.mkdir(parents=True, exist_ok=True)
            at.write_text(content)
        command = made.command.replace("/workspace", str(root)).replace(
            "/opt/lists/seclists/Discovery/DNS/subdomains-top1million-5000.txt", str(tmp_path / "words"))
        ended = subprocess.run(["bash", "-c", command], check=False, env={**os.environ, "PATH": f"{bins}:{os.environ['PATH']}"},
                               capture_output=True, text=True, timeout=60)
        self.code, self.said, self.out = ended.returncode, ended.stderr, Path(made.out.replace("/workspace", str(root)))
        table = self.out / str(p.table)
        self.lines = None if not table.exists() else [
            dict(zip(rows[0], line, strict=True)) for rows in [[x.split("\t") for x in table.read_text().splitlines()]] for line in rows[1:]]

    def states(self) -> dict[str, str]:
        assert self.lines is not None, self.said
        return {line["name"]: line["state"] for line in self.lines if line["state"] != "baseline"}


# nmap's lines of a UDP scan with -d: a port that answered, one that did not and one that said it is closed
UDP = """<nmaprun><host><status state="up"/><address addr="127.0.0.1" addrtype="ipv4"/>
<ports><port protocol="udp" portid="53"><state state="closed" reason="port-unreach" reason_ttl="64"/><service name="domain"/></port>
<port protocol="udp" portid="161"><state state="open" reason="udp-response" reason_ttl="64"/><service name="snmp" product="net-snmp"/></port>
<port protocol="udp" portid="500"><state state="open|filtered" reason="no-response" reason_ttl="0"/><service name="isakmp"/></port>
</ports></host></nmaprun>"""
XML = """while [ "$1" != -oX ]; do shift; done; cat > $2 <<'X'\n{}\nX"""


def fronted(kind: str) -> str:
    return f"""while [ "$1" != -o ]; do shift; done; echo '{{"url":"http://127.0.0.1","cdn_name":"x","cdn_type":"{kind}"}}' > $2"""


def test_a_udp_port_that_did_not_answer_is_told_from_an_open_and_a_closed_one_and_is_no_port_of_the_map(tmp_path):
    ran = Ran(tmp_path, "host-udp", Built(("127.0.0.1",)), {"httpx": "exit 1", "nmap": XML.format(UDP)})
    assert (ran.code, ran.lines) == (0, [{"host": "127.0.0.1", "port": n, "proto": "udp", "state": state}
                                         for n, state in (("53", "closed"), ("161", "open"), ("500", "no answer"))])
    [seen] = ingest((ran.out / "udp.xml").read_text(), "nmap-xml")
    assert seen["ports"] == ["161/udp:snmp:net-snmp:"]
    assert TB.sniff((ran.out / "ports-udp.tsv").read_bytes())


@pytest.mark.parametrize("nmap", ["exit 1", XML.format("<nmaprun></nmaprun>")])
def test_a_udp_scan_that_asked_no_port_fails_and_leaves_no_table(tmp_path, nmap):
    """nmap ends with exit 0 on a name it cannot resolve: the step would close on nothing found."""
    ran = Ran(tmp_path, "host-udp", Built(("127.0.0.1",)), {"httpx": "exit 1", "nmap": nmap})
    assert ran.code != 0 and ran.lines is None


@pytest.mark.parametrize(("service", "asks"), [
    ('name="http" product="nginx"', True), ('name="ssh" ostype="Linux"', False), ('name="ftp" ostype="Unix"', True),
    ('name="http" extrainfo="(Ubuntu)"', False)])
@pytest.mark.parametrize("name", ["host-ports", "host-ports-all"])
def test_nmap_guesses_the_system_only_where_no_service_names_it_with_a_port_that_may_be_closed(tmp_path, name, service, asks):
    """A failed guess does not fail the port scan."""
    xml = f"<nmaprun><host><ports><port><service {service}/></port></ports></host></nmaprun>"
    ran = Ran(tmp_path, name, Built(("127.0.0.1",)), {
        "naabu": """while [ "$1" != -o ]; do shift; done; printf '{"ip":"127.0.0.1","port":%s}\n' 8080 80 > $2""",
        "nmap": f'case "$*" in *" -O "*|"-O "*) echo "$*" > {tmp_path}/guess; exit 1;; esac; {XML.format(xml)}'})
    assert ran.code == 0, ran.said
    assert ran.lines is not None and len(ran.lines) == 2
    assert (tmp_path / "guess").exists() == asks and (not asks or " -p 80,1-9 " in (tmp_path / "guess").read_text())


@pytest.mark.parametrize("name", ["host-udp", "app-vhosts"])
def test_a_host_behind_a_cdn_is_asked_nothing_and_the_table_says_so(tmp_path, name):
    ran = Ran(tmp_path, name, Built(("127.0.0.1:81",), names=("*.box.test", "box.test")),
              {"httpx": fronted("waf"), "nmap": f"touch {tmp_path}/asked"})
    assert ran.code == 0 and ran.lines is not None and [x["state"] for x in ran.lines] == ["not asked: behind a cdn"]
    assert not (tmp_path / "asked").exists()


# ------------------------------------------------------------------------------------------- the virtual hosts

Site = Callable[[str, int], tuple[int, str] | None]          # (the name asked for, how many were before it) -> status and page; None: no answer


@contextlib.contextmanager
def site(answer: Site, tls: Path | None = None, shaken: list[str] | None = None) -> Iterator[tuple[int, list[str]]]:
    """A web server on this host that answers as `answer` says; yields its port and the names asked for, in order.
    With the certificate `tls` it serves TLS and puts each handshake's name in `shaken`."""
    asked: list[str] = []

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            name = self.headers["Host"].partition(":")[0]
            asked.append(name)
            said = answer(name, len(asked) - 1) if all(self.headers[k] == v for k, v in SHOWN.items()) else None
            if said is None:
                self.close_connection = True
                return
            status, body = said
            self.send_response(status)
            if 300 <= status < 400:
                self.send_header("Location", body)
            self.send_header("Content-Length", str(len(body.encode())))
            self.end_headers()
            self.wfile.write(body.encode())

        def log_message(self, format: str, *args: object) -> None: ...

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    if tls is not None:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(tls)
        context.sni_callback = lambda _sock, name, _context: (shaken if shaken is not None else []).append(name)
        server.socket = context.wrap_socket(server.socket, server_side=True)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        yield server.server_port, asked
    finally:
        server.shutdown()
        server.server_close()


WORDS = "www\ndev\nmail\nadmin\nshop\n"
PAGE = "<html><title>{0}</title><a href='http://box.test/about'>about</a> <p>Welcome to {0}, host {1}.</p></html>"


def page(name: str) -> str:
    return PAGE.format(name, name.partition(".")[0])


# python3 for a program of the content, every name resolving to this host
RESOLVES = f"""shift; exec {sys.executable} -c 'import runpy, socket, sys
real = socket.getaddrinfo
socket.getaddrinfo = lambda host, *a, **k: real("127.0.0.1", *a, **k)
sys.argv = sys.argv[1:]
runpy.run_path(sys.argv[0], run_name="__main__")' "$@\""""


@pytest.mark.parametrize(("row", "finds"), [("www.box.test", ["dev.box.test"]), ("10.0.0.5", ["dev.box.test", "www.box.test"])])
def test_a_site_under_the_name_the_ports_runs_ask_by_is_known_and_one_under_any_other_hostname_is_a_find(tmp_path, row, finds):
    """The map holds both names of either row; the port's input listing and the look get the same address and port."""
    check = scope_check(f"host {row}")
    seed, store = resolve_seed(check, row), worker_ctx(tmp_path, "scout", row=row).store
    with site(lambda name, _: (200, "a site") if name in ("www.box.test", "dev.box.test") else (200, page(name))) as (port, _asked):
        host(store, row, f"{port}:http")
        store.apply({"kind": "map.upsert_host", "host": row, "hostnames": ["www.box.test", "dev.box.test"]})
        listed, built = (run_input(store, check, p, seed, row, f"{port}/tcp")
                         for p in (load_pipelines()["app-inputs"], vhosts()))
        ran = Ran(tmp_path, "app-vhosts", built, {"httpx": "exit 1", "python3": RESOLVES}, WORDS)
    assert listed.items == built.items == (f"{row}:{port}",)
    assert ran.states() == {**{f"{w}.box.test": "same" for w in WORDS.split()}, "box.test": "same",
                            "www.box.test": "known", **dict.fromkeys(finds, "differs")}, ran.said
    [seen] = ingest((ran.out / "vhosts.json").read_text(), "ffuf-json")
    assert sorted(f.partition("(Host: ")[2].partition(")")[0] for f in seen["facts"]) == finds


def looks(tmp_path: Path, port: int, words: str = WORDS, names: tuple[str, ...] = ("*.box.test", "box.test"),
          out: tuple[str, ...] = ()) -> Ran:
    return Ran(tmp_path, "app-vhosts", Built((f"127.0.0.1:{port}",), names=names), {"httpx": "exit 1"}, words, out)


def test_a_page_that_writes_the_asked_name_into_itself_is_the_same_for_every_name_but_the_one_with_a_site(tmp_path):
    """The page's length changes with each name, and it links the domain itself."""
    with site(lambda name, _: (200, "<h1>the developers' tracker</h1>") if name == "dev.box.test" else (200, page(name))) as (port, asked):
        ran = looks(tmp_path, port)
    assert ran.states() == {f"{w}.box.test": "differs" if w == "dev" else "same" for w in WORDS.split()} | {"box.test": "same"}
    assert ran.lines is not None and {(x["host"], x["port"]) for x in ran.lines} == {("127.0.0.1", str(port))}
    assert asked.count("dev.box.test") == 2, "a name that differs is asked again"
    [seen] = ingest((ran.out / "vhosts.json").read_text(), "ffuf-json")
    assert (seen["host"], seen.get("hostnames")) == ("127.0.0.1", []) and seen["facts"] == [
        f"http://127.0.0.1:{port}/ (Host: dev.box.test)=status 200, length 32|ffuf"]


@pytest.mark.parametrize("answer", [
    lambda name, n: (200, page(name) + f"<input value='{n:x}aF-{n}+/'> {n}.5 ms"),            # a token and a time of its own
    lambda name, n: (302, f"http://{name}/login"), lambda name, n: (404, "nothing here")])
def test_a_site_that_answers_every_name_alike_gives_an_empty_list_and_the_table_says_it(tmp_path, answer):
    with site(answer) as (port, _):
        ran = looks(tmp_path, port)
    assert ran.code == 0 and set(ran.states().values()) == {"same"} and len(ran.states()) == 6
    assert not (ran.out / "vhosts.json").exists()


def test_a_server_that_answers_no_unknown_name_shows_the_one_it_knows(tmp_path):
    with site(lambda name, _: (200, "in") if name == "box.test" or name == "shop.box.test" else None) as (port, _):
        ran = looks(tmp_path, port)
    assert {n for n, s in ran.states().items() if s == "differs"} == {"box.test", "shop.box.test"}
    assert ran.states()["www.box.test"] == "no answer"


def refuses_later(name: str, n: int) -> tuple[int, str]:
    return (403, "blocked") if n > 100 else (200, page(name))


@pytest.mark.parametrize(("answer", "most"), [
    (lambda name, _: (403, "blocked"), 5), (lambda name, _: (429, "slow down"), 5), (lambda name, _: None, 5),
    (refuses_later, 210), (lambda name, n: (200, f"{name} {'word ' * (n % 7)}") if "magi" not in name and "mnh" not in name else (200, "x"), 450)])
def test_a_port_whose_answers_tell_nothing_fails_the_run_after_few_requests_and_leaves_no_table(tmp_path, answer, most):
    """Refused from the start, unanswered, refused partway, or most names answered each its own way:
    the run fails rather than report that none was found."""
    with site(answer) as (port, asked):
        ran = looks(tmp_path, port, words="".join(f"w{n}\n" for n in range(400)))
    assert ran.code != 0 and ran.lines is None and not (ran.out / "vhosts.json").exists(), ran.said
    assert len(asked) <= most


def test_each_domain_is_read_against_its_own_answer_to_a_name_that_cannot_exist(tmp_path):
    """The second domain has a page of its own for every name, which makes none of them a site."""
    with site(lambda name, _: (200, "the tracker") if name == "dev.box.test" else (200, name.rpartition("box.")[2] * 3)) as (port, _):
        ran = looks(tmp_path, port, names=("*.box.test", "*.box.other", "box.test", "www.box.other"))
    assert [n for n, s in ran.states().items() if s == "differs"] == ["dev.box.test"] and ran.states()["www.box.other"] == "same"


def test_a_port_that_falls_silent_between_two_domains_fails_the_run_and_one_that_never_answers_an_unknown_name_does_not(tmp_path):
    for d, unknown in (("a", (200, "home")), ("b", None)):
        (tmp_path / d).mkdir()
        with site(lambda name, _, unknown=unknown: (200, "in") if name in ("box.test", "dev.box.test") else unknown if name.endswith(".test") else None) as (port, _):
            ran = looks(tmp_path / d, port, names=("*.box.test", "*.box.other", "box.test"))
        assert (ran.lines is None) == (d == "a"), ran.said


def test_a_port_that_takes_no_connection_fails_the_run(tmp_path):
    with socket.socket() as held:
        held.bind(("127.0.0.1", 0))
        ran = looks(tmp_path, held.getsockname()[1])
    assert ran.code != 0 and ran.lines is None


@pytest.mark.security
def test_s2_a_name_the_scope_excludes_is_never_asked_of_the_port_and_a_name_found_names_no_host(tmp_path):
    """S2: an excluded name is never sent as `Host` to an address in scope,
    and a redirect to another host is not followed."""
    with site(lambda name, _: (302, "http://10.9.9.9/") if name == "shop.box.test" else (200, "home")) as (port, asked):
        ran = looks(tmp_path, port, out=("host admin.box.test", "domain *.dev.box.test"), names=("*.box.test", "box.test", "a.dev.box.test"))
    assert not {"admin.box.test", "dev.box.test", "a.dev.box.test"} & {*asked}
    assert {n for n, s in ran.states().items() if s == "not asked: out of scope"} == {
        "admin.box.test", "dev.box.test", "a.dev.box.test"}
    assert ran.states()["shop.box.test"] == "differs"
    [seen] = ingest((ran.out / "vhosts.json").read_text(), "ffuf-json")
    assert seen["host"] == "127.0.0.1" and not seen.get("hostnames")


@pytest.mark.security
def test_s2_a_domain_the_scope_excludes_whole_is_asked_for_no_name_not_even_one_that_cannot_exist(tmp_path):
    with site(lambda name, _: (200, "home")) as (port, asked):
        ran = looks(tmp_path, port, out=("domain *.box.test",), names=("*.box.test", "box.test", "web.box.test"))
    assert ran.code == 0 and asked == [] and set(ran.states().values()) == {"not asked: out of scope"}


@pytest.mark.skipif(shutil.which("openssl") is None, reason="no openssl on this host")
def test_over_tls_the_name_is_in_the_handshake_too(tmp_path):
    pem = tmp_path / "both.pem"
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", str(pem), "-out", str(tmp_path / "c.pem"),
                    "-days", "2", "-subj", "/CN=box.test"], check=True, capture_output=True)
    pem.write_text(pem.read_text() + (tmp_path / "c.pem").read_text())
    shaken: list[str] = []
    with site(lambda name, _: (200, "tracker" if name == "dev.box.test" else "home"), tls=pem, shaken=shaken) as (port, asked):
        ran = looks(tmp_path, port)
    assert {*shaken} == {*asked} and ran.states()["dev.box.test"] == "differs" and ran.states()["www.box.test"] == "same"
    assert '"https://127.0.0.1:' in (ran.out / "vhosts.json").read_text()


NAMED: dict[str, dict] = {
    "a recorded name": {"hostnames": ["web.box.test"]},
    "a certificate's": {"facts": ["tls:443=issuer R11, subject-cn box.test, san www.box.test;*.box.test|nmap"]},
    "a scan's redirect": {"facts": ["redirect:80=http://box.test/|nmap"]},
    "a reply's redirect": {"facts": ["http://10.0.0.5/=status 302, redirect http://box.test/|httpx"]}}


@pytest.mark.parametrize("by", NAMED)
def test_the_names_asked_are_under_the_domain_the_map_gives_the_host(tmp_path, by):
    p, seed, check = vhosts(), resolve_seed(scope_check("host 10.0.0.5"), "10.0.0.5"), scope_check("host 10.0.0.5")
    store = worker_ctx(tmp_path, "scout", row="10.0.0.5").store
    host(store, "10.0.0.5", "80:http")
    store.apply({"kind": "map.upsert_host", "host": "10.0.0.5", **NAMED[by]})
    built = run_input(store, check, p, seed, "10.0.0.5", "80/tcp")
    assert built.items == ("10.0.0.5:80",) and built.names[:2] == ("*.box.test", "box.test")


@pytest.mark.parametrize("facts", [
    ["redirect:80=https://login.azurewebsites.net/|nmap"], ["redirect:80=http://10.0.0.9/|nmap"], [],
    ["redirect:80=http://box.test/|nmap", "http://10.0.0.5/=status 200, cdn cloudflare|httpx"]])
def test_a_host_with_no_domain_of_its_own_or_behind_a_cdn_is_given_no_names(tmp_path, facts):
    p, check = vhosts(), scope_check("host 10.0.0.5")
    seed, store = resolve_seed(check, "10.0.0.5"), worker_ctx(tmp_path, "scout", row="10.0.0.5").store
    host(store, "10.0.0.5", "80:http")
    store.apply({"kind": "map.upsert_host", "host": "10.0.0.5", "facts": facts})
    assert RW.hosts(store.map)
    built = run_input(store, check, p, seed, "10.0.0.5", "80/tcp")
    with pytest.raises(NoInput):
        plan(p, seed, built, check, Policy())


def vhosts() -> Pipeline:
    return load_pipelines()["app-vhosts"]
