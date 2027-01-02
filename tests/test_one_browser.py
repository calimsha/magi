"""The one browser an engagement's web requests carry the name of (`roe.scan.user_agent`, `engagement/browsers.py`):
what the pod's home and its shells hold, what a changed name does, and what a pipeline's lines give the tools that
read no file. The pod is this host's shell over a home of the test's; curl and wget are the host's own."""
import contextlib
import itertools
import shlex
import socket
import subprocess
import sys
import threading
import tomllib
from base64 import b64encode
from typing import Any

import pytest
import yaml
from fixtures.autoingest import Worker
from fixtures.engyaml import edit_doc, new_engagement
from fixtures.frozen import frozen_cfg
from fixtures.ledger_seed import seed, spawn
from fixtures.pipelines import SCOPE_IN, scope
from fixtures.pod import gui_over, local_pod, needs
from fixtures.worker import caller, context_of, mcp_over, tool_text

from magi.engagement import browsers
from magi.engagement.loader import EngagementError, load_engagement, sync_ledger
from magi.engagement.models import ScanPolicy
from magi.engagement.settings import SettingError, change_settings
from magi.exec.extract.walk import split_text
from magi.exec.gui import GuiError
from magi.exec.pipelines import Built, Policy, load_pipelines, plan, resolve_seed
from magi.mcp import tools_cve
from magi.state import EventStore
from magi.state import rows as RW

HOST = "10.0.0.5"
HEADERS = [r"""X-Bug-Bounty: me, "a" \\ $H {c} it's 5%""", "X-Tester: two"]
ODD = r"""Odd/1.0 ("two" 'one' `back` \n \\; a#b, c={d}: $HOME %s) é"""      # what each file's own syntax reads as more than text


class Session:
    """A handler's session of the engagement `slug` over a pod of its own, whose home is `home`: `run` a command."""

    def __init__(self, root, monkeypatch, slug: str) -> None:
        self.monkeypatch, self.home = monkeypatch, root / slug / "home"
        self.d = new_engagement(root / slug / "eng", slug, "lab", mode="ctf", scope=[{"kind": "host", "value": HOST}])
        self.store = EventStore(self.d)
        seed(self.store, HOST)
        spawn(self.store, HOST, worker_id="worker:w1")
        self.home.mkdir()
        self.pod = local_pod(monkeypatch, root / slug)
        ctx = context_of(self.d, "handler", store=self.store, scope_item=HOST)
        self.exec = self.pod.adopt(ctx.exec)
        self.call = caller(mcp_over(ctx))

    def run(self, command: str) -> str:
        self.monkeypatch.setenv("HOME", str(self.home))
        return tool_text(self.call("exec", command=command, cwd=self.pod.workspace))

    def typed(self, line: str) -> str:
        """What the display says of `line` typed on it, in a terminal of the workspace that runs what it is typed."""
        self.monkeypatch.setattr(self.exec, "pod_lock", lambda name: contextlib.nullcontext())
        (xdotool := self.pod.tmux_bin.parent / "xdotool").write_text(f"#!/bin/sh\ncd {self.pod.workspace} && exec sh\n")
        xdotool.chmod(0o700)
        try:
            return gui_over(self.exec).type(line)
        except GuiError as e:
            return str(e)

    def named(self, name: str) -> None:
        """The operator sets the browser's name, which the coordinator's next pass records."""
        with edit_doc(self.d) as doc:
            doc.setdefault("roe", {}).setdefault("scan", {})["user_agent"] = name
        sync_ledger(self.d, self.store, cfg=frozen_cfg())

    def held(self) -> set[str]:
        """The names the tools' files of the home give, each read as its tool's format is."""
        config = self.home / ".config"
        lines = [*yaml.safe_load((config / "httpx/config.yaml").read_text())["header"],
                 *yaml.safe_load((config / "nuclei/config.yaml").read_text())["header"],
                 *yaml.safe_load((config / "katana/config.yaml").read_text())["headers"],
                 *tomllib.loads((config / "ffuf/ffufrc").read_text())["http"]["headers"]]
        assert len(lines) == 4 and all(x.startswith("User-Agent: ") for x in lines)
        return {*(x.removeprefix("User-Agent: ") for x in lines),
                tomllib.loads((config / "feroxbuster/ferox-config.toml").read_text())["user_agent"],
                *(asked(self.home, *line) for line in (("curl", "-s"), ("wget", "-q", "-O", "-")))}


def asked(home, *line: str, of: str = "") -> Any:
    """The name the client `line` of this host asks a page under, with `home` as its home; or its header lines that begin with
    `of`."""
    got: list[str] = []
    with socket.create_server(("127.0.0.1", 0)) as server:
        def serve() -> None:
            c, _ = server.accept()
            with c, c.makefile("rb") as f:
                got.extend(x.decode() for x in iter(f.readline, b"\r\n"))
                c.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
        t = threading.Thread(target=serve, daemon=True)
        t.start()
        subprocess.run([*line, f"http://127.0.0.1:{server.getsockname()[1]}/"], check=True, capture_output=True, timeout=30,
                       env={"PATH": "/usr/bin:/bin", "HOME": str(home)})
        t.join(10)
    if of:
        return [x.strip() for x in got if x.lower().startswith(of)]
    (name,) = [x.split(":", 1)[1].strip() for x in got if x.lower().startswith("user-agent:")]
    return name


@pytest.mark.security
@needs("curl", "wget", "tmux")
def test_each_engagement_shows_one_browser_of_its_own_in_every_file_and_shell_of_its_pod(tmp_path, monkeypatch):
    """S4: the files are the harness's own writing, and each sets the name, the pod's own resolvers and nothing else."""
    shown = {}
    for slug in ("acme", "beta"):
        s = Session(tmp_path, monkeypatch, slug)
        said = s.run('printf "<%s>" "$UA"')
        (shown[slug],) = s.held()
        assert f"<{shown[slug]}>" in said
        assert sorted(str(p.relative_to(s.home)) for p in s.home.rglob("*") if p.is_file()) == sorted(
            browsers.home_files(shown[slug]))
        header, config, own = f"User-Agent: {shown[slug]}", s.home / ".config", browsers.RESOLVERS_FILE
        still = {"disable-update-check": True}          # not nuclei, whose `-ut` then updates nothing (`mcp/datarefresh.py`)
        assert [yaml.safe_load((config / f"{tool}/config.yaml").read_text())
                for tool in ("httpx", "nuclei", "katana", "tlsx", "dnsx", "naabu")] == [
            {"header": [header], "resolvers": [own], **still}, {"header": [header], "resolvers": own},
            {"headers": [header], "resolvers": [own], **still}, {"resolvers": [own], **still}, {"resolver": own, **still}, {"r": own, **still}]
        assert [tomllib.loads((config / file).read_text()) for file in ("ffuf/ffufrc", "feroxbuster/ferox-config.toml")] == [
            {"http": {"headers": [header]}}, {"user_agent": shown[slug]}]
        assert [(s.home / file).read_text() for file in (".curlrc", ".wgetrc")] == [
            f'user-agent = "{shown[slug]}"\n', f"user_agent = {shown[slug]}\n"]
    assert shown["acme"] != shown["beta"] and {*shown.values()} <= {b.sends for b in browsers._TABLE.read().values()}


@pytest.mark.security
@needs("tmux")
@pytest.mark.parametrize("kind", ["exec", "job_start", "session_open", "session_send", "display"])
def test_s7_a_command_a_job_and_a_session_each_start_with_the_nameservers_the_pod_has_then(tmp_path, monkeypatch, kind):
    """S7: the file the tools' settings name is never empty nor missing, and nothing starts where it cannot be written."""
    s = Session(tmp_path, monkeypatch, "acme")
    monkeypatch.setenv("HOME", str(s.home))
    conf, held = s.pod.etc / "resolv.conf", s.pod.etc / browsers.RESOLVERS_FILE.rpartition("/")[2]
    s.call("session_open", name="t", cwd=s.pod.workspace)

    def start(n: int) -> str:
        if kind == "display":
            return s.typed(f"touch ran{n}")
        given = {"exec": {"command": f"touch ran{n}", "cwd": s.pod.workspace}, "session_open": {"name": f"s{n}", "cwd": s.pod.workspace},
                 "session_send": {"name": "t", "text": f"touch ran{n}"}}
        return tool_text(s.call(kind, **given["exec" if kind == "job_start" else kind]))
    for n, (text, nameservers) in enumerate((
            ("search corp.example\nnameserver 10.53.0.1\nnameserver\tfd00::53\n", "10.53.0.1\nfd00::53\n"),
            ("#nameserver 1.1.1.1\nnameserver 10.8.0.1 # the VPN's\n", "10.8.0.1\n"), ("nameserver\noptions ndots:1\n", "127.0.0.1\n"),
            ("", "127.0.0.1\n"), (None, "127.0.0.1\n"))):
        conf.unlink()
        if text is not None:
            conf.write_text(text)
        start(n)
        assert held.read_text() == nameservers
        assert {p.name for p in s.pod.etc.iterdir()} <= {conf.name, held.name}
        conf.touch()
    s.pod.etc.chmod(0o555)
    try:
        said = start(9)
    finally:
        s.pod.etc.chmod(0o755)
    assert "Permission denied" in said and not s.pod.has_session("s9")
    assert "ran9" not in s.pod.tmux("capture-pane", "-p", "-t", "=magi-t:").stdout and not (s.home.parent / "workspace/ran9").exists()


@needs("curl", "wget", "tmux")
def test_a_changed_name_reaches_the_files_and_the_shell_before_a_running_sessions_next_command(tmp_path, monkeypatch):
    """The name set holds each character one of the files' formats reads as more than text."""
    s = Session(tmp_path, monkeypatch, "acme")
    s.run("true")
    before = s.held()
    s.named(ODD)
    assert s.held() == before
    assert f"<{ODD}>" in s.run('printf "<%s>" "$UA"')
    assert s.held() == {ODD}


@pytest.mark.security
@needs("curl", "wget", "tmux")
def test_the_headers_that_identify_the_tester_go_where_the_name_goes(tmp_path, monkeypatch):
    """S4: into each file that gives the name, whole and beside it, before a running session's next command, and out again."""
    s, config = Session(tmp_path, monkeypatch, "acme"), tmp_path / "acme/home/.config"
    s.run("true")
    before = {str(p): p.read_text() for p in s.home.rglob("*") if p.is_file()}
    change_settings(s.d, s.store, {"roe.scan.headers": HEADERS}, cfg=frozen_cfg())
    s.run("true")
    name = browsers.pick("acme")
    sent = [f"User-Agent: {name}", *HEADERS]
    assert [yaml.safe_load((config / f"{tool}/config.yaml").read_text())[key] for tool, key in (
        ("httpx", "header"), ("nuclei", "header"), ("katana", "headers"))] == [sent] * 3
    assert tomllib.loads((config / "ffuf/ffufrc").read_text()) == {"http": {"headers": sent}}
    assert tomllib.loads((config / "feroxbuster/ferox-config.toml").read_text()) == {
        "user_agent": name, "headers": dict(h.split(": ", 1) for h in HEADERS)}
    for line in (("curl", "-s"), ("wget", "-q", "-O", "-")):
        assert asked(s.home, *line, of="x-") == HEADERS and asked(s.home, *line) == name
    change_settings(s.d, s.store, reset=["roe.scan.headers"], cfg=frozen_cfg())
    s.run("true")
    assert {str(p): p.read_text() for p in s.home.rglob("*") if p.is_file()} == before


@needs("tmux")
def test_a_terminal_has_the_name_and_a_line_typed_there_finds_the_files_changed(tmp_path, monkeypatch):
    s = Session(tmp_path, monkeypatch, "acme")
    monkeypatch.setenv("HOME", str(s.home))
    s.named(ODD)
    s.call("session_open", name="t", cwd=s.pod.workspace)
    s.named("Later/2.0")
    s.call("session_send", name="t", text='printf "%s\\n" "$UA" > ua.txt; cat ~/.wgetrc >> ua.txt')
    said = tool_text(s.call("exec", command="for i in $(seq 50); do grep -q user_agent ua.txt && break; sleep 0.1; done; cat ua.txt",
                            cwd=s.pod.workspace))
    assert f"{ODD}\nuser_agent = Later/2.0\n" in said


@needs("curl")
@pytest.mark.parametrize("script, args", [(tools_cve._FETCH, ["9", "9"]), (tools_cve._DOWNLOAD, ["9"])], ids=["page", "file"])
def test_a_fetch_of_the_harness_that_skips_curls_file_names_the_browser(tmp_path, script, args):
    """`advisory_fetch` and `poc_fetch` give curl no file a worker may have written (`-q`)."""
    (tmp_path / "bin").mkdir()
    (tmp_path / "bin/curl").write_text(f"#!/bin/sh\nprintf '%s\\n' \"$@\" > {tmp_path}/argv\n")
    (tmp_path / "bin/curl").chmod(0o755)
    where = [str(tmp_path / "loot"), "f"] if script is tools_cve._DOWNLOAD else []
    subprocess.run(["sh", "-c", script, "sh", *where, "https://nvd.nist.gov/x", *args, ODD], capture_output=True, check=False,
                   env={"PATH": f"{tmp_path}/bin:/usr/bin:/bin"}, cwd=tmp_path, timeout=30)
    argv = (tmp_path / "argv").read_text().splitlines()
    assert argv[0] == "-q" and argv[argv.index("-A") + 1] == ODD and argv[-1] == "https://nvd.nist.gov/x"


@needs("tmux")
def test_a_command_does_not_start_while_the_pods_home_cannot_hold_the_name(tmp_path, monkeypatch):
    s = Session(tmp_path, monkeypatch, "acme")
    s.home.rmdir()
    s.home.write_text("no directory")
    assert "roe.scan.user_agent" in s.run("touch ran.txt")
    assert not (s.home.parent / "workspace/ran.txt").exists() and not list(s.pod.jobs.glob("*.sh"))


@pytest.mark.parametrize("name", ["Two\nlines", "Two\r\nX-Other: 1", "a\tb", " ", "\x1b[0m"])
def test_a_name_that_is_not_one_line_of_printable_characters_is_refused_and_changes_nothing(tmp_path, name):
    d = new_engagement(tmp_path / "e", "acme", "lab")
    with EventStore(d) as store:
        with pytest.raises(SettingError, match="user_agent"):
            change_settings(d, store, {"roe.scan.user_agent": name}, cfg=frozen_cfg())
        assert load_engagement(d).roe.scan.user_agent is None
    with edit_doc(d) as doc:
        doc.setdefault("roe", {})["scan"] = {"user_agent": name}
    with pytest.raises(EngagementError, match="printable"):
        load_engagement(d)


def test_an_engagement_keeps_its_browser_as_the_list_moves_to_a_newer_release(tmp_path, monkeypatch):
    def showing(text: str) -> dict[str, str]:
        (tmp_path / browsers.FILE).write_text(text)
        rows = browsers.load(tmp_path)
        monkeypatch.setattr(browsers._TABLE, "read", lambda: rows)
        by_name = {b.sends: b.id for b in rows.values()}
        return {slug: by_name[browsers.pick(slug)] for slug in (f"client-{n}" for n in range(60))}
    shipped = (browsers.tables.content_dir() / browsers.FILE).read_text()
    first = showing(shipped)
    assert len({*first.values()}) == len(yaml.safe_load(shipped)) >= 5
    assert showing(shipped.replace("162.0", "163.0").replace("159.0.0.0", "160.0.0.0")) == first


# ------------------------------------------------------------------------------------------------- the pipelines

def rendered(name: str, *, account: str = ""):
    """The plan of pipeline `name` on one input, run as `account` where it takes one: a comparison's own request."""
    p = load_pipelines()[name]
    where = scope(*SCOPE_IN, f"host {HOST}")
    entry = "10.0.0.0/24" if p.range == "internal" else HOST if p.stage == "row" else "*.acme.test"
    row = {c: "" for c in ("host", "origin", "method", "path", "query", "data", "params", "status", "length", "seen")}
    built = Built((f"http://{HOST}:80",), rows=({**row, "origin": f"http://{HOST}:80", "method": "GET", "path": "/", "params": "q",
                                                  "status": "200", "seen": "link", "ask": "own", "by": account, "place": "/"},),
                  accounts=(account,) if p.compares else ())
    policy = Policy(ScanPolicy(user_agent=ODD, headers=HEADERS, probe="all", brute_force="permutations", default_credentials="gated"),
                    tags=("exposure", "default-login"))
    return plan(p, resolve_seed(where, entry), built, where, policy, orgs=("acme",), session=RW.pod_path(account) if account else None)


def test_a_line_whose_tool_reads_no_file_gives_the_name_itself_and_the_headers_beside_it():
    """`curl -q` reads no file, nmap's scripts have none, and an `-H` of httpx, nuclei or katana takes the place of the
    file's whole list. nuclei's own-name scan alone leaves the name out; nmap's scripts take no header."""
    named = {"curl": 0, "nmap": 0, "katana": 0, "python3": 0, "nuclei": 0}
    for name, p in load_pipelines().items():
        run = rendered(name, account="loot/alice.txt" if p.session else "")
        for step in run.steps:
            for c in split_text(step).commands:
                argv = c.argv[c.word + 1:]
                after = [b for a, b in itertools.pairwise(argv) if a in ("-H", "-A", "--script-args")]
                if c.name == "curl":
                    assert argv[0] == "-q", name
                    if any(a.endswith("/requests.curl") for a in argv):
                        (text,) = [t for path, t in run.files.items() if path.endswith("/requests.curl")]
                        assert text.count(f"user-agent = {browsers.quoted(ODD)}\n") == text.count("url = ") > 0, name
                        assert all(text.count(f"header = {browsers.quoted(h)}\n") == text.count("url = ") for h in HEADERS), name
                    else:                                    # the headers are the target's alone
                        assert after[:3] == ([ODD] if p.contacts == "third-party" else [ODD, *HEADERS]), name
                elif c.name == "nmap":                       # a ping sweep runs no script
                    assert after == ([] if "-sn" in argv else [f"http.useragent={browsers.quoted(ODD)}"]), name
                elif c.name == "katana" and after:
                    assert after == [f"User-Agent:{ODD}", *HEADERS, "/workspace/loot/alice.txt"], name
                elif c.name == "set" and after:                                    # what the `nuclei` line behind it is given
                    assert after == ["Accept-Language:en", *HEADERS], name
                    named["nuclei"] += 1
                    continue
                elif c.name in ("httpx", "nuclei") and after:
                    raise AssertionError((name, c.name, after))
                elif c.name == "python3" and p.contacts == "third-party" and any(ODD in a for a in argv):
                    assert ODD in argv and not any(h in step for h in HEADERS), name       # a third party is told no header
                elif c.name == "python3" and any(ODD in a for a in argv):
                    assert "\n".join((ODD, *HEADERS)) in argv, name
                else:
                    continue
                named[c.name] += 1
    assert all(named.values())


OWN = """id: {id}
info: {{name: {id}, author: x, severity: info, tags: "{tags}"}}
http:
  - raw:
      - |
        GET /{id} HTTP/1.1
        Host: {{{{Hostname}}}}{login}
        {header}
"""
# nuclei by its `-t`, a directory or a list of paths under the pod's templates: what each scan sends, and whether it drops
# the file's header
NUCLEI = """import sys
from pathlib import Path
own, sent, args = Path(sys.argv[1]), Path(sys.argv[2]), sys.argv[3:]
def given(flag):
    return [v for f, v in zip(args, args[1:]) if f == flag]
def picked(tag):
    return [f for f in sorted(own.rglob("*.yaml")) if tag in f.read_text()]
if args[0] == "-tgl":
    sys.exit(print("nginx (2)"))
if args[0] == "-tl" and not given("-t"):
    sys.exit(print(f"\\nListing available  nuclei templates for {own}", *(f.relative_to(own) for f in picked("default-login")), sep="\\n"))
if args[0] == "-l":
    at = Path(given("-t")[0])
    for f in sorted(at.rglob("*.yaml")) if at.is_dir() else [own / x for x in at.read_text().splitlines()]:
        with sent.open("a") as out:
            print(f.stem.partition("-")[0], *given("-H"), file=out)
"""


@pytest.mark.parametrize("name, own", [("ext-detect", True), ("ext-detect", False), ("ext-default-login", True), ("ext-default-login", False)])
def test_a_template_that_sends_a_name_of_its_own_is_scanned_once_without_the_browsers(tmp_path, monkeypatch, name, own):
    """The files' header takes the place of a template's own, so such a template goes in a scan that drops it; one that only
    looks for the word in a reply does not, and a pod that holds none of the first gets one scan."""
    w = Worker(tmp_path / "w", monkeypatch, role="scout", scope=("domain *.acme.test",))
    tree, tries = w.home / "nuclei-templates/http/default-logins/x", name == "ext-default-login"
    tree.mkdir(parents=True)
    headers = {"plain": "Accept: a/b", "looks": 'X-Seen: "User-Agent: curl"', **({"named": "User-Agent: Nacos-Server"} if own else {})}
    for t, header in headers.items():
        (tree / f"{t}-default-login.yaml").write_text(OWN.format(id=t, header=header, tags="exposure,nginx,default-login",
                                                                 login=f"\n        Authorization: Basic {b64encode(f'{t}:b'.encode()).decode()}" if tries else ""))
    sent = w.home / "sent.txt"
    w.tool("nuclei", f"exec {shlex.quote(sys.executable)} {w.fixture('nuclei.py', NUCLEI)} {w.home / 'nuclei-templates'} {sent} \"$@\"\n")
    p, where = load_pipelines()[name], scope()
    built = Built(("https://www.acme.test",), fingerprints=(("https://www.acme.test", "http", (*headers,) if tries else ("nginx",)),),
                  services={"https://www.acme.test": ("www.acme.test:443",)})
    run = plan(p, resolve_seed(where, "*.acme.test"), built, where,
               Policy(ScanPolicy(default_credentials="gated"), tags=("exposure", "default-login")))
    for path, text in run.files.items():
        at = w.ws / path.removeprefix("/workspace/")
        at.parent.mkdir(parents=True, exist_ok=True)
        at.write_text(text.replace("/workspace/", f"{w.ws}/"))
    ex = w.ctx.exec
    ended = ex.job_wait(ex.job_start(run.command.replace("/workspace/", f"{w.ws}/"), cwd=str(w.ws)), 30)
    assert (ended.status, ended.exit_code) == ("done", 0), ended.text()
    assert sorted(sent.read_text().splitlines()) == sorted(["plain", "looks", *(["named Accept-Language:en"] if own else [])])
    assert not list(w.ws.glob("pipelines/*/named"))
