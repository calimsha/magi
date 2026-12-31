"""What a worker may type under `roe.depth: recon` (`mcp/reconguard.py`, `docs/security.md` S3): a line that contacts
nothing or only looks runs, and any other that reaches a target, or may, is refused with the setting named and no gate,
in a command, a job, a pane or a script. Under `testing` it runs."""

import pytest
from fixtures.engyaml import engagement_model
from fixtures.pipelines import JobPod, inventory, scout
from fixtures.pod import DirPod
from fixtures.profiles import sides
from fixtures.scope import scope_check
from fixtures.scope_verdicts import CFG
from fixtures.worker import (
    caller,
    content_of,
    context_of,
    mcp_over,
    refused_text,
    scaffolded,
    scope_ctx,
    tool_text,
)

from magi.engagement.loader import EngagementError
from magi.exec.scope import ScopeCheck
from magi.exec.service import ExecResult
from magi.mcp import worker as W

pytestmark = pytest.mark.security

# lines that contact nothing, though they name programs and hosts
READS = (
    "python3 -c 'd=open(\"r.json\").read(); print(\"10.0.0.1\" in d)'",
    "python3 - <<'X'\nfor h in ['10.0.0.1', 'https://10.0.0.1/a']:\n    print(h, open('r.json').read().count(h))\nX",
    "python3 count.py recon/10.0.0.1.html",
    "echo 10.0.0.1 | python3 count.py",
    "awk -F'\\t' '$1==\"10.0.0.1\"{print $2}' hosts.tsv",
    "grep -h 10.0.0.1 recon/web.json | sort -u",
    "jq -r '.[]|select(.host==\"10.0.0.1\")' recon/web.json",
    "H=(10.0.0.1 10.0.0.1); for h in \"${H[@]}\"; do grep -c \"$h\" recon/web.json; done",
    "case $1 in 10.0.0.1) echo a;; esac",
    "mkdir -p recon/10.0.0.1 && cp a recon/10.0.0.1/ && tar czf a.tgz recon/10.0.0.1",
    "openssl x509 -in evidence/a.pem -noout -text",
    "nuclei -version; nmap -V; curl --version",
    "jsluice urls recon/app.js",
    # a program no row names
    "summarise recon/web.json",
    "for f in recon/*.json; do summarise \"$f\"; done",
    "ls recon/*.js | xargs -n1 js-beautify",
    "summarise '{print $2}' hosts.tsv",
    # an interpreter whose program is read, whatever it is given, and one whose program is not that is given no host
    "for f in $(ls recon); do python3 count.py recon/$f; done",
    "F=recon/web.json; python3 count.py \"$F\"",
    "while read h; do python3 count.py \"$h\"; done < files.txt",
    "while read h; do python3 - \"$h\" < count.py; done < files.txt",
    "cat r.json | python3 -c 'import json, sys; print(len(json.load(sys.stdin)))'",
    "cat r.json | python3 -m json.tool",
    "for f in recon/*.json; do python3 -m json.tool \"$f\"; done",
    "cat r.json | python3 count.py /dev/stdin",
    "awk '{print $2 > \"names.txt\"}' hosts.tsv",
    # a list of what is no target
    "nmap --script-help x",
    # the pod's own address
    "curl -s -d a=1 'http://127.0.0.1:8080/?f=../x'",
    "U=http://127.0.0.1:8080/; curl -s \"$U\"",
    "katana -u http://127.0.0.1:8080/a.txt",
    "whatweb 127.0.0.1/a localhost:8080/a",
)
# lines that only look at a target, by the row of their tool (`specs.Look`)
LOOKS = (
    "nmap -sV -p 22 10.0.0.1",
    "nmap -Pn -p 443 10.0.0.1",
    "nmap -Pn -sV -p 22,3389 --script ssh2-enum-algos,rdp-ntlm-info 10.0.0.1",
    "nmap -Pn -p 445 --script=smb2-security-mode 10.0.0.1",
    "nmap -Pn -n -sS -sV --open -T4 --max-retries 2 --host-timeout 5m -p- -oA recon/all 10.0.0.1",
    "sudo nmap -sU -sV --version-intensity 3 -p U:53,161 --reason -oX recon/u.xml 10.0.0.1 | tail -n 20",
    "timeout 60 nmap -sTV -p22,80-90 -PS443 --max-rate 50 10.0.0.1/32",
    "P=22,80; for h in 10.0.0.1; do nmap -sV -p \"$P\" $h; done",
    "nmap -p ssh,https 10.0.0.1",
    "tlsx -u 10.0.0.1:8443 -san -cn -silent",
    "tlsx -host 10.0.0.1 -p 443,8443 -so -tv -timeout 5 -json -o recon/tls.json",
    "openssl s_client -connect 10.0.0.1:443 </dev/null",
    "H=10.0.0.1; openssl s_client -connect $H:443 -servername a.test -showcerts </dev/null 2>/dev/null | openssl x509 -noout -text",
    "timeout 9 openssl s_client -starttls smtp -connect 10.0.0.1:25 -crlf < /dev/null > recon/smtp.txt 2>&1",
    "openssl s_client -connect 10.0.0.1:443</dev/null",
    "whois 10.0.0.1",
    "whois -h 10.0.0.1 10.0.0.1",
    "whois -B -- 10.0.0.1",
    "ldapsearch -x -H ldap://10.0.0.1:50389 -s base -b ''",
    "ldapsearch -x -LLL -H ldaps://10.0.0.1 -b dc=acme,dc=test -s base",
    "B='dc=Acme Corp,dc=test'; ldapsearch -x -H ldap://10.0.0.1 -s base -b \"$B\"",
    "ldapsearch -xLLL -H ldap://10.0.0.1/ -b dc=acme,dc=test -s sub -z 50 -l 20 '(objectClass=person)' cn mail > recon/people.ldif",
)
# lines that reach a target otherwise, or may
REACHES = (
    "curl -skI https://10.0.0.1/a",
    "timeout 5 curl -s https://10.0.0.1/ | grep -c title",
    "dig -x 10.0.0.1",
    "ping -c1 10.0.0.1",
    "nc -z -w5 10.0.0.1 443",
    "smbmap -H 10.0.0.1",
    # a tool that looks, given more than its row lists
    "nmap -sV 10.0.0.1",
    "nmap -sC -p 443 10.0.0.1",
    "nmap -A -p 443 10.0.0.1",
    "nmap -O -p 443 10.0.0.1",
    "nmap -p 443 --script vuln 10.0.0.1",
    "nmap -p 22 --script banner,ssh-auth-methods 10.0.0.1",
    "nmap -p 22 --script safe 10.0.0.1",
    "nmap -p 22 --script 'banner or vuln' 10.0.0.1",
    "nmap -p 22 --script ./banner.nse 10.0.0.1",
    "nmap -script=vuln -p 443 10.0.0.1",
    "nmap -p 443 -D 10.0.0.9 10.0.0.1",
    "nmap -f -p 443 10.0.0.1",
    "nmap -S 10.0.0.9 -p 443 10.0.0.1",
    "nmap -p 443 --data-string x 10.0.0.1",
    "nmap -p 443 --proxies http://127.0.0.1:8080 10.0.0.1",
    "proxychains4 nmap -sT -p 443 10.0.0.1",
    "nmap -p 443 -iL hosts.txt",
    "nmap -p 443 10.0.0.1/24 --min-rate 5000",
    "nmap -p 443 $OPTS 10.0.0.1",
    "O='-p 443 --script vuln'; nmap $O 10.0.0.1",
    "O=--script=vuln; nmap -p 443 $O 10.0.0.1",
    "S=C; nmap -p 443 -s$S 10.0.0.1",
    "for h in $(cat hosts.txt); do nmap -p 443 \"$h\"; done",
    "tlsx -u 10.0.0.1 -config x.yaml",
    "tlsx -u 10.0.0.1 -ob ./openssl",
    "tlsx -u 10.0.0.1 -proxy socks5://127.0.0.1:9050",
    "tlsx -u 10.0.0.1 -cipher-enum",
    "tlsx -u 10.0.0.1 -dashboard",
    "tlsx -l hosts.txt",
    "cat hosts.txt | tlsx -san",
    "openssl s_client -connect 10.0.0.1:443",
    "echo | openssl s_client -connect 10.0.0.1:443",
    "openssl s_client -connect 10.0.0.1:443 <<< 'GET / HTTP/1.0'",
    "openssl s_client -starttls smtp -connect 10.0.0.1:25 <<'X'\nEHLO a\nX",
    "openssl s_client -connect 10.0.0.1:443 < req.txt",
    "openssl s_client -connect 10.0.0.1:443 <<< /dev/null",
    "openssl s_client -connect 10.0.0.1:443 2</dev/null",
    "nmap -proxies http://127.0.0.1:8080 -sT 10.0.0.1",
    "openssl s_client -connect 10.0.0.1:443 -cert c.pem -key k.pem </dev/null",
    "openssl s_client -connect 10.0.0.1:443 -early_data req.txt </dev/null",
    "openssl s_client -connect 10.0.0.1:443 -proxy 127.0.0.1:8080 </dev/null",
    "openssl s_time -connect 10.0.0.1:443 </dev/null",
    "ldapsearch -H ldap://10.0.0.1 -s base -b ''",
    "ldapsearch -x -H ldap://10.0.0.1 -D cn=a -w b -b ''",
    "ldapsearch -xD cn=a -y pw.txt -H ldap://10.0.0.1 -b ''",
    "ldapsearch -x -Y GSSAPI -H ldap://10.0.0.1 -b ''",
    "ldapsearch -x -h 10.0.0.1 -s base -b ''",
    "ldapsearch -H ldap://10.0.0.1 -s base -b -x",
    "ldapsearch -x -H ldap://10.0.0.1 -b -- -D cn=a -w b",
    "ldapsearch -x -H ldap://10.0.0.1 {-D,\"cn=a\"} {-w,'b'} -b dc=x",
    "nmap -p 443 --max-rate {100,\"--script=vuln\"} 10.0.0.1",
    "whois -h 10.0.0.1:6379 INFO",
    "ldapsearch -x -H ldap://10.0.0.1 -f names.txt '(cn=%s)'",
    "ldapmodify -x -H ldap://10.0.0.1 -f x.ldif",
    "ssh root@10.0.0.1 id",
    "scan-all 10.0.0.1",
    "python3 count.py 10.0.0.1",
    "python3 service.py 10.0.0.1",                  # a script, though a command of this machine bears its name
    "bash x2.sh https://10.0.0.1/",
    "sh -c 'curl -s \"$1\"' _ https://10.0.0.1/",
    "tar --rsh-command=ssh -cf 10.0.0.1:/tmp/recon.tar recon",
    "echo > /dev/tcp/10.0.0.1/80",
    # a list of them
    "nuclei -l hosts.txt",
    "wget -qi hosts.txt",
    "cat hosts.txt | httpx -silent",
    "httpx -silent < hosts.txt",
    "cat hosts.txt | xargs -n1 scan-all",
    "xargs -a hosts.txt -n1 whois",
    "parallel -a hosts.txt curl -s",
    "cat hosts.txt | xargs -I{} sh -c 'timeout 5 curl -sk https://{}/ | md5sum'",
    "nikto -h hosts.txt",
    "cat hosts.txt | nikto -h -",
    "nxc smb hosts.txt",
    "whatweb hosts.txt",
    "whatweb -i hosts.txt",
    "F=recon/hosts; whatweb \"$F\"",
    "katana -u hosts.txt",
    "dnsx -d hosts.txt",
    "subfinder -dL hosts.txt",
    # a host the line does not show
    "for h in $(cat hosts.txt); do curl -s \"https://$h/\"; sleep 2; done",
    "while read h; do whois -- \"$h\"; sleep 2; done < hosts.txt",
    "for u in $(cat hosts.txt); do scan-all --url $u; done",
    "H=(10.0.0.1); for h in \"${H[@]}\"; do dig \"$h\"; done",
    "look() { curl -s \"$1\"; }; look https://10.0.0.1/",
    "f() { local h=\"$1\"; whois \"$h\"; }; f 10.0.0.1",
    "T=10.0.0.1; ((curl -s \"https://$T/\") | cat)",
    "for h in $(cat hosts.txt); do mongosh \"$h\" --eval 'db.stats()'; done",
    # one given to a program nobody reads: a module, a jar, a class, a script of the image
    "for h in $(cat hosts.txt); do python3 -m wafw00f \"$h\"; done",
    "cat hosts.txt | xargs -n1 python3 -m wafw00f",
    "while read h; do java -jar /opt/x.jar $h; done < hosts.txt",
    "while read h; do java -cp out Main $h; done < hosts.txt",
    "for h in $(cat hosts.txt); do python3 /opt/tools/x/x.py \"$h\"; done",
    "for h in $(cat hosts.txt); do python3 - \"$h\" < /opt/tools/x/x.py; done",
    "cd /opt/tools/x && for h in $(cat /workspace/hosts.txt); do python3 x.py \"$h\"; done",
    # a program that connects or starts another, and commands nobody reads
    "python3 -c 'import socket; socket.create_connection((\"10.0.0.1\", 80))'",
    "sed 's|^|curl https://|' hosts.txt | sh",
    "echo \"import requests; print(requests.get('https://10.0.0.1/').status_code)\" | python3",
    "printf 'print(1)' | perl",
    "awk '{system(\"curl -sk https://\" $1)}' hosts.txt",
)
RUNS = ("exec", "job_start", "session_send", "script", "held")


def _depth(ctx, value: str) -> None:
    ctx.store.apply({"kind": "setting.set", "key": "roe.depth", "value": value}, actor="operator")


class _Pod(DirPod):
    """A pod that records the line it is given and runs none."""

    def run(self, command, cwd="/workspace", timeout=None, worker_id="operator"):
        self.ran.append(command)
        return ExecResult("j1", "done", 0, "", "", 0.0)


@pytest.fixture
def session(tmp_path):
    """(ctx, call, pod) of a handler, whose session holds every way to give a command."""
    ctx, pod = scope_ctx(tmp_path), _Pod(tmp_path)
    ctx.scope = scope_check("host 10.0.0.1", rules=ctx.store)
    (pod.ws / "hosts.txt").write_text("10.0.0.1\n")
    (pod.ws / "count.py").write_text("import sys\nprint(len(open(sys.argv[1]).read()), 'of 10.0.0.1')\n")
    (pod.ws / "x2.sh").write_text("grep -c \"$1\" recon/web.json\n")
    return ctx, caller(mcp_over(ctx, pod)), pod


def _give(call, pod, how: str, line: str):
    """`line` handed to the pod through `how`: a tool, or a script the session writes (`script`) or finds there (`held`),
    then run."""
    if how == "session_send":
        return call("session_send", name="s", text=line)
    if how not in ("script", "held"):
        return call(how, command=line)
    source = f"#!/bin/bash\n{line}\n"
    if how == "held":
        (pod.ws / "x.sh").write_text(source)
    elif "REFUSED" in str(content_of(wrote := call("write_file", path="/workspace/x.sh", content=source))):
        return wrote
    return call("exec", command="bash x.sh")


@pytest.mark.parametrize("line", READS + LOOKS)
def test_s3_under_recon_a_line_that_contacts_nothing_or_only_looks_runs(session, line):
    ctx, call, pod = session
    _depth(ctx, "recon")
    for how in RUNS:
        assert not (said := tool_text(_give(call, pod, how, line))).startswith("REFUSED"), (how, said)


@pytest.mark.parametrize("line", REACHES)
def test_s3_under_recon_a_typed_line_that_does_more_than_look_is_refused_however_it_is_given_and_runs_under_testing(session, line):
    """The refusal names the setting and the tool that asks, nothing reaches the pod and no gate opens; the operator's
    `testing` admits the line."""
    ctx, call, pod = session
    _depth(ctx, "recon")
    before = list(pod.ran)
    for how in RUNS:
        said = refused_text(_give(call, pod, how, line))
        assert all(named in said for named in ("roe.depth is recon", "request", "nmap -Pn -p <port>", "int-smb")), how
        call("session_send", name="s", text="\x15", enter=False)
    assert pod.ran == before
    assert ctx.store.state["gates"]["open"] == []
    _depth(ctx, "testing")
    for how in RUNS:
        assert "roe.depth" not in tool_text(_give(call, pod, how, line)), how


def test_s3_under_recon_a_host_reached_for_tools_is_no_target_until_the_scope_covers_it(session):
    """A mirror or a `pod.extra_allow` name is no target and passes; a scope host, an address of `pod.extra_allow` and a
    host the operator allowed are held to the depth."""
    ctx, call, pod = session
    ctx.scope = ScopeCheck.from_engagement(
        engagement_model("lab", "e", scope={"in": [{"kind": "host", "value": "10.0.0.1"}]},
                         pod={"extra_allow": ["mirror.tools.test", "203.0.113.9"]}), *sides("lab"), CFG["pods"], rules=ctx.store)
    _depth(ctx, "recon")
    clone = lambda h: call("exec", command=f"git clone https://{h}/a/b")
    for h in ("github.com", "mirror.tools.test"):
        assert "REFUSED" not in str(content_of(clone(h))), h
    ctx.store.apply({"kind": "scope.rule", "host": "mirror.tools.test", "action": "allow"}, actor="operator")
    for h in ("10.0.0.1", "203.0.113.9", "mirror.tools.test"):
        assert "roe.depth is recon" in refused_text(clone(h)), h
    assert len(pod.ran) == 2


def test_s3_under_recon_no_line_is_typed_into_another_machines_shell(session):
    """A shell a client opened there before the operator set `recon` takes no more lines while the client is in front."""
    ctx, call, pod = session
    call("session_send", name="s", text="ssh root@10.0.0.1")
    pod.fg = "ssh"
    _depth(ctx, "recon")
    sent = list(pod.sent)
    assert "roe.depth is recon" in refused_text(call("session_send", name="s", text="touch /tmp/probe"))
    assert pod.sent == sent
    pod.fg = "zsh"                                       # the client exited: the pod's own shell
    assert tool_text(call("session_send", name="s", text="touch /tmp/probe")) == "sent"


@pytest.mark.parametrize("reads", [True, False], ids=["settings read", "settings that do not read"])
def test_s3_a_running_session_is_held_from_its_next_call_to_the_depth_the_operator_sets(tmp_path, monkeypatch, reads):
    """A session launched under `testing` is held to `recon` from its next call, even when the other recorded settings
    do not read."""
    d = scaffolded(tmp_path / "e", mode="ctf", scope_in=("10.0.0.1",), unknown_hosts="allow", seed="10.0.0.1")
    ctx, pod = context_of(d, "handler", scope_item="10.0.0.1"), _Pod(tmp_path)
    call = caller(mcp_over(ctx, pod))
    assert ctx.scope is not None
    ctx.scope.bind_pod(pod)
    line = "curl -X POST https://10.0.0.1/"
    if not reads:
        def unread(*_a, **_k):
            raise EngagementError("roe: no such key")
        monkeypatch.setattr(W, "recorded_engagement", unread)
    assert not tool_text(call("exec", command=line)).startswith("REFUSED")
    call("session_send", name="s", text="ssh root@10.0.0.1")
    pod.fg = "ssh"
    _depth(ctx, "recon")
    ran, sent = list(pod.ran), list(pod.sent)
    for refused in (call("exec", command=line), call("session_send", name="s", text="touch /tmp/probe"),
                    call("write_file", path="/workspace/x.sh", content=f"#!/bin/bash\n{line}\n")):
        assert "roe.depth is recon" in refused_text(refused)
    assert (pod.ran, pod.sent) == (ran, sent)
    _depth(ctx, "testing")
    assert not tool_text(call("exec", command=line)).startswith("REFUSED")


@pytest.mark.parametrize("name, source", [
    ("x.py", "import subprocess\nsubprocess.run(open('cmd').read().split())\n"),
    ("x.py", "from urllib.request import urlopen\nurlopen(open('u').read())\n"),
    ("x.js", "const net = require('net'); net.connect(80, process.argv[2])\n"),
])
def test_s3_under_recon_a_program_that_connects_or_starts_another_is_refused_at_its_write_and_its_run(session, name, source):
    ctx, call, _pod = session
    call("write_file", path=f"/workspace/{name}", content=source)
    _depth(ctx, "recon")
    runner = "python3" if name.endswith("py") else "node"
    for refused in (call("write_file", path=f"/workspace/b-{name}", content=source),
                    call("exec", command=f"{runner} {name}")):
        assert "roe.depth is recon" in refused_text(refused)
    given = 'while read h; do python3 x.py "$h"; done < /workspace/hosts.txt'       # where nobody reads x.py
    assert "roe.depth is recon" in refused_text(call("exec", command=given, cwd="/opt/tools/x"))


def test_s3_under_recon_a_pipeline_of_the_seed_runs(tmp_path):
    """The harness's own commands are declared: a run's job starts, though its script holds what a worker may not type."""
    pod, ctx = JobPod(), scout(tmp_path)
    inventory(ctx.store, "www.acme.test", resolves_to=["10.0.0.5"], sources=["dnsx"])
    _depth(ctx, "recon")
    said = tool_text(caller(mcp_over(ctx, pod))("pipeline_start", pipeline="ext-ports", seed="*.acme.test"))
    assert len(pod.jobs) == 1, said


@pytest.mark.parametrize("reads", [True, False], ids=["settings read", "settings that do not read"])
def test_s3_a_running_scout_starts_no_pipeline_that_does_more_than_look_once_the_operator_sets_recon(tmp_path, monkeypatch, reads):
    """A scout launched under `testing` is refused the share sweep, which signs in as guest, from its next call and in
    the list, even with unreadable settings."""
    d = scaffolded(tmp_path / "e", scope_in=("10.0.0.1",), seed="10.0.0.1", admission="inventory")
    ctx, pod = context_of(d, "scout", scope_item="10.0.0.1"), _Pod(tmp_path)
    call = caller(mcp_over(ctx, pod))
    if not reads:
        def unread(*_a, **_k):
            raise EngagementError("roe: no such key")
        monkeypatch.setattr(W, "recorded_engagement", unread)
    _depth(ctx, "recon")
    assert "waits for testing" in refused_text(call("pipeline_start", pipeline="int-smb", seed="10.0.0.1"))
    assert pod.ran == pod.written == []
    assert "tcp_pps 5000 (refused here)" in next(x for x in tool_text(call("pipeline_list")).splitlines() if x.startswith("- int-smb "))
    _depth(ctx, "testing")
    assert "job j2" in tool_text(call("pipeline_start", pipeline="int-smb", seed="10.0.0.1"))
