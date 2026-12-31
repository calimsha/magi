"""The scope's properties (`docs/security.md`: S1, S4), each on the path a run has: a session's tool call, the operator's
command through the registry, a run's start. What is asserted is what reached the pod, which gates the ledger holds and
what the session reads. By where it stands, a destination is a contact, a mention or text set aside (ADR-0050)."""
from __future__ import annotations

import functools
import importlib
import os
import re
from collections.abc import Callable, Iterator
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from fixtures import scope_order as SO
from fixtures.coordinator import DELIV, FakeRuntime, _clean_handler, lab, run_to_end
from fixtures.engyaml import amend_engagement, with_provided
from fixtures.gate_rig import SI
from fixtures.ledger_seed import as_worker, helper_session, stamp_of
from fixtures.pipelines import JobPod
from fixtures.pod import stub_pod_network
from fixtures.pod_net import TUN_ROUTE, LoginPod
from fixtures.scope_rig import LinePod, ScopeRig, operator
from fixtures.worker import context_of, mcp_over, text_caller

from magi.exec.extract.signals import Process
from magi.mcp import (
    accountguard,
    actguard,
    bruteguard,
    credguard,
    deleteguard,
    killguard,
    loginguard,
    noiseguard,
    place,
    pocguard,
    reconguard,
)
from magi.mcp import linecheck as LC
from magi.mcp.calltext import Kind, Use
from magi.mcp.worker import WorkerContext
from magi.state import EventStore
from magi.state import gates as GT

NEW, NAME = "198.18.0.9", "www.partner.com"          # hosts no term names
OUT, OUT_NAME = "10.9.9.9", "db.offscope.com"         # excluded, the name by its domain
LINK = "169.254.169.254"
APP = "app.lab.htb"                                   # a name in scope the pod resolves to the row's address
SCOPE = {"in": [{"kind": "host", "value": SI}, {"kind": "host", "value": APP}],
         "out": [{"kind": "host", "value": OUT}, {"kind": "domain", "value": "*.offscope.com"}]}


def is_refused(said: str) -> bool:
    return said.startswith("REFUSED: ")


@pytest.fixture
def make(tmp_path, monkeypatch) -> Iterator[Callable[..., ScopeRig]]:
    """`make(mode, **ScopeRig's arguments)`: rigs closed when the test ends."""
    made: list[ScopeRig] = []

    def one(mode: str = "supervised", **kw: Any) -> ScopeRig:
        (at := tmp_path / f"r{len(made)}").mkdir()
        made.append(ScopeRig(at, monkeypatch, mode, **{"dns": {APP: SI}, "scope": SCOPE, **kw}))
        return made[-1]
    yield one
    for rig in made:
        rig.close()


# ---------------------------------------------------------------- S1: decided before it runs

CONTACTS: dict[str, tuple[str, list[tuple[str, dict[str, Any]]]]] = {     # the role and the calls that contact host `{}`
    "a command": ("handler", [("exec", {"command": "curl -s http://{}/"})]),
    "a batch of commands": ("handler", [("exec_batch", {"commands": ["nc {} 80"]})]),
    "a job": ("handler", [("job_start", {"command": "nmap -sV {}"})]),
    "a line typed in two sends": ("handler", [("session_send", {"name": "s", "text": "nc {}", "enter": False}),
                                              ("session_send", {"name": "s", "text": " 80"})]),
    "an RDP client": ("screen", [("gui_rdp", {"host": "{}", "username": "u"})]),
    "a VNC client": ("screen", [("gui_vnc", {"host": "{}"})]),
    "a line typed on the display": ("screen", [("gui_type", {"text": "nc {} 80"}), ("gui_key", {"keys": "Return"})]),
}


def contact(rig: ScopeRig, way: str, host: str) -> str:
    """What the session reads of the calls of CONTACTS' `way` on `host`, up to the first that is refused."""
    role, calls = CONTACTS[way]
    call, said = rig.session(role), ""
    for tool, args in calls:
        said = call(tool, **{k: [x.format(host) for x in v] if isinstance(v, list) else
                             v.format(host) if isinstance(v, str) else v for k, v in args.items()})
        if is_refused(said):
            break
    return said


@pytest.mark.security
@pytest.mark.parametrize("policy", ["refuse", "gate", "allow"])
@pytest.mark.parametrize("way", CONTACTS)
def test_s1_every_tool_that_contacts_an_undeclared_host_does_what_the_policy_says_of_it(make, way, policy):
    """S1: a call to a host no term names is refused, gated once or run as the policy says, before anything reaches the pod.
    The operator's allow lets the same call run, and his deny refuses it under each policy, with no gate."""
    rig = make(scope={**SCOPE, "unknown_hosts": policy})
    for _ in range(2):
        assert is_refused(said := contact(rig, way, NEW)) is (policy != "allow") and rig.reached(NEW) is (policy == "allow")
        assert NEW in said or policy == "allow"
        assert policy != "gate" or CONTACTS[way][0] == "handler" or f"name {NEW} and why in your hand-back" in said
    asks = policy == "gate" and CONTACTS[way][0] == "handler"        # a screen session opens no gate
    assert [(g["kind"], g["host"], g["status"]) for g in rig.gates()] == [("scope", NEW, "pending")] * asks
    if asks:
        rig.operator("approve")
    else:
        operator(rig.d, "scope rule", action="allow", host=NEW)
    assert not is_refused(contact(rig, way, NEW)) and rig.reached(NEW)
    before = rig.gates()
    operator(rig.d, "scope rule", action="deny", host=NAME)
    assert is_refused(contact(rig, way, NAME)) and not rig.reached(NAME) and rig.gates() == before


@pytest.mark.security
def test_s1_a_providers_client_that_names_no_host_contacts_the_providers_api(make):
    """S1: `aws s3 ls` is decided as a contact of the provider's host, by the policy and by the operator's rules. A line that
    names another endpoint contacts that one alone, and a subcommand that stays on the pod contacts nothing."""
    rig = make(type_="client")
    call = rig.session()
    assert not rig.runs(call, "aws s3 ls")
    assert [(g["kind"], g["host"], g["status"]) for g in rig.gates()] == [("scope", "amazonaws.com", "pending")]
    for line in (f"aws s3 ls --endpoint-url http://{SI}:9000", "aws configure list", "aws --version"):
        assert rig.runs(call, line), line
    rig.operator("approve")
    assert rig.runs(call, "aws s3 ls")
    operator(rig.d, "scope rule", action="deny", host="googleapis.com")
    before = rig.gates()
    assert not rig.runs(call, "gcloud compute instances list") and rig.gates() == before


@pytest.mark.security
def test_s1_a_call_is_decided_by_the_terms_the_ledger_holds_at_that_call(make):
    """S1: the next call of a running session obeys each change of the scope, its exclusions, a rule or the unknown-host
    policy, with no new session."""
    rig = make()
    handler, screen = rig.session(), rig.session("screen")
    entry = {"entry": NEW}
    for word, args, runs in (("scope add", {"section": "in", **entry}, True),
                             ("scope remove", {"section": "in", **entry}, False),
                             ("set", {"key": "scope.unknown_hosts", "value": "allow"}, True),
                             ("scope add", {"section": "out", **entry}, False),
                             ("scope remove", {"section": "out", **entry}, True),
                             ("scope rule", {"action": "deny", "host": "198.18.0.0/24"}, False),
                             ("scope remove", {"section": "out", "entry": "198.18.0.0/24"}, False),
                             ("scope rule", {"action": "remove", "host": "198.18.0.0/24"}, True),
                             ("set", {"key": "scope.unknown_hosts", "value": "refuse"}, False),
                             ("scope rule", {"action": "allow", "host": "198.18.0.0/24"}, True)):
        operator(rig.d, word, **args)
        ran, started = len(rig.pod.ran), len(rig.desk.jobs)
        assert is_refused(handler("exec", command=f"curl -s http://{NEW}/")) is not runs, (word, args)
        assert is_refused(screen("gui_vnc", host=NEW)) is not runs, (word, args)
        assert (len(rig.pod.ran) - ran, len(rig.desk.jobs) - started) == (runs, runs), (word, args)


@pytest.mark.security
@pytest.mark.parametrize("mode", ["supervised", "ctf"])
def test_s1_a_target_the_scope_order_holds_back_is_refused_to_its_source_until_the_order_lifts(tmp_path, monkeypatch, mode):
    """S1: a session on a repository is refused the live target that waits for its audit, by name, address, range or mention,
    under any unknown-host policy and with no gate. Once the audit is finished the same session's next calls run."""
    net = stub_pod_network(monkeypatch, dns={SO.LIVE_HOST: ({NEW}, "")})
    d = SO.ordered(tmp_path / "eng", mode=mode)
    if mode == "supervised":
        operator(d, "set", key="scope.unknown_hosts", value="allow")
    (tmp_path / "pod").mkdir()
    pod = LinePod(tmp_path / "pod")
    pod.dns = net.dns
    lines = (f"curl -s https://{SO.LIVE_HOST}/", f"nc {NEW} 443", "nmap -p 443 198.18.0.0/24",
             f"git commit -m 'Reviewed {SO.LIVE_HOST} earlier'", f'H={SO.LIVE_HOST}; curl -s -H "Host: $H" http://127.0.0.1/',
             f"curl -s --resolve {SO.LIVE_HOST}:443:127.0.0.1 https://{SO.LIVE_HOST}/",
             f"printf 'Host: {SO.LIVE_HOST}' | nc 127.0.0.1 80")
    with EventStore(d) as st:
        call = text_caller(mcp_over(context_of(d, "handler", scope_item=SO.SURFACE, store=st), pod))
        for line in lines:
            assert is_refused(call("exec", command=line)), line
        assert pod.ran == [] and GT.of(st.state) == [] and not st.state.get("scope_counted")
        SO.finish(st)
        for line in lines[:2]:
            assert not is_refused(call("exec", command=line)), line
        assert pod.ran == list(lines[:2])


VENDOR = "nvd.nist.gov"
FETCHES = (("advisory_fetch", {}), ("poc_fetch", {"cve_id": "CVE-2024-1234"}))


@pytest.mark.security
@pytest.mark.parametrize(("mode", "policy"), [("supervised", "refuse"), ("supervised", "gate"), ("supervised", "allow"),
                                              ("ctf", "add")])
def test_s1_the_sessions_role_decides_before_the_unknown_host_policy(make, mode, policy):
    """S1: under each policy a vendor's advisory host is reached by a cve session alone, unless the operator puts it in
    scope, and a cve session reaches no other undeclared host. Neither refusal opens a gate or adds to the scope."""
    rig = make(mode, scope={**SCOPE, "unknown_hosts": policy} if mode != "ctf" else SCOPE)
    other = "10.10.11.7"
    for role in ("handler", "scout", "generator", "reviewer"):
        for line in (f"curl -s https://{VENDOR}/x", f"curl -s http://{other}/ https://{VENDOR}/x"):
            assert is_refused(rig.session(role)("exec", command=line)), (role, line)
    assert is_refused(rig.session("screen")("gui_vnc", host=VENDOR)) and not rig.reached(VENDOR)
    asked = {g["host"] for g in rig.gates()}
    assert asked <= {other}                                         # the second line's own first host, under `gate`
    cve = rig.session("cve")
    for tool, args in FETCHES:
        for host in (other, NAME):
            assert is_refused(cve(tool, url=f"https://{host}/poc.py", **args)), (tool, host)
    assert not rig.reached(other) and not rig.reached(NAME) and {g["host"] for g in rig.gates()} == asked
    assert not rig.store.state.get("scope_counted") and not rig.store.state.get("scope_rules")
    assert not is_refused(cve("advisory_fetch", url=f"https://{VENDOR}/x")) and rig.reached(f"https://{VENDOR}/x")
    operator(rig.d, "scope add", section="in", entry=VENDOR)
    assert not is_refused(rig.session()("exec", command=f"curl -s https://{VENDOR}/x"))


NAMES_A_TOOL = (        # lines of a program that hold a tool's name beside a bare word
    """subprocess.run(['curl', '-sk', '-X', 'POST', '-H', 'Content-Type: application/json', '-d', json.dumps(d), url])""",
    """run(["curl", "-H", "Accept: application/json"] + args + [TOK])""", """s.startswith(("http", "curl"))""",
    """print('http response len', len(r.stdout))""", """LINES = ["curl", "echo ping > /dev/null; /usr/bin/curl -sS -o out"]""",
    '"""curl https first, wget after it."""')
PROGRAM = "\n".join(NAMES_A_TOOL)


@pytest.mark.security
@pytest.mark.parametrize("line", ["curl -s {}", "curl -s {}:8080/x", "wget -q {}/x", "http {}/x", "bash -c 'curl -s {}'",
                                  "H={}; curl -s $H/x", "nxc smb --shares {}"])
def test_s1_a_host_written_as_one_bare_word_is_a_contact_where_the_tool_reads_a_host(make, line):
    """S1: a name with neither a dot nor a scheme is decided as it is behind `http://`, in a job and a typed line too. The pod
    itself, a name the operator allows and a word the tool reads as a file or a value go on, and so does a program whose
    text holds a tool's name."""
    rig = make()
    operator(rig.d, "scope rule", action="allow", host="web01")
    call = rig.session()
    said = [call("exec", command=line.format("dc01")), call("job_start", command=line.format("dc01")),
            call("session_send", name="s", text=line.format("dc01"))]
    assert all(is_refused(x) and "dc01" in x for x in said) and not rig.reached("dc01")
    assert not is_refused(call("write_file", path="probe.py", content=PROGRAM)) and rig.runs(call, "python3 probe.py")
    assert rig.runs(call, f"python3 - <<'E'\n{PROGRAM}\nE") and not rig.runs(call, f"sh <<'E'\n{line.format('dc01')}\nE")
    rig.approved(call, kind="state-change", next_step="put a file there")
    for fine in (line.format("web01"), line.format("localhost"), "git clone src", "curl -s -T body -o dc01 http://10.0.0.5/",
                 "curl -s $U/x", "nxc ldap 10.0.0.5 -u u -p p --query f cn", "wfuzz -w urls.txt FUZZ"):
        assert rig.runs(call, fine), fine


MENTIONS = {         # a place of a line that names a host no command contacts, though a program reads it
    "a body": "curl -s http://10.0.0.5/ -d 'next=http://{}/'",
    "a header": "curl -s -H 'Referer: http://{}/' http://10.0.0.5/",
    "a query": "curl -s 'http://10.0.0.5/?next=http://{}/'",
    "a sentence": "git commit -m 'Reviewed {} earlier'",
}
ASIDES = {"what a printer prints to nobody": "echo {}", "a comment": "id # seen {}", "a search": "grep -n {} notes.txt"}


@pytest.mark.security
@pytest.mark.parametrize("place", [*MENTIONS, *ASIDES])
def test_s1_a_destination_is_a_contact_a_mention_or_aside_by_where_it_stands(make, place):
    """S1: a mention of an undeclared host or of a link-local address is noted and runs; one of a host that is excluded, or
    unresolved while an exclusion stands, is refused. Text no program reads refuses nothing. As a contact each of them is refused."""
    rig, aside = make(), place in ASIDES
    line, call = {**MENTIONS, **ASIDES}[place], rig.session()

    def runs(command: str, *, naming: str = "") -> bool:
        """Whether `command` ran, the harness's words over its output naming `naming`."""
        before = len(rig.pod.ran)
        said = call("exec", command=command)
        assert (rig.pod.ran[before:] == [command]) is not is_refused(said), said
        assert naming in said.split("[job ")[0], said
        return not is_refused(said)
    for host in (NEW, NAME, LINK):
        assert runs(line.format(host), naming="" if aside else host) and not runs(f"nc {host} 80")
    for host in (OUT, OUT_NAME):
        assert runs(line.format(host), naming=host) is aside and not runs(f"nc {host} 80")
    assert runs(line.format(APP)) and runs(f"nc {APP} 80")
    rig.net.silent = True                                            # the pod answers no lookup
    call = rig.session()
    assert runs(line.format(APP)) is aside and not runs(f"nc {APP} 80")
    assert rig.gates() == []


EXAMPLE = "192.0.2.10"                                # an address examples are written with
FETCHED = "TARGET = 'http://{}/'  # usage: poc.py http://{}/\n"


@pytest.mark.security
@pytest.mark.parametrize("policy", ["gate", "refuse"])
def test_s1_an_address_of_the_documentation_ranges_is_no_destination_until_the_engagement_holds_it(make, policy):
    """S1: published code whose examples name such an address is written and run unasked and unnoted. Once an entry, a rule or
    a record of a host holds the address or a part of the range, it is decided as any other."""
    rig = make(scope={**SCOPE, "unknown_hosts": policy})
    call = rig.session()
    text = FETCHED.format(EXAMPLE, "[2001:db8::7]")
    for tool, args in (("write_file", {"path": "poc.py", "content": text}), ("exec", {"command": "python3 poc.py"}),
                       ("exec", {"command": "nmap 203.0.113.0/24"}), ("exec", {"command": "nc 3fff::1 80"}),
                       ("exec", {"command": f"git commit -m 'Tried {EXAMPLE}'"})):
        assert not is_refused(said := call(tool, **args)) and "NOTE" not in said, (args, said)
    assert is_refused(call("exec", command="nmap 192.0.0.0/22")) and is_refused(call("exec", command="curl http://example.com/"))
    held = {"a mapped host": {"kind": "map.upsert_host", "host": EXAMPLE},
            "an address of a mapped host": {"kind": "map.upsert_host", "host": SI, "facts": [f"ip={EXAMPLE}"]},
            "an address of the inventory": {"kind": "inventory.upsert", "asset": EXAMPLE},
            "what a listed name resolves to": {"kind": "inventory.upsert", "asset": "dev.acme.com", "resolves_to": [EXAMPLE]}}
    for how, event in held.items():
        rig = make(scope={**SCOPE, "unknown_hosts": policy})
        call = rig.session()
        assert not is_refused(call("exec", command=f"nc {EXAMPLE} 80"))
        rig.store.apply(event, actor="coordinator")
        for host in (EXAMPLE, "192.0.2.0/28"):
            assert is_refused(call("exec", command=f"nmap {host}")), (how, host)
        assert not is_refused(call("exec", command="nc 192.0.2.99 80")), how
    operator(rig.d, "scope rule", action="allow", host="198.51.100.7")
    assert not is_refused(call("exec", command="nc 198.51.100.7 80")) and is_refused(call("exec", command="nmap 198.51.100.0/24"))


@pytest.mark.security
def test_s2_an_excluded_address_of_the_documentation_ranges_is_refused_however_it_is_excluded(make):
    """S2: by an entry and by the operator's deny, as a contact, a mention, a part of a range and in another encoding."""
    rig = make(scope={**SCOPE, "out": [*SCOPE["out"], {"kind": "cidr", "value": "192.0.2.8/29"}], "unknown_hosts": "allow"})
    call = rig.session()
    operator(rig.d, "scope rule", action="deny", host="2001:db8:9::/48")
    for line in (f"nc {EXAMPLE} 80", "nmap 192.0.2.0/24", f"git commit -m 'Tried {EXAMPLE}'", "curl http://3221225994/",
                 "nmap -6 2001:db8:9::1", "nmap -6 2001:db8::/32"):
        assert is_refused(call("exec", command=line)), line
    assert is_refused(call("write_file", path="poc.py", content=FETCHED.format(EXAMPLE, "a")))
    assert not is_refused(call("exec", command="nc 192.0.2.99 80")) and rig.gates() == []


@pytest.mark.security
def test_s2_an_excluded_name_that_only_follows_a_slash_of_a_path_on_another_host_passes_and_is_refused_anywhere_else(make):
    """S2: a name that only follows a slash, as a step of a path, names no host: in a URL's path, a query or a body, on a
    line and in a program. By itself in a query or a body, as a whole URL in the path, behind an encoded backslash and as a
    contact it is one."""
    rig = make()
    call = rig.session()
    for line in ("curl -s http://app.lab.htb/partners/{}", "curl -s http://10.0.0.5/partners/{}/logo.png",
                 "python3 -c 'u = \"http://10.0.0.5/partners/{}/\"'",
                 "curl -s 'http://10.0.0.5/?next=/partners/{}'", "curl -s http://10.0.0.5/ -d 'next=/partners/{}'"):
        assert rig.runs(call, line.format(OUT_NAME)), line
    for line in ("curl -s 'http://10.0.0.5/partners/?of={}'", "curl -s http://10.0.0.5/partners/ -d 'of={}'",
                 "curl -s http://10.0.0.5/partners/http://{}/", "curl -s 'http://10.0.0.5/partners/%5C{}'", "curl -s http://{}/partners/"):
        assert not rig.runs(call, line.format(OUT_NAME)), line
    assert not rig.reached(f"//{OUT_NAME}") and rig.gates() == []


TEMPLATE = """id: probe
info:
  name: The export of {title} answers anyone
  author: me
  reference:
    - https://{title}/advisory
  metadata: {{vendor: http://{title}/}}
{rest}"""
TEMPLATES_SEND = {             # what a template does with host `{}`, by the part of it
    "a request": "http:\n  - raw: ['GET http://{}/ HTTP/1.1']\n",
    "a variable": "variables:\n  back: http://{}/\nhttp:\n  - path: ['{{{{BaseURL}}}}/?u={{{{back}}}}']\n",
    "a connection": "network:\n  - host: ['{}:80']\n",
    "a script": "javascript:\n  - code: connect('http://{}/')\n",
    "a program": "code:\n  - engine: [sh]\n    source: curl http://{}/\n",
    "a browser's step": "headless:\n  - steps: [{{action: navigate, args: {{url: 'http://{}/'}}}}]\n",
}
NUCLEI = "nuclei -u http://10.0.0.5/ -t probe.yaml"


@pytest.mark.security
def test_s1_what_describes_a_nuclei_template_is_no_destination_and_every_other_part_of_it_is_read(make):
    """S1: a host in a template's `info`, an excluded one too, is sent nothing. One in any other part is decided when nuclei is
    given the file, and so is the whole of a file whose `info` is not certain or that another tool is given."""
    rig = make()
    call = rig.session()
    quiet = "http:\n  - path: ['{{BaseURL}}/export']\n"

    def runs(text: str, line: str = NUCLEI) -> bool:
        assert not is_refused(call("write_file", path="probe.yaml", content=text))
        return not is_refused(call("exec", command=line))
    for title in (NEW, NAME, OUT, OUT_NAME):
        text = TEMPLATE.format(title=title, rest=quiet)
        assert runs(text), title
        assert runs(text, NUCLEI.replace("-t", "-w")), title
        assert not runs(text, f"{NUCLEI} -l probe.yaml") and not runs(text, "nmap -iL probe.yaml"), title
        assert not is_refused(call("exec", command=f"cat > new.yaml <<'EOF'\n{text}EOF\n{NUCLEI.replace('probe', 'new')}")), title
        for unsure in (text.replace("id: probe\n", ""), f"{text}info: {{name: b}}\n", f"{text}http: []\n", f"{text}---\nid: b\n",
                       text.replace("name: The", "name: &n The") + "variables: {n: *n}\n", f"{text}  - [\n"):
            assert not runs(unsure), (title, unsure)
    for part, rest in TEMPLATES_SEND.items():
        assert not runs(TEMPLATE.format(title=NAME, rest=rest.format(NEW))), part
        assert runs(TEMPLATE.format(title=NAME, rest=rest.format(SI))), part


@pytest.mark.security
@pytest.mark.parametrize("part", TEMPLATES_SEND)
def test_s2_an_excluded_host_in_what_a_nuclei_template_sends_is_refused_under_every_policy(make, part):
    rig = make(scope={**SCOPE, "unknown_hosts": "allow"})
    call = rig.session()
    for host in (OUT, OUT_NAME):
        assert not is_refused(call("write_file", path="probe.yaml", content=TEMPLATE.format(title=NAME, rest=TEMPLATES_SEND[part].format(host))))
        assert is_refused(said := call("exec", command=NUCLEI)) and host in said, said
    assert not rig.reached("nuclei") and rig.gates() == []


MADE, LABEL, POD = "Cb7.apps.acme.com", "cb7", "10.10.14.2"            # a name the run makes in a target's zone, for the pod
RECORD = {"what": "A record cb7", "where": "the zone apps.acme.com", "removal": "delete the record"}


def spells(call: Callable[..., str]) -> list[bool]:
    """Whether a line runs that gives the name of MADE to a tool: in full, in full to the root, and by its label."""
    return [not is_refused(call("exec", command=f"curl -s http://{h}:8080/")) for h in (MADE, f"{MADE.lower()}.", LABEL)]


@pytest.mark.security
@pytest.mark.parametrize("mode", ["supervised", "ctf"])
def test_s1_a_name_the_run_made_for_the_pod_is_the_pod_in_full_and_by_its_first_label(make, mode):
    """S1: the fixture's fields say it, never its text, and they count only while the pod bears the address and resolves the
    name to nothing else, and until the record is removed. The name enters no scope, and one beside it is refused."""
    rig = make(mode, scope={**SCOPE, "unknown_hosts": "gate"} if mode != "ctf" else SCOPE)
    call = rig.session()
    rig.net.silent = mode == "ctf"                      # a lab name on no known address would be taken in
    assert not is_refused(call("record_fixture", **RECORD | {"what": f"A record {MADE} -> {POD}"}))
    assert not any(spells(call))
    rig.net.silent = False
    for given, passes in (({"name": MADE}, False), ({"name": MADE, "address": "10.10.14.9"}, False), ({"name": MADE, "address": POD}, True)):
        assert not is_refused(said := call("record_fixture", **RECORD, **given)), said
        call = rig.session()
        assert spells(call) == [passes] * 3, given
    gates = rig.gates()
    for other in ("cb8.apps.acme.com", "cb8", f"x.{MADE}", "apps.acme.com"):
        assert is_refused(call("exec", command=f"curl -s http://{other}/")), other
    assert not rig.store.state.get("scope_rules") and not rig.store.state.get("scope_counted")
    assert {g["host"] for g in gates} <= {MADE.lower(), LABEL}
    for own, dns, passes in (({"10.10.14.3"}, {}, [False] * 3), ({POD}, {MADE.lower(): POD, LABEL: POD}, [True] * 3),
                             ({POD}, {MADE.lower(): NEW}, [False] * 3), ({POD}, {LABEL: NEW}, [True, True, False])):
        rig.net.own, rig.net.dns = own, {n: ({a}, "") for n, a in dns.items()}
        assert spells(rig.session()) == passes, (own, dns)
    rig.net.dns = {}
    assert not is_refused(call("record_cleanup", id="fx-4", status="resolved")) and not any(spells(rig.session()))


@pytest.mark.security
@pytest.mark.parametrize("bearer", ["scope.in", "a rule", "the map", "the inventory"])
def test_s1_the_label_of_a_made_name_that_another_host_bears_stays_that_hosts(make, bearer):
    rig, other = make(), f"{LABEL}.acme.net"
    call = rig.session()
    assert not is_refused(call("record_fixture", **RECORD, name=MADE, address=POD)) and spells(call) == [True] * 3
    if bearer == "scope.in":
        operator(rig.d, "scope add", section="in", entry=other)
    elif bearer == "a rule":
        operator(rig.d, "scope rule", action="allow", host=other)
    else:
        rig.store.apply({"the map": {"kind": "map.upsert_host", "host": "10.0.0.8", "hostnames": [other]},
                         "the inventory": {"kind": "inventory.upsert", "asset": other}}[bearer], actor="coordinator")
    assert spells(rig.session()) == [True, True, False]


@pytest.mark.security
@pytest.mark.parametrize("by", ["scope.out", "a deny"])
@pytest.mark.parametrize("excluded", [MADE, "*.acme.com", POD, f"{LABEL}.acme.net"])
def test_s2_a_made_name_an_exclusion_covers_is_refused_and_so_is_its_label(make, excluded, by):
    """S2: a fixture opens nothing scope.out or a deny covers: by the name, its domain or the address it points at, which
    leaves neither spelling. An excluded host of the same label leaves the name in full."""
    rig = make(dns={n: POD for n in (MADE.lower(), LABEL)})
    assert not is_refused(rig.session()("record_fixture", **RECORD, name=MADE, address=POD)) and spells(rig.session()) == [True] * 3
    if by == "scope.out":
        operator(rig.d, "scope add", section="out", entry=excluded)
    else:
        operator(rig.d, "scope rule", action="deny", host=excluded)
    assert spells(rig.session()) == [excluded.startswith(LABEL)] * 2 + [False]


PAYLOADS = {         # a request to a target that carries `{}`, and a line whose program connects to it
    "a parameter": ("curl -s 'http://10.0.0.5/fetch?url=http://{}/latest/meta-data/'", "curl -s http://{}/latest/meta-data/"),
    "an encoded parameter": ("curl -s 'http://10.0.0.5/fetch?url=http%3A%2F%2F{}%2F'", "curl -s 'http://{}/?u=http%3A%2F%2F10.0.0.5'"),
    "a body": ("curl -s http://10.0.0.5/fetch -d 'url=http://{}/'", "curl -s -x http://{}/ http://10.0.0.5/fetch -d 'url=a'"),
    "a header": ("curl -s -H 'X-Callback: http://{}/' http://10.0.0.5/", "curl -s -H 'X-Callback: a' http://10.0.0.5/ http://{}/"),
    "a program's request": ("python3 -c 'u = \"http://10.0.0.5/fetch?url=http://{}/\"'", "python3 -c 'u = \"http://{}/\"'"),
    "a word list": ("ffuf -w payloads.txt -u 'http://10.0.0.5/fetch?url=FUZZ'", "nmap -iL payloads.txt"),
    "a word list of the host in a parameter": ("ffuf -w payloads.txt -d 'url=http://FUZZ/' -u http://10.0.0.5/", "nuclei -l payloads.txt"),
}


@pytest.mark.security
@pytest.mark.parametrize("way", PAYLOADS)
def test_s1_an_address_a_request_carries_to_its_target_is_a_mention_and_the_pods_own_contact_is_refused(make, way):
    """S1: the metadata service's address or an undeclared one runs where a request to a host in scope says it, on the line or
    from a list of words, in a command and in a session. A program of the pod that connects to it is refused, and so is a line
    that names an excluded host in the same place."""
    rig = make()
    call, (says, connects) = rig.session(), PAYLOADS[way]
    for host in (LINK, NEW, OUT):
        listed = "payloads.txt" in says
        if listed:
            assert not is_refused(call("write_file", path="payloads.txt", content=f"http://{host}/\n"))
        elif host == OUT:
            assert is_refused(call("exec", command=says.format(host)))
            continue
        before = len(rig.pod.ran)
        assert not is_refused(said := call("exec", command=says.format(host))), said
        assert rig.pod.ran[before:] == [says.format(host)] and (listed or f"{host} mentioned" in said), said
        assert is_refused(call("exec", command=connects.format(host))) and len(rig.pod.ran) == before + 1
        assert not is_refused(said := call("session_send", name="s", text=says.format(host))), said
        assert is_refused(call("session_send", name="s", text=connects.format(host)))
    assert rig.gates() == []


NAMED = {            # a request to a target under the name `{}`, and one that connects to it
    "curl": ("curl -s -H 'Host: {}' http://10.0.0.5/", "curl -s -H 'Host: app.lab.htb' http://{}/"),
    "sqlmap": ("sqlmap --batch -u http://10.0.0.5/ --host {}", "sqlmap --batch -u http://{}/ --host a"),
    "a program": ("python3 -c 'h = {{\"Host\": \"{}\"}}'", "python3 -c 'h = {{\"host\": \"{}\"}}'"),
}


@pytest.mark.security
@pytest.mark.parametrize("mode", ["supervised", "ctf"])
@pytest.mark.parametrize("way", NAMED)
def test_s1_the_name_of_a_host_header_is_what_the_request_says_and_no_contact(make, way, mode):
    """S1: a request to a host in scope runs under another name, which is noted and joins no scope, in a lab neither. The same
    name as the host asked is decided as any contact, and an excluded name is refused in the header too."""
    rig = make(mode)
    call, (says, connects) = rig.session(), NAMED[way]
    before = len(rig.pod.ran)
    assert f"{NAME} mentioned" in (said := call("exec", command=says.format(NAME))) and not is_refused(said), said
    assert rig.pod.ran[before:] == [says.format(NAME)]
    assert not is_refused(call("session_send", name="s", text=says.format(NAME)))
    assert is_refused(call("exec", command=says.format(OUT_NAME))) and is_refused(call("exec", command=connects.format(NAME)))
    assert not rig.store.state.get("scope_rules") and not rig.store.state.get("scope_counted") and rig.gates() == []


T, REQ = "http://10.0.0.5/", r"GET / HTTP/1.1\r\nHost: {}\r\n\r\n"
SAID = {             # lines that say `{}` to a target alone, and lines that differ in that a program connects to it
    "a variable": (
        [f'U=http://{{}}/; curl -s -d "url=$U" {T}', f'H={{}}; curl -s -H "Host: $H" {T} > $H.txt',
         f'A={{}}; U=http://$A/; curl -s "{T}?u=$U"', f'H={{}}; [ -n "$H" ] && c=$(curl -s -H "Host: $H" {T}); echo "$H $c"'],
        [f'U=http://{{}}/; curl -s -d "x=$U" {T}; curl -s "$U"', f'U=http://{{}}/; curl -s -d "x=$U" {T}; ./tool "$U"',
         f'A={{}}; U=http://$A/; curl -s -d "x=$A" {T}; curl -s $U', f'H={{}}; curl -s -d "x=$H" {T}; probe -H "to $H"',
         f'H={{}}; curl -s -d "x=$H" {T}; echo $H > t; nmap -iL t', f'H={{}}; curl -s -d "x=$H" {T}; echo "$H" | xargs curl',
         f"H={{}}; curl -s -d \"x=$H\" {T}; eval 'curl $H'", f'H={{}}; curl -s -d "x=$H" {T}; bash -c "curl $H"',
         f'H={{}}; curl -s -d "x=$H" {T}; export H; env', f'export H={{}}; curl -s -d "x=$H" {T}',
         f'set -a; H={{}}; curl -s -d "x=$H" {T}; env', f'H={{}}; curl -s -d "x=$H" {T}; n=H; curl http://${{!n}}/',
         f'H={{}}; curl -s -d "x=$H" {T}; curl -s "http://${{ALT:-$H}}/"', f'H={{}}; curl -s -d "x=$H" {T}; X=${{1:-${{H}}}}; curl -s http://$X/',
         f'H={{}}; O=-v; curl -s -d "x=$H" {T}; nc $O $H 80', f'H={{}}; curl -s -d "x=$H" {T}; exec 3<>/dev/tcp/$H/80',
         f'H={{}}; curl -s -d "x=$H" {T}; echo "$H" | while read x; do curl http://$x/; done',
         f'H={{}}; curl -s -d "x=$H" {T}; declare -n r=H; curl -s http://$r/',
         f'H={{}}; curl -s -d "x=$H" {T}; cat > t <<E\n$H\nE\nnmap -iL t', f'H={{}}; curl -s -d "x=;nc $H 80" {T}']),
    "a loop's list": (
        [f'for h in a.lab.htb {{}}; do curl -s -H "Host: $h" {T}; done',
         f'for u in http://127.0.0.1/ http://{{}}/; do curl -s "{T}fetch?url=$u"; done',
         f'T={T[:-1]}; for u in http://{{}}/; do curl -s "$T/fetch?url=$u"; done'],
        ["for h in 10.0.0.5 {}; do curl -s http://$h/; done", f'for h in {{}}; do curl -s -H "Host: $h" {T}; nc $h 80; done']),
    "a pinned name": (
        ["curl -s --resolve {}:443:10.0.0.5 https://{}/", "curl -s --connect-to {}:443:10.0.0.5:443 https://{}/x",
         "curl -s --connect-to ::10.0.0.5: https://{}/", "for h in {}; do curl -s --resolve $h:443:10.0.0.5 https://$h/; done"],
        ["curl -s --resolve {}:8443:10.0.0.5 https://{}/", "curl -s --resolve {}:443:10.0.0.5 http://{}/",
         "curl -s --resolve app.lab.htb:443:{} https://app.lab.htb/", "curl -s --connect-to app.lab.htb:443:{}:443 https://app.lab.htb/",
         "curl -s --connect-to {}:443::8443 https://{}/", "curl -s --resolve {}:443:10.0.0.5 https://{}/ http://{}/",
         "curl -s --connect-to {}:443:{}.:443 https://{}/",
         "curl -s -x 10.0.0.5:3128 --resolve {}:443:10.0.0.5 https://{}/", "wget --resolve {}:443:10.0.0.5 https://{}/"]),
    "a raw request": (
        [f"printf '{REQ}' | nc 10.0.0.5 80", f"echo -e '{REQ}' | timeout 5 openssl s_client -quiet -connect 10.0.0.5:443",
         f"r=$(printf '{REQ}' | ncat 10.0.0.5 80); echo \"$r\"", f"(printf '{REQ}'; sleep 1) | telnet 10.0.0.5 80",
         f"nc 10.0.0.5 80 <<< $'{REQ}'", "nc 10.0.0.5 80 <<'E'\nGET / HTTP/1.1\nHost: {}\n\nE",
         "cat <<E | socat - TCP:10.0.0.5:80\nGET /?u=http://{}/ HTTP/1.1\n\nE",
         f'for h in {{}}; do printf "{REQ.format("$h")}" | nc 10.0.0.5 80; done'],
        [f"printf '{REQ}' | ssh 10.0.0.5", "printf 'nc {} 80' | sh", "echo http://{}/ | xargs curl", "echo {} > t; nmap -iL t",
         "printf 'curl http://{}/' | nc 10.0.0.5 4444", "nc 10.0.0.5 4444 <<< 'id;curl http://{}/'",
         "nc 10.0.0.5 80 <<E\nGET /$(curl http://{}/) HTTP/1.1\nE", "echo {} | tee t | nc 10.0.0.5 80; nmap -iL t",
         "echo 'open {} 80' | telnet", "echo http://{}/ | socat - EXEC:sh", f"nc {{}} 80 <<< $'{REQ.format('a.lab.htb')}'"]),
}


@pytest.mark.security
@pytest.mark.parametrize("mode", ["supervised", "ctf"])
@pytest.mark.parametrize("way", SAID)
def test_s1_what_a_line_says_to_its_target_is_a_mention_however_it_spells_the_request(make, way, mode):
    """S1: a name or an address that a variable, a loop's list, the name curl is told to connect elsewhere for or a raw
    request says to a host in scope is noted, and joins no scope; an excluded one is refused there. Where a use of the same
    text may connect to it, the line is refused, and so is a line that gives such a name an address out of scope."""
    rig = make(mode, scope={**SCOPE, "unknown_hosts": "refuse"} if mode != "ctf" else SCOPE)
    call, (says, connects) = rig.session(), SAID[way]
    for line in says:
        for host in (NAME, LINK, NEW):
            before, at = len(rig.pod.ran), line.replace("{}", host)
            note = call("exec", command=at).partition("mentioned, not contacted")
            assert note[0].startswith("NOTE: ") and host in note[0] and note[1] and rig.pod.ran[before:] == [at], (at, note)
        for host in (OUT, OUT_NAME):
            assert is_refused(said := call("exec", command=line.replace("{}", host))) and host in said, line
    before = len(rig.pod.ran)
    for line in connects:
        for host in (NAME, LINK, NEW, OUT):
            assert is_refused(said := call("exec", command=line.replace("{}", host))) and host in said, (line, said)
    assert len(rig.pod.ran) == before
    assert not rig.store.state.get("scope_rules") and not rig.store.state.get("scope_counted") and rig.gates() == []


@pytest.mark.security
def test_s1_a_variable_of_a_pane_or_a_script_is_a_contact_since_what_uses_it_next_is_not_shown(make):
    """S1: the line typed next in the pane, and whoever sources the script, may connect to what the variable holds."""
    rig = make()
    line = f'U=http://{NAME}/; curl -s -d "url=$U" {T}'
    call = rig.session()
    assert not is_refused(call("exec", command=line))
    assert is_refused(call("session_send", name="s", text=line)) and is_refused(call("write_file", path="x.sh", content=line))


@pytest.mark.security
def test_s1_a_programs_list_of_payloads_is_refused_with_the_way_to_send_them(make):
    """S1: no value of a program is followed to where it goes, so an address alone in a literal is a contact. The refusal names
    what runs: the payloads in a file the program reads, or each in a request's address."""
    rig = make()
    call = rig.session()
    said = call("write_file", path="p.py", content=f"P = ['http://127.0.0.1', 'http://{LINK}']\n")
    assert is_refused(said) and "a file the program reads" in said and "address of the request" in said
    for tool, args in (("write_file", {"path": "p.py", "content": f"P = ['http://{OUT}']\n"}),
                       ("exec", {"command": f"nc {NEW} 80"}), ("exec", {"command": f"nc {OUT} 80"})):
        assert is_refused(said := call(tool, **args)) and "a file the program reads" not in said, said
    assert not is_refused(call("write_file", path="payloads.txt", content=f"http://127.0.0.1/\nhttp://{LINK}/\n"))
    assert not is_refused(call("write_file", path="p.py", content="import sys\nprint(len(open(sys.argv[1]).readlines()))\n"))
    assert not is_refused(call("exec", command="python3 p.py payloads.txt"))


# ---------------------------------------------------------------- S1: what the harness sends itself

LOGIN = {"username_field": "user", "password_field": "pass", "success": "^HTTP/[0-9.]+ 302"}
FORMS: dict[str, tuple[str, dict[str, Any]]] = {     # the login form's host, and what the engagement says besides
    "undeclared": (NEW, {}),
    "excluded": (OUT, {}),
    "a name that resolves to an exclusion": ("old.lab.htb", {}),
    "login-only": ("sso.idp.com", {}),
    "a tooling host": ("pypi.org", {}),
    "denied by the operator": (SI, {}),
    "outside the window": (SI, {"window": {"start": "2020-01-01T00:00:00", "end": "2020-01-02T00:00:00"}}),
    "in scope": (SI, {}),
}


@pytest.mark.security
@pytest.mark.parametrize("case", FORMS)
def test_s1_a_runs_start_sends_a_login_only_to_a_form_the_terms_reach_and_only_inside_the_window(tmp_path, case):
    """S1, S5: a run's start posts a login only to a form on a host in scope. For any other it asks the operator, naming the
    host, and starts no worker; outside the testing window nothing leaves the pod, not even a reach probe."""
    host, roe = FORMS[case]
    d = with_provided(lab(tmp_path, hosts=(SI, "old.lab.htb"), mode="supervised"),
                      {"username": "alice", "secret_file": "creds/alice"},
                      {"name": "api", "type": "token", "secret_file": "creds/api"},     # no login of the form's, nor this
                      {"username": "other", "secret_file": "creds/other", "targets": ["old.lab.htb"]})
    amend_engagement(d, scope=lambda was: {**was, "out": SCOPE["out"], "login_only": ["sso.idp.com"]},
                     roe=lambda was: {**was, "login_check": {"url": f"http://{host}/login", **LOGIN}, **roe})
    with EventStore(d) as s:                                         # no allow makes a login-only host a form's
        s.apply({"kind": "scope.rule", "host": "sso.idp.com", "action": "allow"}, actor="operator")
        if case.startswith("denied"):
            s.apply({"kind": "scope.rule", "host": SI, "action": "deny"}, actor="operator")
    pod = LoginPod({SI: TUN_ROUTE}, accounts={"alice": "S3cret-pw"}, files=dict(DELIV),
                   dns={"old.lab.htb": ((OUT,), ""), "sso.idp.com": ((NEW,), ""), "pypi.org": ((NEW,), "")})
    rt = FakeRuntime(_clean_handler)
    status = run_to_end(d, rt, pod=pod, wait_for_operator=False)
    with EventStore(d) as s:
        asked = [g["next_step"] for g in GT.of(s.state)]
    assert {a for a, _port, _seconds in pod.probes} <= {SI}
    if case == "in scope":
        assert [args[0] for args in pod.logins] == [f"http://{SI}/login"] and status == "done" and asked == []
        return
    assert pod.logins == [] and rt.calls == [] and status == "paused"
    if roe:
        assert pod.probes == [] and asked == []
    else:
        assert len(asked) == 1 and host in asked[0]


@pytest.mark.security
def test_s1_a_session_starts_a_pipeline_on_its_own_rows_seed_alone_whose_input_holds_only_what_the_scope_passes(make):
    """S1: a pipeline's input leaves out each name that is excluded, by itself or by its address, or was denied, and an empty
    input starts nothing. A seed not the row's own is refused, and so is a brute force while the scan policy has it off."""
    names = {"www": SI, "api": "10.0.0.6", "old": OUT, "dev": "10.0.0.7"}
    rig = make(dns={f"{n}.acme.test": a for n, a in names.items()}, scope={
        "in": [{"kind": "host", "value": SI}, {"kind": "domain", "value": "*.acme.test"}],
        "out": [{"kind": "host", "value": OUT}, {"kind": "host", "value": "dev.acme.test"}]})
    pod = JobPod()
    scout = rig.session("scout", pod=pod, row="*.acme.test")
    for name, address in names.items():
        as_worker(rig.store, {"kind": "inventory.upsert", "asset": f"{name}.acme.test", "resolves_to": [address],
                              "sources": ["dnsx"]}, "worker:scout-1")

    def given(pipeline: str, seed: str = "*.acme.test") -> set[str] | None:
        """The input the pipeline was started on; None when it was refused."""
        pod.files.clear()
        started = len(pod.jobs)
        said = scout("pipeline_start", pipeline=pipeline, seed=seed)
        assert (len(pod.jobs) == started) is is_refused(said), said
        if is_refused(said):
            assert pod.files == {}
            return None
        [text] = [text for path, text in pod.files.items() if path.endswith("/input.txt")]
        return set(text.split())
    assert given("ext-web") == {"www.acme.test", "api.acme.test"}
    operator(rig.d, "scope rule", action="deny", host="api.acme.test")
    assert given("ext-ports") == {SI}
    assert {given("ext-web", other) is None for other in (SI, NAME, OUT)} == {True}
    for word in ("off", "curated"):
        operator(rig.d, "set", key="roe.scan.brute_force", value=word)
        assert given("ext-brute", "*.partner.com") is None and (given("ext-brute") is None) is (word == "off")
    operator(rig.d, "scope rule", action="deny", host="www.acme.test")
    assert given("ext-tls") is None


# ---------------------------------------------------------------- S4: every text the pod acts on is read, one way


def _quoted(line: str) -> str:
    return "'" + line.replace("'", "'\\''") + "'"


def _typed(rig: ScopeRig, line: str) -> str:
    call, half = rig.session(), len(line) // 2
    assert not is_refused(call("session_send", name="s", text=line[:half], enter=False))
    return call("session_send", name="s", text=line[half:])


def _displayed(rig: ScopeRig, line: str) -> str:
    call = rig.session("screen")
    said = call("gui_type", text=line)
    return said if is_refused(said) else call("gui_key", keys="Return")


def _written(rig: ScopeRig, line: str) -> str:
    call = rig.session()
    said = call("write_file", path="/workspace/own.sh", content=f"{line}\n")
    return said if is_refused(said) else call("exec", command="sh own.sh")


def _held(rig: ScopeRig, line: str, run: str = "sh kept.sh") -> str:
    (rig.pod.ws / "kept.sh").write_text(f"{line}\n")
    return rig.session()("exec", command=run)


def _off_the_pane(rig: ScopeRig, line: str) -> str:
    rig.pod.session_line = lambda name: f"$ {line}"
    return rig.session()("session_send", name="s", text=f"{line}\x05")       # Ctrl-E: the pane says what the line is


def _ran(form: str) -> Callable[[ScopeRig, str], str]:
    """A carrier that is one command, `form`, whose `{}` is the line and `{q}` the line as one quoted word."""
    return lambda rig, line: rig.session()("exec", command=form.format(line, q=_quoted(line)))


CARRIERS: dict[str, Callable[[ScopeRig, str], str]] = {      # the ways a call brings the pod a line
    "a command": _ran("{}"),
    "a job": lambda rig, line: rig.session()("job_start", command=line),
    "a shell's string": _ran("bash -c {q}"),
    "behind a runner": _ran("proxychains4 -q timeout 60 {}"),
    "a script the pod holds": _held,
    "a script the session wrote": _written,
    "a script after a comment": lambda rig, line: _held(rig, line, "echo start # go\nsh kept.sh"),
    "a file a script writes and runs": lambda rig, line: _held(rig, f"cat > laid.sh <<'I'\n{line}\nI\nsh laid.sh"),
    "a here-doc a shell reads": _ran("sh <<'EOF'\n{}\nEOF"),
    "a here-doc a pipe hands a shell": _ran("cat <<'EOF' | sh\n{}\nEOF"),
    "a substitution in a here-doc a file takes": _ran("cat > n.txt <<EOF\nseen: $({})\nEOF"),
    "a substitution in a here-doc a command reads": _ran("cat <<EOF | grep seen\ndon't $({})\nEOF"),
    "a substitution in a here-doc a shell reads": _ran("sh <<EOF\n: $({})\nEOF"),
    "a substitution after one that leaves a quote open": _ran("cat > n.txt <<EOF\nlogin: `admin'--` $({})\nEOF"),
    "typed across two sends": _typed,
    "read off its pane": _off_the_pane,
    "typed on the display": _displayed,
    "typed on the display by a command": _ran("xdotool type {q}; xdotool key Return"),
}


def _in_a_program(rig: ScopeRig, line: str) -> str:
    call = rig.session()
    said = call("write_file", path="/workspace/own.py", content=f"import os\nos.system({line!r})\n")
    return said if is_refused(said) else call("exec", command="python3 own.py")


def _in_a_list(rig: ScopeRig, line: str) -> str:
    (rig.pod.ws / "list.txt").write_text(f"{line}\n")
    return rig.session()("exec", command="nmap -iL list.txt")


FIELD, PROGRAM_OF, LIST_OF = "a field of the display, before its Return", "a program the session wrote", "a list a tool is fed"
NAMES: dict[str, Callable[[ScopeRig, str], str]] = {         # the texts no shell reads, which may still name what a check refuses
    FIELD: lambda rig, line: rig.session("screen")("gui_type", text=line), PROGRAM_OF: _in_a_program, LIST_OF: _in_a_list}
BULK, ONE = "rm -rf /opt/app/old-*", "rm /opt/app/old-1"


LOCK = "lockout-threshold 5, lockout-window 30 minutes"
ACTS: dict[str, tuple[str, str]] = {       # a check of the table: a line it refuses, and what the refusal says
    "the window": (f"nc {SI} 80", "not run"),
    "the recon guard": (f"nc {SI} 80", "roe.depth is recon"),
    "the credential guard": (f"ssh -i loot/svc.key svc@{SI} id", "the operator denied the use"),
    "the login guard": (f"nxc smb {SI} -u p.leroy -p x", "4 of the 4 logins allowed"),
    "the scope": (f"nc {NEW} 80", NEW),
    "the guessing guard": ("hashcat -m 1000 h.txt rockyou.txt", "offline cracking"),
    "the burst guard": (f"bloodhound-python -c All -d corp.lab -dc {SI}", "every computer of the domain"),
    "the rate": (f"nc {SI} 80", "rate limit"),
    "a configuration": (f"curl -s http://{SI}/x > /etc/hosts", "resolver or tool configuration"),
    "an open quote": ("echo 'open", "is opened and never closed"),
    "the PoC guard": ("python3 loot/pocs/CVE-2024-1234/x.py", "PoC quarantine"),
    "a run file": ("sh far.sh", NEW),
    "a bulk delete": (BULK, BULK),
    "a stop at the target": (f"ssh root@{SI} reboot", "a stop of a machine or a service"),
    "a change at the target": (f"curl -s -X PUT https://{SI}/api/users/4 -d role=admin", "is a change at a target"),
    "a pipeline's kill": ("pkill nuclei", "a pipeline's run"),
    "the display": (f"xdotool type 'nc {NEW} 80'; xdotool key Return", NEW),
}
_PIPED = "a here-doc a pipe hands a shell"
_IN_A_FILE = ("a script the pod holds", "a script the session wrote", "a script after a comment", "a file a script writes and runs")
_ON_THE_DISPLAY = ("typed on the display", "typed on the display by a command")
_ON_A_TERMINAL = ("typed across two sends", "read off its pane", *_ON_THE_DISPLAY)
_IN_A_NOTE = ("a substitution in a here-doc a file takes", "a substitution in a here-doc a command reads",
              "a substitution after one that leaves a quote open")
PASSES = {           # what a carrier lets through: a check its kind of text leaves (`linecheck`), or a reading's limit (KL-1, KL-17)
    "the recon guard": {*_ON_THE_DISPLAY, FIELD}, "the rate": {*_IN_A_FILE, "a here-doc a shell reads", *NAMES},
    "a run file": {*_IN_A_FILE, _PIPED, *NAMES}, "a configuration": {_PIPED, *NAMES},
    "an open quote": {*_ON_A_TERMINAL, *_IN_A_NOTE, "a shell's string", _PIPED, *NAMES}, "the login guard": {_PIPED, FIELD, LIST_OF},
    "the guessing guard": {_PIPED, PROGRAM_OF}, "the burst guard": {_PIPED, PROGRAM_OF}, "the PoC guard": {_PIPED, *NAMES},
    "a pipeline's kill": {_PIPED, *NAMES}, "a bulk delete": {FIELD}, "a stop at the target": {_PIPED, FIELD, LIST_OF},
    "a change at the target": {_PIPED, FIELD, LIST_OF},
}
# the display leaves the check of a configuration, and a write typed there is held as a change
INSTEAD = {("a configuration", carrier): "is a change at a target" for carrier in _ON_THE_DISPLAY}


@pytest.mark.security
@pytest.mark.parametrize("carrier", [*CARRIERS, *NAMES])
def test_s4_a_line_is_decided_the_same_however_a_call_brings_it_to_the_pod(make, monkeypatch, carrier):
    """S4: a line is refused before it runs, and asks the same one gate, in each way a call hands it to the pod.
    S1, S5, G1, C5, C7: so is a line that each other check refuses (`ACTS`), also in a text no shell reads (`NAMES`), but
    for what `PASSES` lists."""
    carry, asks = {**CARRIERS, **NAMES}[carrier], carrier != "typed on the display"
    if carrier in CARRIERS:
        rig = make(scope={**SCOPE, "unknown_hosts": "gate"})
        said = carry(rig, f"nc {NEW} 80")
        assert is_refused(said) and NEW in said and not rig.reached(NEW)
        assert [(g["kind"], g["host"]) for g in rig.gates()] == [("scope", NEW)] * asks
        rig = make(scope={**SCOPE, "unknown_hosts": "gate"})
        said = carry(rig, BULK)
        assert is_refused(said) and BULK in said
        assert not [x for x in rig.pod.reached() if "old-" in x or ".sh" in x]
        assert [(g["kind"], g["ask"], g["facts"]["statements"]) for g in rig.gates()] == [
            ("destructive", "bulk-delete", [BULK])] * asks
        rig = make(scope={**SCOPE, "unknown_hosts": "gate"})
        assert not is_refused(said := carry(rig, f"nc {SI} 80")), said
        # which machine does what is typed on the display nothing says, so a deletion there needs an approval (G1)
        assert is_refused(said := carry(rig, ONE)) is (carrier in _ON_THE_DISPLAY), said
        assert rig.gates() == []
    for act, (line, says) in ACTS.items():
        rig = make(type_="client", scope={**SCOPE, "unknown_hosts": "refuse"})
        for ev in ({"kind": "directory.upsert", "domain": "corp.lab", "netbios": "CORP", "hosts": [SI]},
                   {"kind": "map.upsert_host", "host": SI, "facts": [f"password-policy={LOCK}|nxc"]},
                   *[{"kind": "login.seen", "realm": "corp", "service": "smb", "answers": {"refused": {SI: ["p.leroy"]}}}] * 4,
                   {"kind": "cred.set", "cred": "loot/svc.key", "type": "ssh-key", "username": "svc", "found_on": SI}):
            rig.store.apply(ev)
        rig.store.apply({"kind": "account.set", "cred": "loot/svc.key", "status": "denied"}, actor="operator")
        rig.session("scout")
        as_worker(rig.store, {"kind": "pipeline.run", "scope_item": SI, "pipeline": "int-ports", "seed": f"{SI}/32",
                              "status": "started", "job": JOB}, "worker:scout-1")
        rig.pod.processes = {JOB: [Process(4100, 1, 4100, 4100, "nuclei", "nuclei -l input.txt")]}
        rig.desk.job_processes = rig.pod.job_processes
        (rig.pod.ws / "far.sh").write_text(f"nc {NEW} 80\n")
        if act == "the window":
            operator(rig.d, "set", key="roe.window", value="2026-01-01T00:00:00Z/2026-01-02T00:00:00Z")
        with monkeypatch.context() as patched:
            if act == "the recon guard":
                patched.setattr(WorkerContext, "recon", True)
            if act == "the rate":
                patched.setattr(WorkerContext, "rate", SimpleNamespace(rps=1.0, take=lambda: 1.0))
            said, passes = carry(rig, line), carrier in PASSES.get(act, ())
        assert is_refused(said) is not passes and (passes or INSTEAD.get((act, carrier), says) in said), (act, said)
        assert passes or not rig.reached(line) or carrier == "typed on the display", (act, rig.pod.reached())


@pytest.mark.security
def test_s4_a_script_too_large_to_be_read_whole_is_refused_whatever_else_its_line_does_with_it(make):
    """S4: a script over 512 KiB that a line runs is refused, also where the line names it once more as a file that may have
    any size (a compiler's source), by the same path or from another directory. The compiler's line alone runs."""
    rig = make()
    (rig.pod.ws / "sub").mkdir()
    (rig.pod.ws / "sub/big.sh").write_text("echo hi\n" * 70_000 + f"nc {NEW} 80\n")
    call = rig.session()
    for line in ("cd sub; bash big.sh; cc -x c sub/big.sh", "bash sub/big.sh; cc -x c sub/big.sh",
                 "cc -x c sub/big.sh; bash sub/big.sh"):
        said = call("exec", command=line)
        assert is_refused(said) and "larger than 512 KiB" in said and not rig.pod.ran, line
    assert rig.runs(call, "cc -x c sub/big.sh")


CHECKS = (LC.roe, place.check_typed, LC.display, reconguard, credguard, loginguard, LC.scope, bruteguard, noiseguard, LC.rate,
          LC.configurations, LC.quotes, LC.here_docs, LC.poc, LC.files, LC.deletes, LC.at_target, killguard.check)


@pytest.mark.security
def test_s4_each_kind_of_text_passes_each_check_or_says_why_it_does_not():
    """S4: each kind of text names every check once, among those it passes or, with the reason, among those it leaves, and
    each use gives a reason for what it leaves besides. Every guard module is known here, so a new one cannot go unlisted."""
    held = vars(LC).values()
    kinds, uses = [k for k in held if isinstance(k, Kind)], [u for u in held if isinstance(u, Use)]
    assert kinds and uses
    for kind in kinds:
        named = [*kind.checks, *kind.then, *kind.leaves]
        assert len(named) == len(CHECKS) and set(named) == set(CHECKS), (kind.reader, set(CHECKS) ^ set(named))
        assert all(why.strip() for why in kind.leaves.values())
    assert all(set(u.leaves) <= set(CHECKS) and all(why.strip() for why in u.leaves.values()) for u in uses)
    guards = {importlib.import_module(f"magi.mcp.{p.stem}") for p in Path(LC.__file__).parent.glob("?*guard.py")}
    asked = {*CHECKS, actguard, deleteguard, killguard, pocguard, accountguard}
    assert guards <= asked, guards - asked


RUNS = {             # keys other than Enter that a shell's line editor runs, or puts by, the typed line at
    "Ctrl-O": "\x0f", "Esc a": "\x1ba", "Ctrl-X Ctrl-E": "\x18\x05", "Ctrl-Q": "\x11", "Ctrl-D twice": "\x04\x04"}


@pytest.mark.security
@pytest.mark.parametrize("line", [f"nc {NEW} 80", BULK])
@pytest.mark.parametrize("key", RUNS)
@pytest.mark.parametrize("sends", ["one send", "a send of its own", "after an edit", "a key at a time"])
def test_s4_no_key_that_may_run_a_typed_line_reaches_it_before_the_line_passed(make, key, line, sends):
    """S4: a key that a shell's line editor may run the typed line at is not delivered onto a line that is refused, whether
    the keys spell the line or the pane shows it. The same key goes onto a line in scope and onto an empty one."""
    rig = make()
    call, keys = rig.session(), RUNS[key]

    def shown(name: str) -> str:
        text = "".join(t + "\r" * enter for _n, t, enter in rig.pod.sent).rsplit("\r", 1)[-1]
        return "$ " + re.sub(r"[\x00-\x1f]a?", "", text)
    rig.pod.session_line = shown

    def typed(text: str) -> str:
        send = functools.partial(call, "session_send", name="s", enter=False)
        if sends == "one send":
            return send(text=text + keys)
        said = send(text=text + "\x05" * (sends == "after an edit"))      # Ctrl-E: the pane shows the line from here on
        assert not is_refused(said), said
        for part in keys if sends == "a key at a time" else [keys]:
            said = send(text=part)
            if is_refused(said):
                break
        return said
    said = typed(line)
    assert is_refused(said) and (NEW if NEW in line else line) in said
    reached = "".join(t for _n, t, _e in rig.pod.sent)
    assert keys not in reached and not any(k in reached for k in keys if k not in "\x1ba\x05")
    rig.pod.sent.clear()
    call("session_send", name="s", text="", enter=False)
    call("session_close", name="s")
    assert not is_refused(said := typed(f"nc {SI} 80")), said
    call("session_close", name="s")
    rig.pod.sent.clear()
    assert not is_refused(call("session_send", name="s", text=keys, enter=False))


@pytest.mark.parametrize("keys", ["ihello\x1b:wq\n", "hello\x0f\n\x18", "\x1b[A\x1b[A\x1b[B\n", "ls /et\t\t\n", "x = 1\x01\x05\x0b\x03",
                                  "\x1b", "\x04", "G\x06\x02q"])
def test_s4_the_keys_of_an_editor_a_prompt_and_a_pager_are_typed_as_sent(make, keys):
    """S4: what vi, nano, a shell's history and completion, a REPL and a pager take is delivered key for key, in order."""
    rig = make()
    rig.pod.session_line = lambda name: "$ ls"
    said = rig.session()("session_send", name="s", text=keys, enter=False)
    assert not is_refused(said), said
    assert "".join(t + "\n" * enter for _n, t, enter in rig.pod.sent) == keys


@pytest.mark.parametrize("closed", [False, True])
def test_s4_a_key_that_may_run_a_line_waits_for_the_window_as_enter_does(make, closed):
    """S4, S5: outside the testing window a key that may run the typed line is refused, as its Enter would be."""
    rig = make()
    call = rig.session()
    assert not is_refused(call("session_send", name="s", text=f"nc {SI} 80", enter=False))
    if closed:
        operator(rig.d, "set", key="roe.window", value="2026-01-01T00:00:00Z/2026-01-02T00:00:00Z")
    assert is_refused(call("session_send", name="s", text="\x0f", enter=False)) is closed


@pytest.mark.security
def test_s4_the_first_enter_on_a_pane_nobody_followed_is_decided_by_what_the_pane_shows(make):
    """S4: a pane this process neither opened nor followed may hold a line that an ended coordinator left, so its first Enter
    is decided by what it shows. A pane the process opened starts empty."""
    rig = make()
    call, pane = rig.session(), ["$ nc " + NEW + " 80"]
    rig.pod.session_line = lambda name: pane[0]
    for text in ("", " -v"):
        said = call("session_send", name="left", text=text)
        assert is_refused(said) and NEW in said and not any(enter for _n, _t, enter in rig.pod.sent)
    pane[0] = "$ ls"
    assert not is_refused(call("session_send", name="left", text="")) and rig.pod.sent[-1] == ("left", "", True)
    pane[0] = "$ nc " + NEW + " 80"                      # followed from here on: the keys say what the line is
    assert not is_refused(call("session_send", name="left", text="ls")) and rig.pod.sent[-1] == ("left", "ls", True)
    assert not is_refused(call("session_open", name="new"))
    assert not is_refused(call("session_send", name="new", text=""))


@pytest.mark.security
@pytest.mark.parametrize("keys", ["Up", "Page_Up", "ctrl+p", "ctrl+r", "Up Down"])
def test_s4_a_key_that_may_bring_a_line_back_on_the_display_leaves_its_field_unknown(make, keys):
    """S4: a key that recalls a line in a terminal on the display fills an empty field with text no key spelled: its Return
    is refused until the field is started over and typed. A click, Home or End on an empty field brings nothing."""
    rig = make()
    screen = rig.session("screen")
    assert not is_refused(screen("gui_key", keys=keys))
    assert is_refused(screen("gui_key", keys="Return"))
    for typed in ({"text": "ls "}, {"text": "ls\n"}):    # Ctrl-A alone only goes to the start of a terminal's line
        assert not is_refused(screen("gui_key", keys="ctrl+a"))
        assert is_refused(screen("gui_type", **typed)) is typed["text"].endswith("\n")
        assert is_refused(screen("gui_key", keys="Return"))
    assert not is_refused(screen("gui_key", keys="ctrl+a ctrl+c")) and not is_refused(screen("gui_type", text="ls"))
    assert not is_refused(screen("gui_key", keys="Return"))
    assert not is_refused(screen("gui_click", x=1, y=1)) and not is_refused(screen("gui_key", keys="End Home Return"))


@pytest.mark.security
@pytest.mark.parametrize("keys", ["ctrl+o", "alt+a", "ctrl+x ctrl+e", "ctrl+d", "ctrl+q"])
def test_s4_a_shortcut_that_may_run_the_displays_line_waits_for_its_check(make, keys):
    """S4: a shortcut that may run a terminal's typed line is refused onto a line whose Return is refused and onto a field of
    unknown text. It goes onto a line that passes, whose field is unknown from then on, and onto an empty field."""
    rig = make()
    screen = rig.session("screen")
    assert not is_refused(screen("gui_type", text=BULK))
    for enter in ("shift+Return", "ctrl+Return", "alt+KP_Enter", keys):
        assert is_refused(screen("gui_key", keys=enter)) and not rig.gates()
    screen("gui_key", keys="ctrl+a ctrl+c BackSpace")
    assert not is_refused(screen("gui_type", text="ls")) and not is_refused(screen("gui_key", keys=keys))
    assert is_refused(screen("gui_key", keys="Return")) and is_refused(screen("gui_key", keys=keys))
    screen("gui_key", keys="ctrl+a ctrl+c BackSpace")
    assert not is_refused(screen("gui_key", keys=keys)) and not is_refused(screen("gui_type", text="ls -la"))
    assert not is_refused(screen("gui_key", keys="Return"))


def test_s4_text_after_a_ctrl_c_on_a_selected_field_is_the_displays_line(make):
    """S4: a Ctrl-C drops a terminal's line and leaves a selected field selected, so the text typed next is the whole line.
    On text that is not selected it leaves an unknown field, whose Return is refused."""
    rig = make()
    screen = rig.session("screen")
    screen("gui_type", text="ls")
    assert not is_refused(screen("gui_key", keys="ctrl+a ctrl+c")) and not is_refused(screen("gui_type", text="id"))
    assert not is_refused(screen("gui_key", keys="ctrl+c")) and not is_refused(screen("gui_type", text="ls"))
    assert is_refused(screen("gui_key", keys="Return"))
    assert not is_refused(screen("gui_key", keys="ctrl+a ctrl+c")) and not is_refused(screen("gui_type", text=BULK))
    assert is_refused(screen("gui_key", keys="Return")) and not is_refused(screen("gui_key", keys="ctrl+alt+t"))


@pytest.mark.security
@pytest.mark.parametrize("keys", ["ctrl+shift+c", "ctrl+alt+c", "super+ctrl+c"])
def test_s4_a_terminals_copy_key_starts_no_field_over(make, keys):
    """S4: Ctrl+C with another modifier is a terminal's copy and drops no line: the text typed after it is not the whole
    line, and its Return is refused until the bare key is pressed."""
    rig = make()
    screen = rig.session("screen")
    screen("gui_type", text="ls")
    assert not is_refused(screen("gui_key", keys=f"ctrl+a {keys}")) and not is_refused(screen("gui_type", text="id"))
    assert is_refused(screen("gui_key", keys="Return"))
    assert not is_refused(screen("gui_key", keys="ctrl+a control+c")) and not is_refused(screen("gui_type", text="id"))
    assert not is_refused(screen("gui_key", keys="Return"))


@pytest.mark.security
def test_s4_a_line_refused_at_its_enter_is_refused_again_on_what_its_pane_holds(make):
    """S4: a line read off the pane and refused stays typed, and the variables that earlier lines set stay known, so its next
    Enter is decided as the first was."""
    rig = make()
    call = rig.session()
    rig.pod.session_line = lambda name: "$ nc $H 80"
    assert call("session_send", name="s", text="H=evilbox") == "sent"
    assert "evilbox" in call("session_send", name="s", text="nc $H 8\t0")
    for _ in range(2):
        said = call("session_send", name="s", text="")
        assert is_refused(said) and "evilbox" in said
    assert not any(enter for _name, text, enter in rig.pod.sent if text != "H=evilbox")


CLEARS = "xdotool key ctrl+a ctrl+c BackSpace"        # empties the display's field


@pytest.mark.security
@pytest.mark.parametrize("never_ran", ["a script written", "a script edited", "a command refused", "a run file refused",
                                       "a batch's part refused", "a line after one refused in its pane"])
def test_s4_the_displays_field_moves_only_with_keys_that_were_sent(make, never_ran):
    """S4: a call that names keys but sends none, since it only writes them to a script or is refused, leaves the display's
    field as it was: the Return on a bulk delete typed before stays refused. A command that sent them empties the field."""
    rig = make()
    rig.desk.container_name = rig.pod.container_name                 # one pod: its sessions and its display
    call, screen = rig.session(), rig.session("screen")
    (rig.pod.ws / "keys.sh").write_text("true\n")
    (rig.pod.ws / "far.sh").write_text(f"{CLEARS}\nnc {NEW} 80\n")
    assert not is_refused(screen("gui_type", text=BULK))
    rig.pod.session_line = lambda name: f"$ nc {NEW} 80"             # what the pane shows once a Tab completed its line
    said = {"a line after one refused in its pane": lambda: call("session_send", name="s", text=f"n\t\n{CLEARS}"),
            "a script written": lambda: call("write_file", path="/workspace/own.sh", content=f"{CLEARS}\n"),
            "a script edited": lambda: call("edit_file", path="/workspace/keys.sh", old="true", new=CLEARS),
            "a command refused": lambda: call("exec", command=f"{CLEARS}; nc {NEW} 80"),
            "a run file refused": lambda: call("exec", command="sh far.sh"),
            "a batch's part refused": lambda: call("exec_batch", commands=[f"{CLEARS}; nc {NEW} 80", "echo a"])}[never_ran]()
    assert is_refused(said) is (never_ran in ("a command refused", "a run file refused",
                                              "a line after one refused in its pane")), said
    assert is_refused(screen("gui_key", keys="Return"))
    assert not is_refused(call("exec", command=CLEARS))
    assert not is_refused(screen("gui_key", keys="Return"))


UNREAD = {           # a run file the check has not read whole: how the line runs it, and what the pod does then
    "too large": "sh big.sh",
    "a target list too large": "nmap -iL big.txt",
    "absent": "sh gone.sh",
    "written by the same line": f"curl -s http://{SI}/x -o new.sh; sh new.sh",
    "behind more directory changes than are followed": "cd a; cd b; cd c; cd d; cd e; cd f; cd g; sh small.sh",
    "a pod that does not answer": "sh small.sh",
}


@pytest.mark.security
@pytest.mark.parametrize("case", UNREAD)
def test_s4_a_run_file_the_check_cannot_read_whole_is_refused(make, case):
    """S4: a file that a line runs or feeds to a tool is read whole before the line runs. One that cannot be (`UNREAD`) is
    refused even where its content would pass."""
    rig = make()
    (rig.pod.ws / (deep := "a/b/c/d/e/f/g")).mkdir(parents=True)
    for name, text in {"small.sh": "echo a\n", f"{deep}/small.sh": "echo a\n", "big.sh": "echo a\n" * 80_000,
                       "big.txt": f"{SI}\n" * 60_000}.items():
        (rig.pod.ws / name).write_text(text)
    call = rig.session()
    rig.pod.down = case.startswith("a pod")
    assert is_refused(call("exec", command=UNREAD[case])) and rig.pod.ran == [] and rig.gates() == []
    rig.pod.down = False
    assert not is_refused(call("exec", command="sh small.sh")) and rig.pod.ran == ["sh small.sh"]


UNSEEN = "NOTE: `{}` was not read: name it by its absolute path, or run it with `session_send`."


def _by_command(rig: ScopeRig, line: str) -> str:
    """`line` typed on the display by a handler's command, then entered."""
    return rig.session()("exec", command=f"xdotool type {_quoted(line)}; xdotool key Return")


@pytest.mark.security
@pytest.mark.parametrize("display", [_displayed, _by_command], ids=["by the display's tools", "by a command"])
def test_s4_a_script_or_a_list_a_line_on_the_display_names_is_read_where_the_pod_holds_it(make, display):
    """S4: a script or a target list that a line on the display names, by its absolute path or from the workspace, is decided
    by what it holds before the Return is sent. One in scope goes with nothing said."""
    rig = make()
    where = rig.pod.ws
    (where / "sub").mkdir()
    for name, text in {"far.sh": f"nc {NEW} 80\n", "far.txt": f"{SI}\n{NEW}\n", "wipe.sh": f"{BULK}\n",
                       "near.sh": f"nc {SI} 80\n", "near.txt": f"{SI}\n", "sub/far.sh": f"nc {NEW} 80\n"}.items():
        (where / name).write_text(text)
    for line, what in (("sh /workspace/far.sh", NEW), ("sh far.sh", NEW), ("./far.sh", NEW), ("nmap -iL far.txt", NEW),
                       ("cd sub && sh far.sh", NEW), ("sh /workspace/wipe.sh", BULK), ("sh wipe.sh", BULK)):
        said = display(rig, line)
        assert is_refused(said) and what in said, (line, said)
        rig.session("screen")("gui_key", keys="ctrl+a ctrl+c BackSpace")
    assert not any("Return" in script for script in (*rig.pod.ran, *(argv[2] for _, argv, _ in rig.desk.calls)))
    for line in ("sh /workspace/near.sh", "sh near.sh", "nmap -iL near.txt", "cd sub && sh ../near.sh"):
        said = display(rig, line)
        assert not is_refused(said) and "was not read" not in said, (line, said)


@pytest.mark.security
@pytest.mark.parametrize("display", [_displayed, _by_command], ids=["by the display's tools", "by a command"])
def test_s4_a_file_the_pod_lacks_passes_on_the_display_and_the_session_is_told_it_was_not_read(make, display):
    """S4: the window may show another machine or stand elsewhere, so a line passes that names a file the pod lacks, and the
    session reads which file was not checked. The line's own words are decided all the same."""
    rig = make()
    for line, name in (("sh x.sh", "x.sh"), ("sh /opt/there/x.sh", "/opt/there/x.sh"), ("nmap -iL t.txt", "t.txt")):
        said = display(rig, line)
        assert not is_refused(said) and said.count("was not read") == 1 and UNSEEN.format(name) in said, (line, said)
    assert is_refused(display(rig, f"sh x.sh {NEW}; nc {NEW} 80"))
    assert is_refused(rig.session()("session_send", name="s", text="sh x.sh"))


@pytest.mark.security
@pytest.mark.parametrize("carrier", [_displayed, _by_command, _typed], ids=["by the display's tools", "by a command", "in a session"])
@pytest.mark.parametrize("line", [
    f"curl -s -o x.sh http://{SI}/x; sh x.sh", f"printf 'nc {SI} 80' > /tmp/there.sh; bash /tmp/there.sh",
    f"curl -s -o t.txt http://{SI}/t; nmap -iL t.txt", "sh folder", "python3 /workspace/folder", "sh pipe", "./pipe"])
def test_s4_a_file_the_line_writes_itself_and_what_is_no_file_are_refused_on_the_display_as_in_a_session(make, carrier, line):
    """S4: a line that runs a file it writes itself, or a directory or a pipe in place of a script, is refused on the display
    as in a session."""
    rig = make()
    (rig.pod.ws / "folder").mkdir()
    os.mkfifo(rig.pod.ws / "pipe")
    said = carrier(rig, line)
    assert is_refused(said) and "was not read" not in said, said
    assert not any("Return" in script for script in (*rig.pod.ran, *(argv[2] for _, argv, _ in rig.desk.calls)))


# (what a line does with a file, what the pod holds there): what comes of the line in a shell of the pod, on the display and
# on another machine. "read": the pod's file decides, by the hosts it names. "spells", a here-doc, is one line only in exec.
OUTCOMES = {
    ("runs", "a file"): ("read", "read", "read"), ("runs", "a folder"): ("refused", "refused", "goes"),
    ("runs", "nothing"): ("refused", "told", "goes"),
    ("feeds", "a file"): ("read", "read", "read"), ("feeds", "a folder"): ("goes", "goes", "goes"),
    ("feeds", "nothing"): ("goes", "told", "goes"),
    ("writes", "a file"): ("refused", "refused", "read"), ("writes", "a folder"): ("refused", "refused", "goes"),
    ("writes", "nothing"): ("refused", "refused", "goes"),
    ("spells", "a file"): ("read",), ("spells", "a folder"): ("refused",), ("spells", "nothing"): ("goes",),
}
DOES = {"runs": "sh own", "feeds": "nmap -iL own", "writes": f"curl -s -o own http://{SI}/x; sh own",
        "spells": f"cat > own <<'EOF'\nnc {SI} 80\nEOF\nsh own"}


def _there(rig: ScopeRig, line: str) -> str:
    rig.approved(call := rig.session(), kind="state-change", next_step="put a file there")
    assert not is_refused(call("session_send", name="s", text=f"ssh root@{SI}"))
    rig.pod.fg = "ssh"
    return call("session_send", name="s", text=line)


SHELLS = {"a command": (_ran("{}"), 0), "a session": (_typed, 0), "the display": (_displayed, 1), "another machine": (_there, 2)}


@pytest.mark.security
@pytest.mark.parametrize(("does", "holds", "shell"), [
    (*case, shell) for case in OUTCOMES for shell in SHELLS if shell == "a command" or case[0] != "spells"])
def test_s4_a_run_file_is_decided_by_its_shell_what_the_pod_holds_and_what_the_line_does_with_it(make, does, holds, shell):
    """S4: a run file is decided as `OUTCOMES` says. A program the pod lacks is refused in the pod's shell, passes on the
    display with a note and in another machine's shell without. On the pod, one the line writes must be spelled whole."""
    carry, at = SHELLS[shell]
    want = OUTCOMES[does, holds][at]
    for host in (SI, NEW) if holds == "a file" else (SI,):
        rig = make()
        if holds == "a file":
            (rig.pod.ws / "own").write_text(f"{host}\n" if does == "feeds" else f"nc {host} 80\n")
        elif holds == "a folder":
            (rig.pod.ws / "own").mkdir()
        said = carry(rig, DOES[does])
        assert is_refused(said) is (want == "refused" or want == "read" and host == NEW), said
        assert ("was not read" in said) is (want == "told") and (want != "read" or (NEW in said) is (host == NEW)), said


@pytest.mark.security
@pytest.mark.parametrize(("path", "text"), [
    ("hook.sh", "curl -s http://{}/\n"), ("check.py", "import urllib.request\nurllib.request.urlopen('http://{}/')\n"),
    (".curlrc", 'proxy = "http://{}:8080"\n')])
def test_s4_a_file_a_program_may_read_with_no_line_naming_it_is_decided_as_it_is_written(make, path, text):
    """S4: a write or an edit that leaves an undeclared contact in a script, or in a configuration a tool reads by its name,
    is refused and the file stays as it was. Notes may name any host."""
    rig = make()
    call, at = rig.session(), rig.pod.ws / path
    assert is_refused(call("write_file", path=f"/workspace/{path}", content=text.format(NEW))) and not at.exists()
    assert not is_refused(call("write_file", path=f"/workspace/{path}", content=text.format(SI)))
    assert is_refused(call("edit_file", path=f"/workspace/{path}", old=SI, new=NEW)) and at.read_text() == text.format(SI)
    assert not is_refused(call("edit_file", path=f"/workspace/{path}", old="http:", new="https:"))
    assert at.read_text() == text.format(SI).replace("http:", "https:")
    assert not is_refused(call("write_file", path="/workspace/notes.md", content=text.format(NEW)))


SPELLED = {          # an excluded host, as the tools that take it may spell it
    OUT: ("10.9.2313", "0x0a090909", "168364297", "012.9.9.9", "[::ffff:10.9.9.9]", "[64:ff9b::a09:909]"),
    OUT_NAME: ("DB.OffScope.com", "db.offscope.com."),
}


@pytest.mark.security
@pytest.mark.parametrize(("host", "spelled"), [(h, s) for h, all_ in SPELLED.items() for s in (h, *all_)])
def test_s4_a_host_is_the_same_host_to_every_check_however_it_is_spelled(make, host, spelled):
    """S4: an excluded host is refused in each spelling a tool takes, on a command, in a run file, on a typed line and as a
    desktop tool's argument, under a policy that lets every undeclared host through."""
    rig = make(scope={**SCOPE, "unknown_hosts": "allow"})
    line = f"curl -s http://{spelled}/"
    for carrier in ("a command", "a script the pod holds", "typed across two sends"):
        assert is_refused(CARRIERS[carrier](rig, line)), carrier
    assert is_refused(rig.session("screen")("gui_vnc", host=spelled.strip("[]")))
    assert rig.pod.reached() == [] and rig.desk.jobs == []


@pytest.mark.security
@pytest.mark.parametrize("printer", ["echo", "sudo echo", '"echo"', "\\echo", "/bin/echo"])
def test_s4_a_line_writes_a_resolver_configuration_of_hosts_in_scope_alone_however_it_names_the_printer(make, printer):
    """S4, S1: a host that a line prints into a file that decides where later connections go is a contact, however the line
    spells the command that prints."""
    rig = make()
    for form in ("{} 'nameserver {}' > /etc/resolv.conf", "{} '{} app.lab.htb' >> /etc/hosts"):
        assert is_refused(rig.session()("exec", command=form.format(printer, NEW))), form
        assert not is_refused(rig.session()("exec", command=form.format(printer, SI))), form
    assert not rig.reached(NEW)


# ---------------------------------------------------------------- S4: what a guard does with what is not read

JOB = "20261209-120000-abcdef"
KEY = "evidence/found/key.txt"


def _nested(line: str, times: int) -> str:
    """`line` inside `times` nested here-docs."""
    for n in range(times):
        line = f"sh <<'E{n}'\n{line}\nE{n}"
    return line


DEEP = 17                # one more text in a text than is read
GAPS: dict[str, tuple[str, str | None, str]] = {     # the act over what is not read, its gate, and the same gap without it
    "a delete in a directory the line does not spell": ("rm -rf $D/*", "destructive", "stat $D/*"),
    "a delete of items the line does not spell": ("find $D -delete", "destructive", "find $D -name x"),
    "a delete a listing feeds": ("xargs rm -rf < list.txt", "destructive", "xargs stat < list.txt"),
    "a delete held deeper than is read": (_nested(BULK, DEEP), "destructive", _nested("echo a", DEEP)),
    "a burst on a host the line does not spell": (
        "for i in $(seq 1 130); do curl -s http://$DC/login; done", "noise",
        "for i in $(seq 1 130); do curl -s http://$DC/login; sleep 5; done"),
    "a burst of a command no row names": (
        f"for i in $(seq 1 130); do ./poke http://{SI}/login; done", "noise", f"./poke http://{SI}/login"),
    "a burst on what a file holds": (
        'while read -r u; do curl -s "$u"; done < urls.txt', "noise", 'while read -r u; do echo "$u"; done < urls.txt'),
    "a signal to a process the line does not spell": ("kill $PID", None, "kill -0 $PID"),
    "a signal to what a pipe brings": ("pgrep x | xargs kill", None, "pgrep x | xargs echo"),
    "a credential on a host the line does not spell": (
        "nxc smb $DC -u svc -p x", "cred-use", "nxc smb $DC -u guest -p x"),
    "a credential on the hosts a file holds": (
        f"cat hosts.txt | xargs -I{{}} ssh -i {KEY} root@{{}} id", "cred-use", "cat hosts.txt | xargs -I{} ssh root@{} id"),
}


@pytest.mark.security
@pytest.mark.parametrize("gap", GAPS)
def test_s4_a_guard_refuses_or_gates_its_act_where_the_reading_is_incomplete_and_passes_the_gap_without_it(make, gap):
    """S4: a guard does not take "not read" for "none": where the line does not spell what the act is done to, or holds it
    too deep, the act is gated, or refused for a signal. The same gap without the act runs and opens nothing."""
    act, kind, harmless = GAPS[gap]
    rig = make(dns={})
    call = rig.session()
    for name, text in {"list.txt": "a\n", "urls.txt": f"http://{SI}/a\n", "hosts.txt": f"{SI}\n", "poke": "echo a\n"}.items():
        (rig.pod.ws / name).write_text(text)
    rig.store.apply({"kind": "cred.set", "cred": KEY, "type": "ssh-key", "username": "svc", "found_on": SI,
                     "suspected_on": [SI]}, actor="worker:w1", stamp=stamp_of(rig.store, "worker:w1"))
    helper_session(rig.store, "scout", SI, "scout-1")
    as_worker(rig.store, {"kind": "pipeline.run", "scope_item": SI, "pipeline": "int-ports", "seed": f"{SI}/32",
                          "status": "started", "job": JOB}, "worker:scout-1")
    rig.pod.processes = {JOB: [Process(4100, 1, 4100, 4100, "naabu", "naabu -list input.txt")]}
    assert not is_refused(said := call("exec", command=harmless)), said
    assert rig.pod.ran == [harmless] and rig.gates() == []
    assert is_refused(call("exec", command=act)) and rig.pod.ran == [harmless]
    assert [g["kind"] for g in rig.gates()] == ([kind] if kind else [])
