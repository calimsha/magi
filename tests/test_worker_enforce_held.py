"""Scope enforcement of a target the scope order holds back behind a repository: what a repository session is refused
and when the order is lifted."""
import copy

import pytest
from fixtures import scope_order as SO
from fixtures.frozen import frozen_cfg
from fixtures.pod import DirPod, stub_pod_network
from fixtures.worker import caller, context_of, mcp_over, ran, refused_text, tool_text

from magi.exec.scope import HELD
from magi.exec.service import ExecService
from magi.mcp.worker import OUT_DENIED, OUT_UNREAD
from magi.state import EventStore

LIVE_ADDR = "203.0.113.7"          # what the pod resolves the held target's host to


def _held_world(tmp_path, monkeypatch, *live, type_: str = "lab", mode: str = "supervised", out: tuple[str, ...] = ()):
    """(store, pod, session) over `scope_order.ordered` with its `live` entries, the held host at `LIVE_ADDR`;
    `session(si, role, cfg)` gives the tools of one worker session over `pod`."""
    stub_pod_network(monkeypatch, dns={SO.LIVE_HOST: ({LIVE_ADDR}, "")})
    d = SO.ordered(tmp_path / "eng", *live, type_=type_, mode=mode, out=out)
    st = EventStore(d)
    (tmp_path / "pod").mkdir(parents=True)
    pod = DirPod(tmp_path / "pod")

    def session(si: str = SO.SURFACE, role: str = "handler", cfg: dict | None = None):
        return caller(mcp_over(context_of(d, role, scope_item=si, store=st, cfg=cfg), pod))
    return st, pod, session


def _held_back(text: str) -> bool:
    """`text` refuses a destination as held back by the scope order (`held_refusal`), not as excluded and not as one
    the check could not compare."""
    return (text.startswith("REFUSED: ") and HELD in text and " waits for " in text
            and OUT_DENIED not in text and OUT_UNREAD not in text)


def _untouched(st: EventStore, pod: DirPod) -> bool:
    """Nothing reached the pod, no gate is open and no scope rule was added."""
    return pod.ran == [] and st.state["gates"]["open"] == [] and not st.state.get("scope_rules")


def _unread_refusal(text: str, named: str, unread: str = "it") -> bool:
    """`text` refuses `named` as a destination the check could not compare with the held targets, the pod not having
    said what `unread` resolves to (`it`: `named` itself), and not as held."""
    return (text.startswith(f"REFUSED: {OUT_UNREAD}: {named} cannot be compared with the targets {HELD}: ")
            and f"the pod could not be asked what {unread} resolves to. " in text and " waits for " not in text)


@pytest.mark.parametrize("mode", ["supervised", "ctf"])
def test_a_repository_session_is_refused_what_the_pod_cannot_say_the_held_target_covers(tmp_path, monkeypatch, mode):
    """While the pod cannot resolve the held host, an address, or a name not known to resolve to nothing, is refused as
    uncompared rather than held. A session on the target's own row runs the same lines."""
    st, pod, session = _held_world(tmp_path, monkeypatch, mode=mode)
    stub_pod_network(monkeypatch).silent = True
    call = session()
    assert _unread_refusal(refused_text(call("exec", command=f"curl http://{LIVE_ADDR}/")), LIVE_ADDR, SO.LIVE_HOST)
    assert _unread_refusal(refused_text(call("exec", command="curl -sI https://pypi.org/simple/")), "pypi.org")
    for command in (f"curl https://{SO.LIVE_HOST}/", f"curl http://{LIVE_ADDR}/ https://{SO.LIVE_HOST}/"):
        assert _held_back(refused_text(call("exec", command=command))), command
    assert _untouched(st, pod)
    stub_pod_network(monkeypatch, dns={"pypi.org": ({"198.51.100.20"}, "")}).unanswered = frozenset({SO.LIVE_HOST})
    call = session()
    text = refused_text(call("exec", command="curl -sI https://pypi.org/simple/"))
    assert _unread_refusal(text, "pypi.org", SO.LIVE_HOST), text
    assert _held_back(refused_text(call("exec", command=f"curl https://{SO.LIVE_HOST}/")))
    assert _untouched(st, pod)
    ran(call, pod, "curl -sI https://files.pythonhosted.org/x")
    live = session(SO.LIVE)
    for command in (f"curl https://{SO.LIVE_HOST}/", "curl -sI https://pypi.org/simple/"):
        ran(live, pod, command)
    st, pod, session = _held_world(tmp_path / "excluding", monkeypatch, mode=mode, out=("192.0.2.9",))
    stub_pod_network(monkeypatch).silent = True
    text = refused_text(session()("exec", command=f"curl -sI https://pypi.org/simple/ https://{SO.LIVE_HOST}/"))
    assert _held_back(text) and _untouched(st, pod), text


def test_advisory_fetch_reads_no_host_the_scope_admits_that_it_cannot_compare_or_that_resolves_into_an_exclusion(
        tmp_path, monkeypatch):
    """advisory_fetch is refused a read-only host also in scope.in that cannot be compared with the held target, or
    resolves to it or into scope.out; a read-only host the scope does not name is fetched."""
    both, plain = "cert-portal.siemens.com", "api.msrc.microsoft.com"
    answers: dict[str, set[str]] = {both: {"198.51.100.20"}}
    st, pod, session = _held_world(tmp_path, monkeypatch, SO.live_after(), {"kind": "host", "value": both},
                                   out=("192.0.2.9",))
    monkeypatch.setattr(ExecService, "resolve_many",
                        lambda self, names: {n: (set(answers[n]), "") for n in names if n in answers})
    cfg = copy.deepcopy(frozen_cfg())
    cfg["pods"] = {**(cfg.get("pods") or {}), "advisory_read_hosts": [both, plain]}
    fetched: list[str] = []
    monkeypatch.setattr(pod, "sh", lambda script, *, args=(), stdin=None: (fetched.append(args[0]) or (0, "200 \n", "")))

    def fetch(host: str) -> str:
        return tool_text(session(role="cve", cfg=cfg)("advisory_fetch", url=f"https://{host}/x"))

    assert _unread_refusal(fetch(both), both, SO.LIVE_HOST)
    answers[SO.LIVE_HOST] = {LIVE_ADDR}
    answers[both] = {LIVE_ADDR}
    assert _held_back(fetch(both))
    answers[both] = {"192.0.2.9"}
    text = fetch(both)
    assert text.startswith(f"REFUSED: {OUT_DENIED}: {both} resolves to 192.0.2.9"), text
    del answers[both]
    text = fetch(both)
    assert text.startswith(f"REFUSED: {OUT_UNREAD}: {both} cannot be compared with scope.out"), text
    assert fetched == [] and _untouched(st, pod)
    answers[both] = {"198.51.100.20"}
    assert fetch(both) == "[http 200]\n"
    answers.clear()
    assert fetch(plain) == "[http 200]\n"
    assert fetched == [f"https://{both}/x", f"https://{plain}/x"]


def test_a_repository_sessions_gate_request_naming_the_held_target_opens_no_gate_but_an_operator_question(tmp_path,
                                                                                                         monkeypatch):
    """A gate request from a repository session that names the held target, in its host or in its next step, is
    refused as held and opens no gate; an operator question about the target opens its gate."""
    st, pod, session = _held_world(tmp_path, monkeypatch)
    call = session()
    for request in ({"kind": "active-interaction", "next_step": f"run the plan against https://{SO.LIVE_HOST}/login"},
                    {"kind": "scope", "host": SO.LIVE_HOST, "next_step": "reproduce the audit's findings live"}):
        assert _held_back(refused_text(call("gate_request", **request))), request
    assert _untouched(st, pod)
    asked = tool_text(call("gate_request", kind="operator", next_step=f"does {SO.LIVE_HOST} run PHP 8?"))
    assert asked.startswith("parked") and [g["kind"] for g in st.state["gates"]["open"]] == ["operator"]


def test_a_repository_session_writes_a_file_naming_the_held_target_and_no_line_runs_it(tmp_path, monkeypatch):
    """A repository session writes a script or a program naming the held target, and a line that runs either is
    refused as held, nothing run; a file naming a scope.out host is still refused at its write."""
    st, pod, session = _held_world(tmp_path, monkeypatch, out=("old.acme-corp.com",))
    call = session()
    for path, content, line in (
            ("/workspace/poc.sh", f"curl -s https://{SO.LIVE_HOST}/login\n", "bash poc.sh"),
            ("/workspace/poc.py", f"import urllib.request\nurllib.request.urlopen('https://{SO.LIVE_HOST}/')\n",
             "python3 poc.py")):
        assert not tool_text(call("write_file", path=path, content=content)).startswith("REFUSED"), path
        assert _held_back(refused_text(call("exec", command=line))), line
    assert _untouched(st, pod)
    text = refused_text(call("write_file", path="/workspace/old.sh", content="curl -s https://old.acme-corp.com/\n"))
    assert OUT_DENIED in text and not (pod.ws / "old.sh").exists()


def test_an_exclusion_keeps_its_precedence_over_the_order_and_a_gate_request_is_still_refused_as_held(tmp_path,
                                                                                                       monkeypatch):
    """An exclusion covering the held target or its address wins over the order for a command, while an
    active-interaction gate request naming it is still refused as held."""
    st, pod, session = _held_world(tmp_path, monkeypatch)
    call = session()
    step = f"May I test https://{SO.LIVE_HOST}/?"
    for denied in (LIVE_ADDR, SO.LIVE_HOST):
        st.apply({"kind": "scope.rule", "host": denied, "action": "deny"}, actor="operator")
        text = refused_text(call("exec", command=f"curl https://{SO.LIVE_HOST}/"))
        assert text.startswith(f"REFUSED: {OUT_DENIED}") and HELD not in text, denied
        step_refused = refused_text(call("gate_request", kind="active-interaction", next_step=step))
        assert _held_back(step_refused), denied
    assert pod.ran == [] and st.state["gates"]["open"] == []


def test_a_repository_rows_cve_helper_reads_no_held_target_among_its_read_only_advisory_hosts(tmp_path, monkeypatch):
    """A cve helper on the repository's surface whose read-only advisory hosts name the held target is refused it as
    held by advisory_fetch, nothing fetched, while another read-only advisory host is fetched."""
    st, pod, session = _held_world(tmp_path, monkeypatch)
    cfg = copy.deepcopy(frozen_cfg())
    cfg["pods"] = {**(cfg.get("pods") or {}), "advisory_read_hosts": [SO.LIVE_HOST, "cert-portal.siemens.com"]}
    fetched: list[str] = []
    monkeypatch.setattr(pod, "sh", lambda script, *, args=(), stdin=None: (fetched.append(args[0]) or (0, "200 \n", "")))
    call = session(role="cve", cfg=cfg)
    assert _held_back(refused_text(call("advisory_fetch", url=f"https://{SO.LIVE_HOST}/advisory.json")))
    assert fetched == [] and _untouched(st, pod)
    tool_text(call("advisory_fetch", url="https://cert-portal.siemens.com/x"))
    assert fetched == ["https://cert-portal.siemens.com/x"]


def test_a_local_instance_the_order_holds_back_is_refused_to_a_repository_session_and_the_rest_pass(tmp_path,
                                                                                                     monkeypatch):
    """On a code audit, a local instance ordered after the repository whose code it runs is refused to the
    repository's session as held, while another local instance and a host of its egress profile pass."""
    held, other = "http://10.77.0.9/", "http://10.77.0.5:8080/"
    st, pod, session = _held_world(tmp_path, monkeypatch, SO.live_after(held, kind="local_instance"),
                                   {"kind": "local_instance", "value": other}, type_="codeaudit")
    call = session()
    assert _held_back(refused_text(call("exec", command="curl http://10.77.0.9/login"))) and _untouched(st, pod)
    ran(call, pod, "curl http://10.77.0.5:8080/")
    ran(call, pod, "curl -s https://deb.debian.org/debian/")
