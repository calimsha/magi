"""A pod whose engagement sets `pod.gateway: enforce` (docs/security.md, S6): no command runs in one that is not
behind its gateway, and what the gateway refused is told as the gateway's doing, in a job's result and in an
install's outcome. What the rules open is in test_gateway_rules.py, what the gateway makes of them in
test_gateway_keeper.py."""
import threading
import time
from types import SimpleNamespace
from typing import Any, cast

import pytest
from fixtures.autoingest import Worker
from fixtures.engyaml import amend_engagement, new_engagement
from fixtures.gateway_keeper import keeper
from fixtures.gateway_says import judges, noted, refuses, standing
from fixtures.pipelines import inventory
from fixtures.worker import caller, mcp_over

from magi.coordinator import installs as IN
from magi.exec import pipelines as PL
from magi.exec import service as S
from magi.exec.gui import GuiService
from magi.exec.pipelines import Policy
from magi.mcp.worker import make_exec
from magi.pods import provisioning as PV
from magi.state import pipeline_runs as RN

pytestmark = pytest.mark.security

INNER = "magi-in-t"
STRAY = "the pod is not behind its gateway: `magi pod up`"
LINE = "refused by the gateway, not by the target: 192.0.2.9:443 (not in scope)"


class Pod(Worker):
    """A scout's session on `*.acme.test` in the pod `exegol-box` of engagement `t`, whose inspect names the networks
    `on` and whose gateway is in `mode`."""

    def __init__(self, tmp_path, monkeypatch, mode: str, *on: str):
        super().__init__(tmp_path, monkeypatch, "scout", scope=("domain *.acme.test", "cidr 10.0.0.0/24"), type_="client",
                         mode="supervised", row="*.acme.test")
        self.on, self.inspects = [*on], 0

        def get(_name: str) -> Any:
            self.inspects += 1
            return SimpleNamespace(attrs={"NetworkSettings": {"Networks": {n: {} for n in self.on}}})
        docker = cast(Any, SimpleNamespace(containers=SimpleNamespace(get=get)))
        self.ctx.pipeline_policy = Policy()
        self._call = caller(mcp_over(self.ctx, self.pod.adopt(make_exec(self.st, "exegol-box", client=docker, gateway=mode))))
        standing(self.st.dir, 0, mode)
        noted(self.st.dir)

    def held(self) -> str:
        """A job that goes on until `go` is there."""
        return self.call("job_start", command=f"while [ ! -e {self.ws}/go ]; do sleep 0.02; done").strip()


@pytest.fixture
def pod(tmp_path, monkeypatch):
    return lambda mode, *on: Pod(tmp_path, monkeypatch, mode, *on)


# ---------------------------------------------------------------- behind, or nothing runs

@pytest.mark.parametrize("on", [(INNER, "bridge"), ("bridge",), ("magi-in-other",), ()])
def test_s6_a_pod_that_is_not_behind_its_gateway_runs_no_command_no_job_no_step_and_no_line_a_session_types(pod, monkeypatch, on):
    p = pod("enforce", *on)
    monkeypatch.setattr(PL, "WORK", str(p.ws / "pipelines"))
    inventory(p.st, "www.acme.test", resolves_to=["10.0.0.5"], sources=["dnsx"])
    mark = p.ws / "ran"
    for tool, given in (("exec", {"command": f"touch {mark}"}), ("job_start", {"command": f"touch {mark}"}),
                        ("pipeline_start", {"pipeline": "ext-ports", "seed": "acme.test"})):
        assert STRAY in p.call(tool, **given), tool
    for session in (lambda: p.ctx.exec.session_open("s"), lambda: p.ctx.exec.session_send("s", f"touch {mark}")):
        with pytest.raises(S.ExecRefused, match="not behind its gateway"):
            session()
    with pytest.raises(S.ExecRefused, match="not behind its gateway"):              # a line typed on the pod's display
        GuiService(p.ctx.exec, "w").display()
    assert not mark.exists() and [*p.pod.jobs.iterdir()] == [] and RN.started(p.st.state) == []


def test_s6_a_pod_put_behind_its_gateway_runs_again_at_once_and_one_taken_from_it_stops_within_thirty_seconds(pod, monkeypatch):
    p = pod("enforce", INNER, "bridge")
    assert STRAY in p.call("exec", command="echo one")
    p.on = [INNER]
    assert "one" in p.call("exec", command="echo one")
    p.on = [INNER, "bridge"]
    read = p.inspects
    p.call("exec", command="echo two")
    assert p.inspects == read                                       # what an inspect showed holds that long
    later = time.monotonic() + 30.0
    monkeypatch.setattr(S.time, "monotonic", lambda: later)
    assert STRAY in p.call("exec", command="echo three")


def test_under_record_a_pod_beside_its_gateway_runs_all_the_same(pod):
    p = pod("record", INNER, "bridge")
    assert "one" in p.call("exec", command="echo one") and p.inspects == 0


# ---------------------------------------------------------------- whose refusal it was

def test_s6_a_job_with_a_refusal_in_its_span_ends_with_the_gateways_line_and_one_without_does_not(pod):
    p = pod("enforce", INNER)
    refuses(p.st.dir, dst="192.0.2.1", at=time.time() - 5)          # before it began
    jid = p.held()
    refuses(p.st.dir)
    judges(p.st.dir, "shop.example.com", "forbidden path", dst="192.0.2.4")
    refuses(p.st.dir, dst="192.0.2.2", verdict="would refuse")
    noted(p.st.dir)
    (p.ws / "go").touch()
    assert p.call("job_wait", job_id=jid, max_seconds=30).endswith(f"\n{LINE}, 192.0.2.4:443 (forbidden path; shop.example.com)")
    (p.st.dir / "gateway/out/contacts.jsonl").unlink()
    (p.st.dir / "gateway/out/web.log").unlink()
    noted(p.st.dir)
    assert "gateway" not in p.call("exec", command="echo done")


def test_s6_a_gateway_that_records_and_carries_a_vpn_tells_what_had_no_way_and_where_it_was_gone(pod):
    """Caught: a machine of the client's that the fallen tunnel cut off reads as one that does not answer."""
    p = pod("record", INNER)
    refuses(p.st.dir, dst="10.0.0.9", port=445, reason=keeper.NO_WAY, at=time.time() + 5)
    noted(p.st.dir)
    assert "gateway" not in p.call("exec", command="echo one")
    (p.st.dir / "gateway/in").mkdir()
    (p.st.dir / "gateway/in/rules.json").write_text('{"vpn": "lab.ovpn"}')
    assert p.call("exec", command="echo two").endswith("\nrefused by the gateway, not by the target: 10.0.0.9:445 (no way but the VPN)")
    (p.st.dir / "gateway/out/state.json").unlink()
    assert RN.GONE in p.call("exec", command="echo three")


def test_s6_a_commands_result_waits_until_the_record_holds_what_was_refused_while_it_ran(pod):
    """The gateway writes a contact up to a second after it refused it: a command that fails at once would end without
    its line."""
    p = pod("enforce", INNER)
    (p.st.dir / "gateway/out/contacts.jsonl").unlink()

    def writes() -> None:
        time.sleep(1.0)
        refuses(p.st.dir)
        noted(p.st.dir)
    late = threading.Thread(target=writes)
    late.start()
    said = p.call("exec", command="sh -c 'exit 7'")
    late.join()
    assert "exit=7" in said and said.endswith(f"\n{LINE}")


def test_s6_a_command_whose_gateway_was_gone_meanwhile_says_so(pod):
    p = pod("enforce", INNER)
    standing(p.st.dir, 0, at=time.time() - 30)
    assert p.call("exec", command="echo one").endswith(f"\n{RN.GONE}: what did not answer then says nothing of the target")


# ---------------------------------------------------------------- an install

@pytest.fixture
def box(tmp_path):
    """The directory of an engagement whose pod is to be held by its gateway, which stands."""
    d = amend_engagement(new_engagement(tmp_path / "engagements/osints/box", "box", "osint"), pod={"gateway": "enforce"})
    standing(d, 0)
    return d


class Agent:
    """A host agent whose installs end with `code`, the gateway refusing `names` meanwhile."""

    def __init__(self, d, code: int, *names: str):
        self.d, self.code, self.names = d, code, names

    def _ends(self, *_a: Any, **_k: Any) -> dict[str, Any]:
        for name in self.names:
            refuses(self.d, name)
        noted(self.d)
        return {"code": self.code, "tail": "E: Unable to fetch some archives"}
    install_packages = install_project = install_tool = _ends


def outcome(d, code: int, *names: str, spec: PV.ToolSpec | None = None) -> str:
    want = IN.Wanted("ripgrep", spec=spec, packages=() if spec else ("ripgrep",))
    done = IN.install_outcome(True, "10.0.0.5", want, IN.run_install(lambda: cast(Any, Agent(d, code, *names)), want, d))
    assert done.installed == (code == 0)
    return done.resume


def test_s6_an_install_into_the_pod_that_the_gateway_kept_from_its_mirror_fails_naming_the_host(box):
    said = outcome(box, 100, "mirror.example.net")
    assert "failed (exit 100" in said and "refused by the gateway, not by the target: 192.0.2.9:443 (not in scope; mirror.example.net)" in said


def test_an_install_the_gateway_kept_from_nothing_or_one_on_the_host_says_nothing_of_it(box):
    assert "gateway" not in outcome(box, 100)
    script = next(s for s in PV.manifest().values() if not s.packages)
    assert "gateway" not in outcome(box, 1, "mirror.example.net", spec=script)
    assert "is installed" in outcome(box, 0, "tracker.example.net")


def test_s6_an_install_that_failed_while_the_gateway_was_gone_says_so(box):
    (box / "gateway/out/state.json").unlink()
    assert RN.GONE in outcome(box, 100)
