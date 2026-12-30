"""What an approval covers, driven through the worker's tools: a `noise` approval for one endpoint covers that endpoint
and no burst of another shape, a `noise` denial stays a hard block beside any approval, and a `state-change` approval
unlocks the build of a CVE only when it was asked for that build (`docs/security.md` G3, G5)."""
import pytest
from fixtures.coordinator import decided
from fixtures.poc import BUILD, POC_TEXT, poc_pod
from fixtures.pod import DirPod
from fixtures.worker import caller, mcp_over, refused_text, scope_ctx, tool_text

from magi.state import gates as GT

SESSION_BURST = ("python3 - <<'EOF'\nBASE = 'http://10.0.0.1'\ndef call(method, path, body):\n    pass\n"
                 "for i in range(100):\n    call(\"POST\", \"/session\", {\"email\": \"a@b.c\"})\nEOF")
LOGIN_BURST = "for i in $(seq 1 30); do curl -s -X POST http://10.0.0.1/login -d 'password=x'; done"
NO_ENDPOINT = [
    pytest.param("hydra -l admin -P rockyou.txt ssh://10.0.0.1", id="credential-guessing"),
    pytest.param("for p in $(seq 1 140); do curl -s http://10.0.0.1/$p; done", id="every-path-of-the-host"),
]


def _session(tmp_path):
    ctx = scope_ctx(tmp_path)
    return ctx, caller(mcp_over(ctx, DirPod(tmp_path)))


def _ask_and_decide(ctx, call, command: str, status: str) -> str:
    """Run `command`, which the guard refuses with a `noise` gate, and decide that gate `status`; returns its step."""
    before = {g["next_step"] for g in GT.of(ctx.store.state, kind="noise")}
    assert "noise gate is open" in refused_text(call("exec", command=command))
    [g] = [g for g in GT.of(ctx.store.state, kind="noise") if g["next_step"] not in before]
    decided(ctx.store, "h1", status, g["next_step"])
    return g["next_step"]


@pytest.mark.parametrize("burst", NO_ENDPOINT)
def test_an_approval_for_one_endpoint_leaves_a_burst_naming_no_endpoint_gated(tmp_path, burst):
    """G3: the operator approved the guard's own gate for the `/session` burst; a later burst on the host that names
    no endpoint is another burst, refused with its own gate."""
    ctx, call = _session(tmp_path)
    assert "noise gate is open" in refused_text(call("exec", command=burst))            # a burst of its own
    step = _ask_and_decide(ctx, call, SESSION_BURST, "approved")
    assert "(/session)" in step
    assert not tool_text(call("exec", command=SESSION_BURST)).startswith("REFUSED")     # the approved burst runs
    assert "noise gate is open" in refused_text(call("exec", command=burst))


@pytest.mark.parametrize("burst", NO_ENDPOINT)
def test_a_denial_holds_beside_an_approval_for_a_burst_naming_no_endpoint(tmp_path, burst):
    """G3: with the burst's own form denied and `/session` approved, the burst naming no endpoint meets the denial's
    hard block, before and after that approval."""
    ctx, call = _session(tmp_path)
    _ask_and_decide(ctx, call, burst, "denied")
    assert "operator denied" in refused_text(call("exec", command=burst))               # the denial covers it
    _ask_and_decide(ctx, call, SESSION_BURST, "approved")
    assert "operator denied" in refused_text(call("exec", command=burst))


def test_a_denied_endpoint_stays_blocked_after_an_approved_noise_request_that_mentions_it(tmp_path):
    """G3: the operator denied the `/login` burst; the worker's own `noise` request, approved, mentions `/login` only
    as what it will not touch. The `/login` burst is still a hard block."""
    ctx, call = _session(tmp_path)
    _ask_and_decide(ctx, call, LOGIN_BURST, "denied")
    assert "operator denied" in refused_text(call("exec", command=LOGIN_BURST))
    step = "spaced GET sweep of /api/items; I will NOT touch /login again"
    tool_text(call("gate_request", kind="noise", next_step=step))
    decided(ctx.store, "h1", "approved", step)
    assert "operator denied" in refused_text(call("exec", command=LOGIN_BURST))


def test_an_approval_that_names_a_cve_as_not_to_run_unlocks_no_build_of_it(tmp_path):
    """The handler's approved `state-change` request restarts a service and names CVE-2024-1234 only as the build it
    will not run: the build of CVE-2024-1234 is still refused."""
    ctx, pod, call = poc_pod(tmp_path)
    (pod.ws / BUILD / "exp.py").write_text(POC_TEXT)
    step = "restart the web service to reload its config; the CVE-2024-1234 build stays unrun (its vetting: deletes files)"
    run = f"python3 {BUILD}/exp.py"
    assert "is a build of CVE-2024-1234" in refused_text(call("exec", command=run))
    tool_text(call("gate_request", kind="state-change", next_step=step))
    decided(ctx.store, "h1", "approved", step)
    assert "is a build of CVE-2024-1234" in refused_text(call("exec", command=run))
