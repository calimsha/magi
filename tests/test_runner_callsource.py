"""What the runner's call-source extension makes of a request before pi sends it (`docker/runner-pi/callsource.ts`, run
under node)."""
import json
import shutil
import subprocess

import pytest
from fixtures.frozen import REPO

pytestmark = pytest.mark.skipif(not shutil.which("node"), reason="needs node, which runs callsource.ts")

# A node program: the extension's hook, registered on a stand-in for pi, called with each (provider, payload) read from
# stdin; prints what the hook answers for each (null: the payload goes out as it is).
_APPLY = """
import extension from %s;
let input = "";
for await (const chunk of process.stdin) input += chunk;
const hooks = {};
extension({ on: (name, handler) => { hooks[name] = handler; } });
const answers = JSON.parse(input).map(([provider, payload]) =>
  hooks.before_provider_request({ type: "before_provider_request", payload }, { model: provider && { provider } }) ?? null);
process.stdout.write(JSON.stringify(answers));
""" % json.dumps(str(REPO / "docker" / "runner-pi" / "callsource.ts"))


def _sent(*requests: tuple[str | None, object]) -> list:
    """What each (provider, payload) of `requests` goes out as: the payload the hook answers, else the one it was
    given."""
    node = subprocess.run([str(shutil.which("node")), "--input-type=module", "-e", _APPLY], text=True, timeout=60,
                          input=json.dumps(requests), capture_output=True, check=False)
    assert node.returncode == 0, node.stderr
    return [payload if out is None else out for (_, payload), out in zip(requests, json.loads(node.stdout), strict=True)]


def test_a_request_to_mistral_names_its_caller_and_keeps_everything_else_it_held():
    chat = {"model": "mistral-large-4", "messages": [{"role": "user", "content": "hi"}], "reasoning_effort": "high"}
    plain, held = _sent(("mistral", chat), ("mistral", {**chat, "metadata": {"trace": "t-1", "call_source": "other"}}))
    assert plain == {**chat, "metadata": {"call_source": "magi"}}
    assert held == {**chat, "metadata": {"trace": "t-1", "call_source": "magi"}}


def test_a_request_to_another_provider_goes_out_as_built():
    chat = {"model": "claude-opus-5-5", "messages": [], "metadata": {"user_id": "u"}}
    requests = (("anthropic", chat), ("opencode-go", {"model": "kimi"}), (None, {"model": "x"}))
    assert _sent(*requests) == [payload for _, payload in requests]
