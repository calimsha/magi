"""A scripted `pi --mode rpc` on a runner whose files are this host's, started through a stand-in `docker` program.

Each prompt replays the next of the scenario's `turns`: a list of events, pi's response to the prompt first unless the
list places it (`RESPOND`), or `{"refuse": error, "then": events}`, the prompt refused and `events` written after it.
`EXIT` ends the process as a crash does, `WAIT_ABORT` holds the turn until an abort comes."""
import asyncio
import json
import sys
from dataclasses import replace
from pathlib import Path
from typing import Any, cast

from fixtures.fake_docker import FakeDocker

from magi.runtime.base import SessionSpec
from magi.runtime.pi import PiDriver

_FAKE_PI = r'''
import json, os, sys
SCENARIO = json.loads(__SCENARIO__)
LOG = __LOG__
argv = sys.argv[1:]


def log(rec):
    with open(LOG, "a") as f:
        f.write(json.dumps(rec) + "\n")


def out(rec):
    sys.stdout.write(json.dumps(rec) + "\n")
    sys.stdout.flush()


_prompt = argv[argv.index("--system-prompt") + 1]
log({"argv": argv, "mcp_url": os.environ.get("MAGI_MCP_URL"),
     "magi_env": {k: v for k, v in os.environ.items() if k.startswith("MAGI_")},
     "prompt": open(_prompt, "rb").read().decode() if os.path.exists(_prompt) else None})
sid = argv[argv.index("--session-id") + 1]
provider, mid = (SCENARIO.get("model") or argv[argv.index("--model") + 1]).split("/", 1)
turns = list(SCENARIO.get("turns", []))


def wait_abort():
    for line in sys.stdin:
        cmd = json.loads(line)
        log({"cmd": cmd})
        if cmd["type"] == "abort":
            return


for line in sys.stdin:
    cmd = json.loads(line)
    log({"cmd": cmd})
    t, cid = cmd["type"], cmd.get("id")
    ok = {"id": cid, "type": "response", "command": t, "success": True}
    if t == "get_state":
        out({**ok, "data": {"sessionId": sid, "messageCount": SCENARIO.get("messageCount", 0),
                            "model": {"provider": provider, "id": mid, "contextWindow": 200000}}})
    elif t == "prompt":
        turn = turns.pop(0)
        if isinstance(turn, dict):                     # a run still active: the prompt refused, then that run's events
            out({**ok, "success": False, "error": turn["refuse"]})
            turn = turn["then"]
        elif "RESPOND" not in turn:
            out({**ok, "data": {"disposition": "started"}})
        for ev in turn:
            if ev == "RESPOND":                        # the events before it are an earlier run's
                out({**ok, "data": {"disposition": "started"}})
                continue
            if ev == "EXIT":
                sys.stderr.write("FATAL: provider socket hung up\n")
                sys.stderr.flush()
                sys.exit(3)
            if ev == "WAIT_ABORT":
                wait_abort()
                continue
            out(ev)
    elif t == "get_session_stats":
        out({**ok, "data": {"contextUsage": {"tokens": 4321, "contextWindow": 200000, "percent": 2}}})
    else:
        out(ok)
'''


PI_CWD = "/home/runner/work/w1"


PI_SETTLED = {"type": "agent_settled", "aborted": False}


def pi_fake(tmp_path, **scenario) -> tuple[str, Path]:
    """(the `docker` stand-in, its log): a JSONL line for each spawn, with the system prompt it found and its MAGI_*
    variables, and for each command."""
    log = tmp_path / "pi-log.jsonl"
    script = tmp_path / "docker"
    script.write_text(f"#!{sys.executable}\n" + _FAKE_PI.replace("__SCENARIO__", repr(json.dumps(scenario)))
                      .replace("__LOG__", repr(str(log))))
    script.chmod(0o755)
    return str(script), log


def pi_log(log: Path) -> list[dict]:
    return [json.loads(ln) for ln in log.read_text().splitlines()] if log.exists() else []


def pi_spec(*, mcp_url=None, resume=None, thinking: str | None = "high") -> SessionSpec:
    return SessionSpec(worker_id="w1", role="handler", binding="glm", model="mistral/zai-glm-5-3",
                       system_prompt="RULES HERE", mcp_url=mcp_url, cwd=PI_CWD, thinking=thinking, resume_session_id=resume)


def pi_driver(docker_bin, client=None):
    """A `PiDriver` for magi-runner-pi: pi spawns through `docker_bin`, one-shot access to the runner goes through
    `client`."""
    return PiDriver("magi-runner-pi", ["pi", "--mode", "rpc", "-ne", "-e", "/opt/pi-ext/auth.ts", "-ns", "-np", "-nc",
                                       "--no-themes"], client=cast(Any, client if client is not None else FakeDocker()),
                    docker_bin=docker_bin)


class PiRig:
    """The scripted pi, its driver and a runner whose files are this host's (`HostRunner`), through which the system
    prompt is written and the session file read. `hang()` stalls the runner's execs until `release()`."""

    def __init__(self, tmp_path, **scenario):
        tmp_path.mkdir(parents=True, exist_ok=True)
        self.cwd = str(tmp_path / "work" / "w1")
        self.docker_bin, self.log = pi_fake(tmp_path, **scenario)
        self.docker = FakeDocker()
        self.runner = self.docker.runner("magi-runner-pi")
        self.driver = pi_driver(self.docker_bin, self.docker)

    def spec(self, *, system_prompt="RULES HERE", **kw):
        return replace(pi_spec(**kw), cwd=self.cwd, system_prompt=system_prompt)

    async def open(self, **kw):
        """A session of the driver on the fake, opened on the running loop."""
        return await self.driver.open(self.spec(**kw))

    def down(self) -> None:
        self.runner.status = "exited"

    def hang(self) -> None:
        self.runner.hold.clear()

    def release(self) -> None:
        self.runner.hold.set()


def amsg(text, *, stop="stop", model="zai-glm-5-3", usage=(100, 20, 50, 10), reasoning=0, cost=0.01, error=None):
    inp, out, cread, cwrite = usage
    msg = {"role": "assistant", "content": [{"type": "text", "text": text}], "api": "mistral", "provider": "mistral",
           "model": model, "stopReason": stop,
           "usage": {"input": inp, "output": out, "cacheRead": cread, "cacheWrite": cwrite, "reasoning": reasoning,
                     "totalTokens": inp + out + cread + cwrite, "cost": {"total": cost}}}
    if error:
        msg["errorMessage"] = error
    return {"type": "message_end", "message": msg}


def pi_turn(tmp_path, events):
    """One prompt replaying `events` in a fresh session: (result, emitted events, log)."""
    rig = PiRig(tmp_path, turns=[events])
    seen: list = []

    async def run():
        s = await rig.driver.open(rig.spec())
        try:
            return await s.prompt("go", seen.append)
        finally:
            await s.close()
    return asyncio.run(run()), seen, pi_log(rig.log)
