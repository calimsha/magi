"""A runtime for the planner's session on scripted models. Its turns are real (`Runtime.one_shot`) and only the
backend is a script, whose steps (`propose`, `read`, `called`) call the session's tools through the MCP app the hub
serves.

A module that uses `ScriptedRt` imports the autouse `fake_hub`, so that the hub is one in memory:
`from fixtures.runtime import fake_hub  # noqa: F401`."""
import inspect
from pathlib import Path
from typing import Any

from fixtures.content import real_skills
from fixtures.fake_docker import no_client
from fixtures.frozen import FROZEN_HARNESS, frozen_cfg
from fixtures.hub import served
from fixtures.runtime import FakeDriver, ScriptedSession
from fixtures.worker import async_text_caller

from magi.config.schema import HarnessFile
from magi.mcp.worker import build_worker_mcp
from magi.runtime.base import PromptResult, ResumeFailed, SessionEvent, SessionSpec, Usage
from magi.runtime.worker_run import Runtime

ANSWER = "**Now:** the handler on 10.0.0.5 is parked at a `state-change` gate (write marker)."


class ScriptedRt(Runtime):
    """Answers from `replies[binding]`: an exception opening raises, a string the turn says, a PromptResult, or a step
    `(ctx, text, emit)` that returns one of those. A binding not listed says ANSWER."""

    def __init__(self, replies: dict[str, Any] | None = None, *, client: Any = None, cost: float = 0.0,
                 harness: Path | None = None):
        super().__init__(harness or FROZEN_HARNESS, client=no_client())
        if harness is None:
            self.cfg = frozen_cfg()
        self.client = client
        self.skills = real_skills()
        self.replies = dict(replies or {})
        self.cost = cost
        self.lost: set[str] = set()
        self.calls: list[tuple[str, str | None]] = []
        self.texts: list[str] = []
        self.systems: list[str] = []
        self._fresh = 0
        self._backend = FakeDriver(self._open)

    def follow(self, harness: Path) -> None:
        """Read `harness` from here on, as a process that starts does."""
        self._harness = HarnessFile(harness)
        self.cfg = self._harness.current()

    def driver_for(self, binding: dict, worker: str = "") -> tuple[FakeDriver, dict]:
        return self._backend, self.runner(binding)

    def _open(self, spec: SessionSpec) -> ScriptedSession:
        self.calls.append((spec.binding, spec.resume_session_id))
        self.systems.append(spec.system_prompt)
        if spec.resume_session_id in self.lost:
            raise ResumeFailed(f"pi session {spec.resume_session_id} has no stored messages")
        reply = self.replies.get(spec.binding, ANSWER)
        if isinstance(reply, Exception):
            raise reply
        if spec.resume_session_id is None:
            self._fresh += 1
        ctx = served(spec.mcp_url)

        async def turn(session: ScriptedSession, text: str) -> PromptResult:
            self.texts.append(text)
            got = reply
            if callable(got):
                got = got(ctx, text, session.emit)
                got = await got if inspect.isawaitable(got) else got
            if isinstance(got, str):
                half = len(got) // 2
                session.emit(*(SessionEvent("text", part) for part in (got[:half], got[half:]) if part))
                got = PromptResult("end_turn", got, Usage(cost_usd=self.cost or None), [])
            assert isinstance(got, PromptResult), got
            return got
        return ScriptedSession(turn, session_id=spec.resume_session_id or f"sess-{self._fresh}")


async def _called(ctx, emit, tool: str, **arguments: Any) -> str:
    """One call of `tool` through `ctx`'s MCP app, announced by a `tool_call` event as pi announces it."""
    emit(SessionEvent("tool_call", f"mcp__magi__{tool}", {"input": arguments}))
    return await async_text_caller(build_worker_mcp(ctx))(tool, **arguments)


def propose(*lines: str, answer: str = "Proposed.", seen: list[str] | None = None):
    """A scripted step: the turn proposes each line through the session's `propose` tool, then answers `answer`. Each
    result of the tool goes to `seen`."""
    async def step(ctx, _text, emit):
        for line in lines:
            got = await _called(ctx, emit, "propose", command=line, why=f"because {line}")
            if seen is not None:
                seen.append(got)
        return answer
    return step


def read(path: str, seen: list[str], answer: str = "Read.", tool: str = "read_engagement_file"):
    """A scripted step: the turn reads `path` through the session's file tool `tool`, whose result goes to `seen`,
    then answers `answer`."""
    async def step(ctx, _text, emit):
        seen.append(await _called(ctx, emit, tool, path=path))
        return answer
    return step


def called(*made: tuple[str, dict[str, Any]], seen: list[str] | None = None, answer: str = "Done."):
    """A scripted step: the turn calls each of `made`, a tool with its arguments, in order, then answers `answer`.
    Each result goes to `seen`."""
    async def step(ctx, _text, emit):
        for tool, arguments in made:
            got = await _called(ctx, emit, tool, **arguments)
            if seen is not None:
                seen.append(got)
        return answer
    return step
