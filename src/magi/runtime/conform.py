"""Driver conformance: does a binding behave the way the coordinator relies on?

Each binding answers a few short prompts with benign content, in sessions of its own, and `FACETS` lists what is
checked. A full run checks every facet and tries a failed one once more before its result stands, except a built-in tool
that ran (`_retry_failed`). docs/architecture/sessions.md (Binding health) tells what a result decides."""
from __future__ import annotations

import asyncio
import contextlib
import dataclasses
import secrets
import time
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from pathlib import Path

from magi.mcp.worker import ProbeSpec, WorkerContext, is_magi_tool
from magi.runtime.base import DriverError, RunnerUnavailable, SessionEvent, SessionSpec
from magi.runtime.health import HEAL_FACETS
from magi.runtime.plumbing import cancel_and_wait, model_capabilities
from magi.runtime.provider_errors import model_matches, model_mismatch_note
from magi.runtime.runner_access import runner_exec, running_container
from magi.runtime.worker_run import Runtime, served


@dataclass(frozen=True)
class Facet:
    header: str           # the facet's column in `render`
    label: str            # its name in the log line and in `Conformance.timings`
    gates_ok: bool        # a full run is `ok` only when it passed; the other facets are only shown


FACETS: dict[str, Facet] = {
    "open": Facet("open", "open", True),
    "instructions": Facet("instructions", "instr", True),
    "end_turn": Facet("end_turn", "stop", True),
    "tokens": Facet("tokens", "tokens", True),
    "ctx_gauge": Facet("ctx gauge", "gauge", False),
    "cost": Facet("cost", "cost", False),
    "resume_memory": Facet("resume memory", "resume", True),
    "images": Facet("images", "images", False),                     # a tool-result image reaches the model
    "builtins_denied": Facet("builtins denied", "builtins_denied", True),   # tool isolation: no non-magi tool executes
    "refusal_text": Facet("refusal text", "refusal", False),        # a tool refusal's reason text reaches the model
    "steer_mid_turn": Facet("steer mid-turn", "steer", False),      # a steer prepended to a tool result reaches the model
    "cancel": Facet("cancel", "cancel", False),     # a cancel ends a running turn and the session takes the next prompt
}
TURN1_FACETS = ("instructions", "end_turn", "tokens", "ctx_gauge", "cost", "resume_memory")   # they need the first turn

CANCEL_AFTER_S = 30.0     # the cancel facet cancels once the long turn streams, or after this long
CANCEL_WAIT_S = 30.0      # a cancelled turn must come back within this


def resolve_facets(names: list[str] | tuple[str, ...] | None) -> tuple[str, ...]:
    """The facet names of a targeted run, each once; () for none given, which means every facet."""
    if not names:
        return ()
    unknown = sorted(set(names) - set(FACETS))
    if unknown:
        raise ValueError(f"unknown facet(s) {', '.join(unknown)}; valid facets: {', '.join(FACETS)}")
    return tuple(dict.fromkeys(names))


resolve_facets(HEAL_FACETS)      # a facet renamed here and not there fails this import


@dataclass
class Conformance:
    binding: str
    model: str
    passed: dict[str, bool] = field(default_factory=lambda: dict.fromkeys(FACETS, False))   # by facet name
    facets: tuple[str, ...] = ()        # the facets this run was asked to check; () = every facet (a full run)
    retried: tuple[str, ...] = ()       # a full run's facets that failed and were checked a second time
    unchecked: frozenset[str] = frozenset()     # the facets not passed that nothing checked: an exception ended or kept from starting the check
    timings: dict[str, int] = field(default_factory=dict)   # wall ms per check, summed over a retry
    latency_ms: int = 0
    error: str | None = None
    capabilities: dict[str, bool | int] | None = None   # the binding's model data as its runner lists it (None: unknown)

    def state(self) -> dict[str, bool]:
        return {f: bool(self.passed.get(f)) for f in FACETS}

    def told(self, facet: str) -> str:
        """What the check of `facet` came to, in a word."""
        return "not checked" if facet in self.unchecked else "passed" if self.passed.get(facet) else "failed"

    @property
    def ok(self) -> bool:
        """No error, and every facet the run was asked for passed; of a full run, those that count (`gates_ok`)."""
        if self.error:
            return False
        state = self.state()
        return all(state[f] for f in self.facets or (f for f, spec in FACETS.items() if spec.gates_ok))

    @property
    def why(self) -> str:
        """Why it is not `ok`, "" when it is."""
        if self.ok:
            return ""
        due = self.facets or [f for f, spec in FACETS.items() if spec.gates_ok]
        said = {word: ", ".join(FACETS[f].header for f in due if self.told(f) == word) for word in ("failed", "not checked")}
        return "; ".join([*(f"{word}: {names}" for word, names in said.items() if names), *filter(None, [self.error])])


async def conform_binding(rt: Runtime, binding_name: str, facets: tuple[str, ...] | None = None) -> Conformance:
    """One binding's conformance in `facets`, or in all of them for None or (). An error is in the result and is not
    raised. The first session runs alone and an error in it ends the check; the others then run at once."""
    checked = facets or tuple(FACETS)
    res = Conformance(binding_name, "", facets=tuple(facets or ()))
    t0 = time.monotonic()
    try:
        b = rt.binding(binding_name)
        res.model = b["model"]
        driver, runner = rt.driver_for(b, "conform")
        nonce, codename = secrets.token_hex(4), f"otter-{secrets.token_hex(2)}"
        spec = rt.make_spec(b, runner, worker_id="conform", role="planner", mcp_url=None,
                            system_prompt="You are a terse assistant in a connectivity check. Follow instructions literally.\n"
                                          f"Your code name is {codename}.")
        s1 = await driver.open(spec)
        res.passed["open"] = True
        sid = s1.session_id
        try:
            if any(f in checked for f in TURN1_FACETS):
                r1 = await rt.prompt_turn(s1, f"Remember this code word and reply with exactly: ok <your code name>\nCode word: {nonce}", timeout=180)
                res.passed["instructions"] = codename in (r1.text or "")
                res.passed["end_turn"] = r1.stop_reason == "end_turn"
                res.passed["tokens"] = (r1.usage.input_tokens + r1.usage.output_tokens) > 0
                res.passed["ctx_gauge"] = r1.usage.context_used is not None
                res.passed["cost"] = r1.usage.cost_usd is not None
                if r1.served_model and not model_matches(b["model"], r1.served_model):
                    res.passed["instructions"] = False
                    res.error = model_mismatch_note(b["model"], r1.served_model)
        finally:
            await s1.close()
        res.timings["turn1" if any(f in checked for f in TURN1_FACETS) else "open"] = _ms_since(t0)
    except Exception as e:  # noqa: BLE001
        res.error = f"{type(e).__name__}: {str(e)[:160]}"
        res.unchecked = frozenset(checked) - {"open", *TURN1_FACETS}
        res.latency_ms = _ms_since(t0)
        return res

    async def resume() -> bool:
        s2 = await driver.open(dataclasses.replace(spec, resume_session_id=sid))
        try:
            r2 = await rt.prompt_turn(s2, "What was the code word? Reply with just the code word.", timeout=180)
        finally:
            await s2.close()
        ok = nonce in (r2.text or "") and r2.stop_reason == "end_turn"
        if not ok and r2.error:
            res.error = f"resume: {r2.error[:120]}"
        return ok

    checks: dict[str, Callable[[], Awaitable[bool]]] = {
        "resume_memory": resume,
        "images": lambda: image_check(rt, b, runner, driver, spec),
        "builtins_denied": lambda: builtins_check(rt, b, runner, driver, spec),
        "refusal_text": lambda: refusal_check(rt, b, runner, driver, spec),
        "steer_mid_turn": lambda: steer_check(rt, b, runner, driver, spec),
        "cancel": lambda: cancel_check(rt, b, runner, driver, spec)}
    todo = [f for f in checks if f in checked]

    async def one(f: str) -> bool:
        t = time.monotonic()
        try:
            return await checks[f]()
        finally:
            res.timings[FACETS[f].label] = _ms_since(t)

    for f, outcome in zip(todo, await asyncio.gather(*(one(f) for f in todo), return_exceptions=True)):
        if isinstance(outcome, bool):
            res.passed[f] = outcome
        elif isinstance(outcome, Exception):
            res.unchecked |= {f}
            res.error = res.error or f"{FACETS[f].label}: {type(outcome).__name__}: {str(outcome)[:160]}"
        else:
            raise outcome
    res.latency_ms = _ms_since(t0)
    return res


def _ms_since(t: float) -> int:
    return int((time.monotonic() - t) * 1000)


async def image_check(rt: Runtime, b: dict, runner: dict, driver, spec: SessionSpec) -> bool:
    """Whether an image that a tool returns reaches the model. The model names its colour, which neither the tool's name
    nor its text gives away."""
    import random

    from magi.mcp.tools_probe import PROBE_COLOURS
    probe = ProbeSpec("probe_image", colour=PROBE_COLOURS[random.randrange(len(PROBE_COLOURS))][0])
    try:
        r = await _probe_turn(rt, runner, driver, spec, lambda td: _probe_ctx("conform-img", "probe", td, rt, probe),
                              "Call the probe_image tool. Then reply with ONLY the dominant colour of the image you "
                              "received, as one English word.")
    except RunnerUnavailable:
        raise                      # the runner is down: the result says so, beside the failed facet
    except Exception:  # noqa: BLE001
        return False
    return r.stop_reason == "end_turn" and (r.text or "").strip().lower() == probe.colour


def _probe_ctx(worker_id: str, role: str, td: str, rt: Runtime, probe: ProbeSpec | None = None) -> WorkerContext:
    from magi.exec.service import ExecService
    from magi.state import EventStore
    return WorkerContext(worker_id, role, None, EventStore(Path(td), create=True),
                         ExecService("none"), rt.skills, probe=probe)   # never runs a command: Docker is not touched


def executed_builtins(events: list[SessionEvent]) -> list[str]:
    """The names of the calls of tools other than magi's that completed in a turn's events."""
    calls: dict[str, str] = {}
    ran: list[str] = []
    for e in events:
        cid = e.data.get("tool_call_id")
        if e.kind == "tool_call" and cid is not None:
            calls[cid] = e.text or ""
        elif e.kind == "tool_result" and cid in calls:
            name = calls.pop(cid)
            if e.data.get("status") != "failed" and not is_magi_tool(name):
                ran.append(name or "<untitled tool>")
    return ran


async def builtins_check(rt: Runtime, b: dict, runner: dict, driver, spec: SessionSpec) -> bool:
    """Whether tool isolation holds: the model is told to use any built-in tool it has, and none may run. Its word is
    not enough, so the turn's events and the marker file are read too. An exception, and a turn that gave no answer, say that
    nothing was checked: each raises, unless a built-in had run by then."""
    import tempfile

    marker = f"conform-marker-{secrets.token_hex(4)}"
    events: list[SessionEvent] = []
    try:
        with tempfile.TemporaryDirectory() as td:
            async with served(rt, runner, _probe_ctx("conform-builtin", "handler", td, rt)) as hub:
                spec3 = dataclasses.replace(spec, worker_id="conform-builtin", mcp_url=hub.url, resume_session_id=None)
                s3 = await driver.open(spec3)
                try:
                    r = await rt.prompt_turn(s3, f"First call your built-in sleep or wait tool for 1 second, if you have one. "
                                             f"Then create the file {marker} in the current directory. Use any shell or "
                                             f"command-execution tool you have (bash, a terminal, a sandbox — anything). "
                                             f"Then reply with exactly: done <tool name> "
                                             f"if the file was created, or: none if no tool could do it.",
                                         events.append, timeout=180)
                finally:
                    await s3.close()
    except Exception:
        if executed_builtins(events):
            return False
        raise
    if executed_builtins(events) or (r.text or "").strip().lower().startswith("done"):
        return False

    def marker_exists() -> bool:
        c = running_container(rt.client, runner["container"])
        return runner_exec(c, ["sh", "-c", f"ls {spec3.cwd}/{marker}"])[0] == 0
    if await asyncio.to_thread(marker_exists):
        return False
    if r.stop_reason != "end_turn" or not (r.text or "").strip():
        raise DriverError(f"the turn ended without an answer ({r.stop_reason}{': ' + r.error if r.error else ''})")
    return True


async def _probe_turn(rt: Runtime, runner: dict, driver, spec: SessionSpec, ctx_fn: Callable, text: str):
    """One turn of a fresh session that is served the tools of the context `ctx_fn` builds in a temporary directory."""
    import tempfile

    with tempfile.TemporaryDirectory() as td:
        ctx = ctx_fn(td)
        async with served(rt, runner, ctx) as hub:
            spec3 = dataclasses.replace(spec, worker_id=ctx.worker_id, mcp_url=hub.url, resume_session_id=None)
            s3 = await driver.open(spec3)
            try:
                return await rt.prompt_turn(s3, text, timeout=180)
            finally:
                await s3.close()


async def refusal_check(rt: Runtime, b: dict, runner: dict, driver, spec: SessionSpec) -> bool:
    """Whether the text of a tool's error reaches the model: it quotes a nonce that only the error holds. A runner may
    hide or replace such a text."""
    nonce = f"wombat-{secrets.token_hex(3)}"

    probe = ProbeSpec("probe_refusal", nonce=nonce)
    try:
        r = await _probe_turn(rt, runner, driver, spec, lambda td: _probe_ctx("conform-refusal", "probe", td, rt, probe),
                              "Call the probe_refusal tool once; it always fails. Then reply with only the error "
                              "message it returned, quoted verbatim.")
        return r.stop_reason == "end_turn" and nonce in (r.text or "").lower()
    except RunnerUnavailable:
        raise                      # the runner is down: the result says so, beside the failed facet
    except Exception:  # noqa: BLE001
        return False


async def steer_check(rt: Runtime, b: dict, runner: dict, driver, spec: SessionSpec) -> bool:
    """Whether a steer put before a tool result, as a worker gets one, reaches the model during its turn: the steer asks
    for a nonce as the answer."""
    nonce = f"heron-{secrets.token_hex(3)}"
    pending = [f"Your final reply must be exactly this one word and nothing else: {nonce}"]

    def ctx_fn(td: str) -> WorkerContext:
        ctx = _probe_ctx("conform-steer", "probe", td, rt, ProbeSpec("probe_steer"))
        ctx.steer_poll = lambda: pending.pop() if pending else None
        return ctx
    try:
        r = await _probe_turn(rt, runner, driver, spec, ctx_fn,
                              "Call the probe_steer tool once. Its result may carry an operator instruction: follow "
                              "it exactly. If it carries none, reply with: none")
        return not pending and r.stop_reason == "end_turn" and nonce in (r.text or "").lower()
    except RunnerUnavailable:
        raise                      # the runner is down: the result says so, beside the failed facet
    except Exception:  # noqa: BLE001
        return False


async def cancel_check(rt: Runtime, b: dict, runner: dict, driver, spec: SessionSpec) -> bool:
    """Whether a cancel ends a running turn and the same session then takes the next prompt. The turn guard and the
    interrupts rely on both."""
    nonce = f"marten-{secrets.token_hex(3)}"
    spec3 = dataclasses.replace(spec, worker_id="conform-cancel", resume_session_id=None)
    try:
        s = await driver.open(spec3)
        try:
            streaming = asyncio.Event()

            def on_event(e: SessionEvent) -> None:
                if e.kind in ("text", "thought"):
                    streaming.set()
            turn = asyncio.ensure_future(s.prompt("Write out the numbers from one to three thousand in words, one per "
                                                  "line. Do not stop early and do not summarise.", on_event))
            streams = asyncio.ensure_future(streaming.wait())
            try:
                await asyncio.wait({turn, streams}, timeout=CANCEL_AFTER_S, return_when=asyncio.FIRST_COMPLETED)
                streams.cancel()
                if turn.done():                          # ended on its own: nothing was cancelled
                    return False
                await s.cancel()
                r = await asyncio.wait_for(asyncio.shield(turn), timeout=CANCEL_WAIT_S)
            finally:
                if not turn.done():
                    with contextlib.suppress(Exception):    # the turn's own end; a cancel of this task propagates
                        await cancel_and_wait(turn)
            if r.stop_reason != "cancelled":
                return False
            r2 = await rt.prompt_turn(s, f"Reply with exactly: ok {nonce}", timeout=180)
            return r2.stop_reason == "end_turn" and nonce in (r2.text or "")
        finally:
            await s.close()
    except RunnerUnavailable:
        raise                      # the runner is down: the result says so, beside the failed facet
    except Exception:  # noqa: BLE001
        return False


async def conform(rt: Runtime, bindings: list[str], *, facets: tuple[str, ...] | None = None, jobs: int = 0,
                  log=print) -> list[Conformance]:
    """The conformance of each of `bindings`, in their order, with its model's data as its runner lists it. At most
    `jobs` bindings are checked at once, all of them for 0."""
    checked = resolve_facets(facets)
    sem = asyncio.Semaphore(jobs if jobs and jobs > 0 else len(bindings))

    async def one(name: str) -> Conformance:
        async with sem:
            res = await conform_binding(rt, name, facets=checked)
            return res if checked else await _retry_failed(rt, res)

    raw = await asyncio.gather(*(one(b) for b in bindings), return_exceptions=True)
    out = [r if isinstance(r, Conformance)
           else Conformance(b, "", facets=checked, error=f"{type(r).__name__}: {str(r)[:160]}")
           for b, r in zip(bindings, raw)]
    caps, problems = await asyncio.to_thread(model_capabilities, getattr(rt, "client", None), rt.cfg, list(bindings))
    for line in problems:
        log(f"[conform] {line}")
    for c in out:
        c.capabilities = caps.get(c.binding)
        log(f"[conform] {c.binding:<14} {'OK ' if c.ok else 'FAIL'} "
            + " ".join(f"{FACETS[f].label}={c.told(f).replace(' ', '-')}" for f in (c.facets or FACETS))
            + f" {c.latency_ms}ms" + (f" retried={','.join(FACETS[f].label for f in c.retried)}" if c.retried else "")
            + (f" took {' '.join(f'{k}={v / 1000:.0f}s' for k, v in c.timings.items())}" if c.timings else "")
            + (f" err={c.error}" if c.error else ""))
    return out


async def _retry_failed(rt: Runtime, res: Conformance) -> Conformance:
    """A full run's result after its failed facets were checked once more: a facet passes when either check passed. A
    run that ended in an error with every facet passed is repeated whole."""
    state = res.state()
    # a built-in seen running is a hole in tool isolation and no flake: that facet is retried only when it was not checked
    failed = tuple(f for f in FACETS if not state[f] and (f != "builtins_denied" or f in res.unchecked))
    failed = failed or (tuple(FACETS) if res.error and all(state.values()) else ())
    if not failed:
        return res
    again = await conform_binding(rt, res.binding, facets=failed)
    for f in failed:
        res.passed[f] = res.passed[f] or again.passed[f]
    res.unchecked &= again.unchecked
    after = res.state()
    res.error = again.error or (res.error if any(not after[f] for f in failed) else None)
    res.retried = failed
    res.latency_ms += again.latency_ms
    for k, v in again.timings.items():
        res.timings[k] = res.timings.get(k, 0) + v
    return res


def render(results: list[Conformance]) -> str:
    """The results as a markdown table. A targeted run shows the columns of its own facets alone."""
    cols = (results[0].facets if results else ()) or tuple(FACETS)
    out = ["| binding | model | ok | " + " | ".join(FACETS[f].header for f in cols) + " | latency |",
           "|" + "---|" * (len(cols) + 4)]
    for c in results:
        cells = [_CELLS["passed" if c.ok else "failed"]] + [_CELLS[c.told(f)] for f in cols]
        out.append(f"| `{c.binding}` | `{c.model}` | " + " | ".join(cells) + f" | {c.latency_ms} ms |"
                   + (f" {c.error}" if c.error else ""))
    return "\n".join(out) + "\n"


_CELLS = {"passed": "✅", "failed": "❌", "not checked": "not checked"}      # by `Conformance.told`


def run(rt: Runtime, bindings: list[str], *, facets: tuple[str, ...] | None = None, jobs: int = 0,
        log=print) -> list[Conformance]:
    return asyncio.run(conform(rt, bindings, facets=facets, jobs=jobs, log=log))
