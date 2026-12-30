"""A runtime for the conformance run whose sessions pass it: the first turn answers with the binding's code name and
the resumed one says the nonce back. A test makes a binding slow (`delay`) or broken (`fail`), and reads every prompt
in `prompts`."""
import asyncio
from types import SimpleNamespace

from fixtures.runtime import FakeDriver

from magi.runtime import conform as C
from magi.runtime.base import PromptResult, SessionSpec, Usage


def fake_rt():
    class Session:
        def __init__(self, rt, binding):
            self.rt, self.binding = rt, binding
            self.session_id = f"sid-{binding}"
            self.closed = False

        async def prompt(self, text, emit=None):
            self.rt.prompts.append((self.binding, text))
            if self.rt.fail == self.binding:
                raise RuntimeError("boom: backend exploded")
            if "Remember this" in text:                                   # first turn: reply with the code name, remember the nonce
                self.rt.nonce[self.binding] = text.rsplit("Code word: ", 1)[1]
                reply = f"ok {self.rt.codename[self.binding]}"
                await asyncio.sleep(self.rt.delay.get(self.binding, 0))
            else:                                                        # resume turn: echo the nonce back
                reply = self.rt.nonce.get(self.binding, "forgotten")
            return PromptResult("end_turn", reply, Usage(input_tokens=10, output_tokens=5, context_used=42,
                                                        context_size=1000, cost_usd=0.001), [], None)

        async def close(self):
            self.closed = True

    class FakeRT(SimpleNamespace):
        pass

    rt = FakeRT(prompts=[], delay={}, fail=None, codename={}, nonce={})
    rt.cfg = {"bindings": {}}
    rt.skills = None

    def binding(name):
        return {"name": name, "model": f"m-{name}"}

    def driver_for(b, worker=""):
        return FakeDriver(lambda spec: Session(rt, spec.binding)), {"container": f"magi-runner-{b['name']}"}

    def make_spec(b, runner, **kw):
        rt.codename[b["name"]] = kw["system_prompt"].rsplit("code name is ", 1)[1].strip()
        return SessionSpec(worker_id=kw["worker_id"], role=kw["role"], binding=b["name"], model=b["model"],
                           system_prompt=kw["system_prompt"], mcp_url=None, cwd="/work")

    async def _prompt(session, text, emit=None, timeout=None):
        return await asyncio.wait_for(session.prompt(text), timeout=timeout)

    rt.binding, rt.driver_for, rt.make_spec, rt.prompt_turn = binding, driver_for, make_spec, _prompt
    return rt


def conform_run(rt, names, facets=None):
    """`conform` on the fake runtime. Its check of the built-in tools needs a live hub and runner, so it passes here
    unless the test patched it."""
    real = C.builtins_check
    if real.__module__ == C.__name__:
        async def denied(*a, **kw):
            return True
        C.builtins_check = denied
    try:
        return asyncio.run(C.conform(rt, names, facets=facets))
    finally:
        C.builtins_check = real
