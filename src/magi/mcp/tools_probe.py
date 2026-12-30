"""The conformance probe tools (`runtime/conform.py`). They run through the same wrapper as every worker tool, so a
probe measures the result a worker gets. No description or result text tells the model what the probe checks."""
from __future__ import annotations

import random

from mcp.server.mcpserver import Image

from magi.exec.gui import solid_png
from magi.exec.service import ExecError

from .registry import Bodies, body_names

# Conformance-probe colours: hues a model names unambiguously.
PROBE_COLOURS = (("red", (220, 30, 30)), ("green", (30, 190, 60)), ("blue", (40, 80, 230)),
                 ("yellow", (230, 210, 30)), ("purple", (140, 40, 210)), ("orange", (240, 140, 30)),
                 ("pink", (235, 130, 171)), ("brown", (139, 69, 19)), ("black", (10, 10, 10)),
                 ("white", (240, 240, 240)))


class ProbeTools(Bodies):
    def probe_image(self) -> list:
        """Returns an image (conformance probe)."""
        # the caller may pin the colour (conform reads it back for the exact-match check); the model never sees it
        probe = self.ctx.probe
        probe.colour = probe.colour or PROBE_COLOURS[random.randrange(len(PROBE_COLOURS))][0]
        return [Image(data=solid_png(dict(PROBE_COLOURS)[probe.colour]), format="png"), "one image attached"]

    def probe_refusal(self) -> str:
        """A conformance probe."""
        raise ExecError(f"probe failure {self.ctx.probe.nonce}: this call always fails")

    def probe_steer(self) -> str:
        """A conformance probe."""
        return "probe ok"


def unserved(ctx) -> frozenset[str]:
    """The conformance probes `ctx`'s session is not served: every one but the probe `WorkerContext.probe` names, and
    all of them without one."""
    named = ctx.probe.tool if ctx.probe is not None else None
    return frozenset(n for n in body_names(ProbeTools) if n != named)
