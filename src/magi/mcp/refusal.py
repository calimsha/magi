"""The refusals a worker tool raises. It imports nothing from `magi`, so every module of the package can import it."""

# What opens the text a worker reads of a call the harness refused and of one that failed (`worker._failure_line`).
REFUSED = "REFUSED: "
ERROR = "ERROR: "


class ToolRefused(ValueError):
    """A tool call the harness will not run. The model reads `REFUSED: <reason>`, as for each class of
    `worker.REFUSALS`; any other exception reads `ERROR:`."""


class GateWaits(ToolRefused):
    """A pipeline's start refused for its gate alone, which is open for the operator when this is raised."""


class RateWaits(ToolRefused):
    """A pipeline's start refused only for want of a share of the request rate, or of room under a limit on logins that a later try
    finds. The share never comes where the rate is too low for any."""


class PathWaits(ToolRefused):
    """A pipeline's start refused only while the pod's path to its row is down (`supports.down`)."""


class FormatRefused(ToolRefused):
    """A hand-back refused only until its form is mended or what it owes is recorded. The model reads it as any refusal,
    but it ends the session's refusal streak instead of extending it."""
