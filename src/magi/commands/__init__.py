"""Operator commands: one registry, run by one executor (`core.execute`). The web, the console and the CLI are thin
front-ends over it, with the same names and options (docs/architecture/operator.md)."""
from . import candidates as _candidates  # noqa: F401 -- registers the readers of what their arguments name
from . import host as _host  # noqa: F401 -- registers the host commands
from . import ops as _ops  # noqa: F401 -- registers the engagement's
from .core import REGISTRY, Command, CommandError, Ctx, available_actions, execute, get

__all__ = ["REGISTRY", "Command", "CommandError", "Ctx", "available_actions", "execute", "get"]
