"""The event fold: each fold applies one typed event to the (state, map) dicts in place and returns a one-line
delta. It never refuses: the hooks of `registry.py` refuse what must not be recorded before it runs, and the
store checks the result.

Importing this package yields the complete registry: every event kind has one fold, and the projections are
checked against the folds (`projection.seal`)."""
from __future__ import annotations

from . import artifacts as _artifacts  # noqa: F401  (imported for registration)
from . import control as _control  # noqa: F401
from . import coverage as _coverage  # noqa: F401
from . import dead_ends as _dead_ends  # noqa: F401
from . import directory as _directory  # noqa: F401
from . import facets as _facets  # noqa: F401
from . import findings as _findings  # noqa: F401
from . import fixtures as _fixtures  # noqa: F401
from . import footholds as _footholds  # noqa: F401
from . import gates as _gates  # noqa: F401
from . import goals as _goals  # noqa: F401
from . import handlers as _handlers  # noqa: F401
from . import helpers as _helpers  # noqa: F401
from . import inventory as _inventory  # noqa: F401
from . import leases as _leases  # noqa: F401
from . import logged as _logged  # noqa: F401
from . import map as _map  # noqa: F401
from . import pipelines as _pipelines  # noqa: F401
from . import planner as _planner  # noqa: F401
from . import projection
from . import queue as _queue  # noqa: F401
from . import scanned as _scanned  # noqa: F401
from . import scope as _scope  # noqa: F401
from . import stages as _stages  # noqa: F401
from . import supports as _supports  # noqa: F401
from .registry import (
    ADMIT,
    ADMIT_PROJECTED,
    FOLD,
    FOLLOWS,
    NORMALISE,
    PLANNER_KINDS,
    TOUCHES,
    WHOLE,
    WORKER_KINDS,
    Fold,
    Touches,
    check_actor,
    fold,
    hydrated,
    needed,
    observed_keys,
    touched,
)

projection.seal()

__all__ = ["ADMIT", "ADMIT_PROJECTED", "FOLD", "FOLLOWS", "NORMALISE", "PLANNER_KINDS", "TOUCHES", "WHOLE", "WORKER_KINDS",
           "Fold", "Touches", "check_actor", "fold", "hydrated", "needed", "observed_keys", "projection", "touched"]
