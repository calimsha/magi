"""The prune of the session state on the runners that no live engagement can resume.

Kept is what the ledger of each engagement outside `_archive` names: its sessions and their worker directories, in any
status, since a handler is resumed after its session ended, and the planner's session that its next turn resumes.
Everything else can go. It is listed as `archived` when an archived ledger names it, else as `orphan`: its engagement
was deleted, an earlier prune missed it, or it is a session that nothing resumes, such as a one-shot call's.

A deletion removes one listed entry and never a parent directory. Its path is held to the work root and to the shape of
a session id or a worker id.
"""
from __future__ import annotations

from .core import (
    WORKER_RE,
    Entry,
    PiStore,
    PrunePlan,
    RunnerPlan,
    apply,
    archive_owners,
    engagement_refs,
    fmt_bytes,
    keep_set,
    plan,
    prune_all,
    prune_engagement,
    turns_held,
)

__all__ = [
    "WORKER_RE",
    "Entry",
    "PiStore",
    "PrunePlan",
    "RunnerPlan",
    "apply",
    "archive_owners",
    "engagement_refs",
    "fmt_bytes",
    "keep_set",
    "plan",
    "prune_all",
    "prune_engagement",
    "turns_held",
]
