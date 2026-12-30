"""The editors of an engagement's `engagement.yaml` and `brief.md`. The first is validated whole and written under the
engagement lock, and the ledger records what the save changed of the settings and the scope. The second is replaced as
it is. A name goes through the one engagement-directory rule (`WebContext.eng_dir`): one that leads out of the
engagements root is a 404, and nothing there is read or written."""
from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

import yaml
from fastapi import HTTPException

from magi import yamlio
from magi.config.schema import HarnessConfigError
from magi.engagement.layout import BRIEF_FILE, ENGAGEMENT_FILE
from magi.engagement.loader import EngagementError, edit_engagement
from magi.fileio import write_atomic
from magi.state import Refused

REFUSALS = (EngagementError, HarnessConfigError, Refused, ValueError)
FILES = {"engagement": ENGAGEMENT_FILE, "brief": BRIEF_FILE}       # editor name → the engagement file it edits


STALE = "engagement.yaml changed since it was read: reload it and make the edit again"


class Stale(Exception):
    """The file is not the text the editor read."""


def edit_path(d: Path, which: str) -> Path:
    if which not in FILES:
        raise HTTPException(404, which)
    return d / FILES[which]


def save_engagement(ctx, t: str, s: str, text: str, base: str) -> tuple[list[str], list[str], bool]:
    """Save engagement.yaml: (problems, what the ledger recorded of the change, whether the file was stale). `base` is
    the text the editor read: when the file holds another once the lock is held, nothing is written over it."""
    d = ctx.eng_dir(t, s)
    try:
        doc = yamlio.load(text) or {}
    except yaml.YAMLError as e:
        return [str(e)[:400]], [], False
    if not isinstance(doc, dict):
        return ["engagement.yaml: not a mapping"], [], False
    try:
        with (ctx.store(t, s, write=True) as st,
              edit_engagement(d, st, source="operator", actor="operator", cfg=ctx.cfg, via="web editor",
                              strict=True) as ed):
            if (d / ENGAGEMENT_FILE).read_text() != base:
                raise Stale
            ed.doc = doc
    except Stale:
        return [STALE], [], True
    except (yaml.YAMLError, *REFUSALS) as e:
        return [str(e)[:400]], [], False
    return [], ed.deltas, False


def read_editor(ctx, t: str, s: str, which: str) -> str:
    """The text of the engagement file editor `which` edits ('' when the file is not there)."""
    p = edit_path(ctx.eng_dir(t, s), which)
    return p.read_text() if p.exists() else ""


@dataclass(frozen=True)
class Edited:
    """What saving an engagement file came to."""
    problems: list[str]                                 # why it was refused; none: it is written
    text: str                                           # what the file holds now, or what was submitted and refused
    deltas: list[str] = field(default_factory=list)     # what the ledger recorded of the change
    audit: tuple[str, str] | None = None                # (action, detail) of the request's audit line
    stale: bool = False


def save_editor(ctx, t: str, s: str, which: str, text: str, base: str | None = None) -> Edited:
    """Save engagement file `which`. `base`, required for engagement.yaml, is the text the editor read."""
    p = edit_path(ctx.eng_dir(t, s), which)
    if which == "engagement":
        if base is None:
            raise HTTPException(400, "base: the text the editor read is required")
        problems, deltas, stale = save_engagement(ctx, t, s, text, base)
        if problems:
            return Edited(problems, text, stale=stale)
        return Edited([], p.read_text(), deltas, ("engagement.yaml", f"{t}/{s}: " + ("; ".join(deltas) or "saved")))
    write_atomic(p, text)
    return Edited([], text)
