"""Listing, archiving, restoring and deleting engagements (docs/architecture/engagement-directory.md, "Archiving and
deleting").

`archive` and `delete` refuse while a run is live or a turn of the planner's session runs, and hold the turn lock until
the directory has moved or gone. The runner sessions an engagement owns are read from its ledger before that, and pruned
after it: a restored engagement starts fresh sessions. A pod that is to go and cannot be removed stops the operation, so
that no evidence outlives its engagement unnoticed."""
from __future__ import annotations

import contextlib
import logging
import shutil
from collections.abc import Callable, Iterator, Sequence
from pathlib import Path
from typing import TYPE_CHECKING, Any

from magi.clock import utc_compact
from magi.commands import audit as AUDIT
from magi.engagement.layout import (
    ARTIFACTS_DIR,
    ATTACHMENTS_DIR,
    CHAT_FILE,
    ENGAGEMENT_FILE,
    GATEWAY_DIR,
    LOG_FILE,
    OUT_FILE,
    THREADS_DIR,
    TRANSCRIPTS_DIR,
    MagiProcess,
    NotAnEngagement,
    archive_dir,
    archive_ref,
    coordinator_live,
    coordinator_status,
    engagement_dir,
    engagements,
    rotated,
    turn_lock,
    turn_lock_path,
)
from magi.engagement.loader import EngagementError, engagement_from, load_engagement, read_doc
from magi.state import EventStore
from magi.state.db import LEDGER_FAILURES, LedgerTooNew, LedgerTooOld

from .runs import TURNS_FILE

if TYPE_CHECKING:
    from magi.runtime.prune.core import Ref

log = logging.getLogger(__name__)

# what `purge_evidence` drops from the engagement directory
EVIDENCE_DIRS = ("evidence", ATTACHMENTS_DIR, ARTIFACTS_DIR, TRANSCRIPTS_DIR, THREADS_DIR, GATEWAY_DIR)
EVIDENCE_FILES = (LOG_FILE, rotated(Path(LOG_FILE)).name, OUT_FILE, TURNS_FILE, CHAT_FILE)
# removes the pod of an engagement directory where no wrapper is installed; returns when it is gone, raises when it
# failed
WrapperRemove = Callable[[Path], None]


class LifecycleError(Exception):
    """A refused operation. `status` is its HTTP code."""

    def __init__(self, msg: str, status: int):
        super().__init__(msg)
        self.status = status


def owned_refs(d: Path, by_hand: str) -> list[Ref]:
    """The runner sessions engagement `d` owns; a damaged ledger owns none. A ledger this MAGI does not read is refused,
    one below the floor with `by_hand`: what the operator does himself and what stays behind."""
    from magi.runtime.prune import engagement_refs
    try:
        return engagement_refs(d)
    except LedgerTooNew as e:
        raise LifecycleError(str(e), 409) from None
    except LedgerTooOld:
        raise LifecycleError(f"{d.parent.name}/{d.name}: its ledger is below this MAGI's floor and is not read, so do it "
                             f"by hand: {by_hand}", 409) from None
    except LEDGER_FAILURES:
        return []


def prune_owned(docker_client: Callable[[], Any], cfg: dict, refs: list[Ref]) -> str:
    """Prune `refs` on the runners as far as it goes. Returns a note for the operator, '' when there was nothing."""
    if not refs:
        return ""
    try:
        from magi.runtime.prune import prune_engagement
        err = prune_engagement(docker_client(), cfg, refs)
    except Exception as e:  # noqa: BLE001 - reported to the operator, never fatal to the move
        err = f"docker: {str(e)[:120]}"
    if not err:
        return "; runner session state pruned"
    return f"; runner session state NOT fully pruned ({err}) — `magi runtime prune-plan` lists the rest"


@contextlib.contextmanager
def _live_engagement(root: Path, t: str, s: str, verb: str, procs: Sequence[MagiProcess]) -> Iterator[Path]:
    """The directory of `<t>/<s>`, with no run live on it and its turn lock held, so that no turn of the planner's
    session starts meanwhile. LifecycleError otherwise. `procs`: the magi processes alive where coordinators run."""
    try:
        src = engagement_dir(root, t, s)
    except NotAnEngagement:
        raise LifecycleError(f"no engagement {t}/{s}", 404) from None
    if coordinator_live(src, procs=procs):
        raise LifecycleError(f"stop the coordinator before {verb}", 409)
    lock = turn_lock_path(src)
    with turn_lock(src) as taken:
        if not taken:
            raise LifecycleError(f"a turn of the planner's session is running: wait for it to end before {verb}", 409)
        yield src
        lock.unlink(missing_ok=True)


def _removed_by_hand(d: Path) -> str:
    return (f"remove the directory {d}; its runner sessions and its pod with the workspace stay behind, and `magi audit "
            "sweep` drops its audit lines")


def purge_pod(d: Path, cfg: dict, docker_client: Callable[[], Any], *, wrapper_remove: WrapperRemove | None = None) -> str:
    """Remove the engagement's pod with its private workspace, through `wrapper_remove` where no Exegol wrapper is
    installed. Returns a note; LifecycleError when it could not be done."""
    from magi.pods.manager import PodManager
    try:
        eng = load_engagement(d)
        pm = PodManager(cfg.get("pods", {}), client=docker_client())
        if wrapper_remove is not None and not pm.wrapper_available():
            if pm.info_for(eng, d) is None:
                return f"; no container {pm.container_for(eng)}"
            wrapper_remove(d)
            return f"; {pm.container_for(eng)} removed through the Exegol wrapper with its private workspace"
        return "; " + pm.purge(eng, d)
    except EngagementError as e:
        raise LifecycleError(f"pod workspace not purged: {e}", 409) from None
    except Exception as e:  # noqa: BLE001 - docker, the wrapper or the host agent: reported, and the operation stops
        raise LifecycleError(f"pod workspace not purged ({str(e)[:200]}) — nothing was moved or deleted", 409) from None


def _audit_lines(root: Path, verb: str, step: Callable[[AUDIT.Trail], int]) -> str:
    """Run `step` under the trail's lock and return a note: how many audit lines it moved or dropped, or why they stay
    for a sweep. The directory has moved or gone by then, so a failure here undoes nothing."""
    try:
        with AUDIT.rewriting(root) as trail:
            n = step(trail)
    except OSError as e:
        return f"; audit lines left in the root's trail ({str(e)[:120]}) — `magi audit sweep` files them"
    return f"; {n} audit line(s) {verb}"


def archive(root: Path, t: str, s: str, *, cfg: dict, docker_client: Callable[[], Any], purge_evidence: bool = False,
            wrapper_remove: WrapperRemove | None = None, procs: Sequence[MagiProcess] = ()) -> tuple[Path, str]:
    """Move an engagement into the archive. `purge_evidence` first removes its pod and drops the evidence and the run
    logs; the ledger, the findings and the deliverables stay. Returns (the archived directory, a note)."""
    with _live_engagement(root, t, s, "archiving", procs) as src:
        dst = archive_dir(root, t, s, utc_compact())
        refs = owned_refs(src, f"move {src} to {dst}, its parent made first; its runner sessions and its pod stay "
                               "behind, and `magi audit sweep` files its audit lines")
        note = ""
        if purge_evidence:
            note = purge_pod(src, cfg, docker_client, wrapper_remove=wrapper_remove)
            for sub in EVIDENCE_DIRS:
                if (src / sub).is_dir() and not (src / sub).is_symlink():
                    shutil.rmtree(src / sub)
            for name in EVIDENCE_FILES:
                (src / name).unlink(missing_ok=True)
            note += f"; {', '.join([*(f'{x}/' for x in EVIDENCE_DIRS), *EVIDENCE_FILES])} dropped"
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.move(str(src), str(dst))
    note += _audit_lines(root, "moved", lambda trail: trail.move_out(f"{t}/{s}", dst / AUDIT.ENGAGEMENT_TRAIL))
    return dst, note + prune_owned(docker_client, cfg, refs)


def _archived(root: Path, t: str, name: str) -> tuple[Path, str]:
    """(directory, slug) of the archived engagement `<t>/<slug>@<stamp>`, else LifecycleError."""
    ref = archive_ref(name)
    if ref is not None:
        with contextlib.suppress(NotAnEngagement):
            return engagement_dir(root, t, name, archived=True), ref[0]
    raise LifecycleError(f"no archived engagement {t}/{name}", 404)


def restore(root: Path, t: str, name: str) -> tuple[Path, str]:
    """Move the archived `<t>/<slug>@<stamp>` back to `<root>/<t>/<slug>`, with its audit lines. Returns (the restored
    directory, a note)."""
    src, slug = _archived(root, t, name)
    dst = Path(root) / t / slug
    if dst.exists():
        raise LifecycleError(f"{t}/{slug} already exists — rename or delete it first", 409)
    with AUDIT.rewriting(root) as trail:
        returned = trail.move_in(src / AUDIT.ENGAGEMENT_TRAIL)
        shutil.move(str(src), str(dst))
        dropped = trail.sweep({f"{t}/{name}"}).dropped
    return dst, f"; {returned} audit line(s) moved back" + (f", {dropped} naming the archive dropped" if dropped else "")


def _pod_in_use(root: Path, archived: Path) -> bool:
    """Whether an engagement outside the archive has the same pod container as the archived one."""
    from magi.pods.manager import PodManager
    try:
        name = PodManager.container_for(load_engagement(archived))
    except (EngagementError, OSError, ValueError) as e:     # purge_pod reads it again and refuses
        log.warning("archived engagement %s names no pod: %s", archived, e)
        return False
    for _t, _s, d in engagements(root):
        with contextlib.suppress(Exception):
            if PodManager.container_for(load_engagement(d)) == name:
                return True
    return False


def delete_archived(root: Path, t: str, name: str, *, cfg: dict, docker_client: Callable[[], Any],
                    wrapper_remove: WrapperRemove | None = None) -> str:
    """Remove an archived engagement with its audit file, its runner sessions and its pod, which stays when an
    engagement outside the archive has one of the same name. Returns a note."""
    src, slug = _archived(root, t, name)
    refs = owned_refs(src, _removed_by_hand(src))
    lines = AUDIT.count(src / AUDIT.ENGAGEMENT_TRAIL)
    if not (src / ENGAGEMENT_FILE).exists():
        note = ""                                   # no engagement file: no pod is known
    elif _pod_in_use(root, src):
        note = "; pod left in place (a live engagement uses the same pod)"
    else:
        note = purge_pod(src, cfg, docker_client, wrapper_remove=wrapper_remove)
    shutil.rmtree(src)
    note += _audit_lines(root, "deleted", lambda trail: lines + trail.sweep({f"{t}/{slug}", f"{t}/{name}"}).dropped)
    return note + prune_owned(docker_client, cfg, refs)


def delete(root: Path, t: str, s: str, *, cfg: dict, docker_client: Callable[[], Any], remove_pod: bool = True,
           wrapper_remove: WrapperRemove | None = None, procs: Sequence[MagiProcess] = ()) -> str:
    """Remove an engagement, with `remove_pod` its pod first, then its audit lines and its runner sessions. Returns a
    note."""
    with _live_engagement(root, t, s, "deleting", procs) as src:
        refs = owned_refs(src, _removed_by_hand(src))
        note = purge_pod(src, cfg, docker_client, wrapper_remove=wrapper_remove) if remove_pod else "; pod left in place"
        shutil.rmtree(src)
    note += _audit_lines(root, "deleted", lambda trail: trail.drop(f"{t}/{s}"))
    return note + prune_owned(docker_client, cfg, refs)


def list_engagements(root: Path) -> list[dict]:
    """A row for each engagement outside the archive. Whether a run is live is read from the heartbeat and the lock, not
    from a process table."""
    out: list[dict] = []
    for t, slug, d in engagements(root):
        row: dict[str, Any] = {"type": t, "slug": slug, "work": "?", "owner": "?", "mode": "?", "status": "never run", "alive": False}
        try:
            s = EventStore(d, readonly=True)
            try:
                if (pair := s.glance().pair) is not None:
                    row.update(pair._asdict())
            finally:
                s.close()
            with contextlib.suppress(EngagementError):
                row["mode"] = engagement_from(read_doc(d), pair=pair).mode     # in force: engagement.yaml's, else the owner's
        except Exception as e:  # noqa: BLE001 - one unreadable ledger must not hide the others
            row["status"] = f"error: {str(e)[:80]}"
            out.append(row)
            continue
        co = coordinator_status(d)
        row.update(status=str(co.get("status") or "?"), alive=co["alive"])
        out.append(row)
    return out


def list_archived(root: Path) -> list[str]:
    """The archived engagements as `<directory>/<slug>@<stamp>`."""
    return [f"{t}/{name}" for t, name, _d in engagements(root, archived=True)]
