"""The writer a set-up's own ledger write is recorded as, for the unit suite and for the wall-clock bench over the scale
seed (`scripts/scale_bench.py`)."""
import sys
from collections.abc import Iterator
from contextlib import contextmanager
from unittest import mock

from fixtures.frozen import REPO
from fixtures.ledger_seed import session_closed, session_opened
from pydantic import BaseModel

from magi.state import store as S
from magi.state.fold.registry import WORKER_KINDS
from magi.state.kinds import COORDINATOR, KINDS, OPERATOR, WORKER
from magi.state.models import Stamp
from magi.state.runs import WORKING

_STORE = str(REPO / "src" / "magi" / "state" / "store.py")
_TESTS = str(REPO / "tests") + "/"


@contextmanager
def granted() -> Iterator[None]:
    """For the block, a write made by code under tests/ carries the ledger's grant, as the coordinator's pass would. A
    write of any other code carries what it passes, so a control kind with no grant is refused as in a run."""
    write = S.EventStore._write

    def written(self, events, actor, wait, at, grant, *args, **kw):
        frame = sys._getframe(1)
        while frame is not None and frame.f_code.co_filename == _STORE:
            frame = frame.f_back
        if frame is not None and frame.f_code.co_filename.startswith(_TESTS):
            if grant is None:
                grant = S._GRANTS.get(self._file) or self.grant()
            events, actor, opened = _as_their_writers(self, events, actor)
            try:
                return write(self, events, actor, wait, at, grant, *args, **kw)
            finally:
                for worker in opened:
                    session_closed(self, worker)
        return write(self, events, actor, wait, at, grant, *args, **kw)
    with mock.patch.object(S.EventStore, "_write", written):
        yield


def _as_their_writers(store, events, actor):
    """(`events`, `actor`, workers whose sessions were opened): each event as the writer the kinds table names. A kind
    that is a worker's alone goes to a session opened for it, one that is not the coordinator's to the operator."""
    if actor not in (None, OPERATOR):          # a named writer's call goes as it is, its stamp with it
        return events, actor, []
    out, opened = [], []
    for event in events:
        if not isinstance(event, (dict, BaseModel)):
            return events, actor, opened
        get = event.get if isinstance(event, dict) else lambda name, e=event: getattr(e, name, None)
        named = "actor" in event if isinstance(event, dict) else "actor" in event.model_fields_set
        who = actor or (get("actor") if named else None)
        kind = KINDS.get(str(get("kind")))
        writer = {}
        if kind is not None and kind.writers == {WORKER} and who in (None, OPERATOR):
            rule = WORKER_KINDS.get(kind.name)
            role = (rule and rule.session) or "handler"
            row = None if role != "handler" else get("scope_item") or get("target") or get("from")
            wid = f"setup-{row or role}"                        # a sessions row keeps its first row
            if role == "handler":
                session_opened(store, row, f"worker:{wid}")
            else:
                store.runs.upsert_session(worker_id=wid, role=role, binding="b", session_id=None, status=WORKING,
                                          scope_item=None)
            opened.append(f"worker:{wid}")
            writer = {"actor": f"worker:{wid}", "stamp": Stamp(session=f"worker:{wid}", role=role, row=row)}
        elif actor:
            writer = {"actor": actor}
        elif not named and kind is not None and COORDINATOR not in kind.writers and OPERATOR in kind.writers:
            writer = {"actor": OPERATOR}
        out.append(event if not writer else
                   {**event, **writer} if isinstance(event, dict) else event.model_copy(update=writer))
    return out, None, opened
