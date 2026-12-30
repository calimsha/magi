"""The scale gate's work counters: inside a `with Work() as counts` block, hooks count what a path does, never its
time. A hook counts calls through the module attribute it patches, so a caller that bound the function by name
before the patch is not counted; test_hooks.py checks hooks against paths known to use them."""
import json
import re
import sys
from collections import Counter
from collections.abc import Callable
from contextlib import ExitStack
from pathlib import Path
from typing import Any
from unittest import mock

import magi
from magi.mcp import accountguard
from magi.state import (
    db,
    facets,
    frozen,
    gates,
    inventory,
    leases,
    lifecycle,
    placement,
    reactions,
    rows,
    store,
)
from magi.state.fold import projection

_active: list[Counter] = []


def _bump(key: str, n: int = 1) -> None:
    if _active:
        _active[-1][key] += n


_MONITOR = 4                             # the `sys.monitoring` tool id of the gate, none a profiler or coverage takes
_MAGI = f"{Path(magi.__file__).parent}/"


def _jumped(key: str, under: str) -> Callable[[Any, int, int], object]:
    """Counts as `key` a loop's step in the code under `under`; any other jump is not told again."""
    def jumped(code: Any, at: int, to: int) -> object:
        if to > at or not code.co_filename.startswith(under):
            return sys.monitoring.DISABLE
        _bump(key)
        return None
    return jumped


def _counting(fn: Callable, key: str, weight: Callable[..., int] = lambda *a, **k: 1) -> Callable:
    def wrapper(*args: Any, **kwargs: Any) -> Any:
        _bump(key, weight(*args, **kwargs))
        return fn(*args, **kwargs)
    wrapper.__name__ = getattr(fn, "__name__", key)
    return wrapper


def _after(fn: Callable, key: str, size: Callable[[Any], int]) -> Callable:
    def wrapper(*args: Any, **kwargs: Any) -> Any:
        out = fn(*args, **kwargs)
        _bump(key, size(out))
        return out
    wrapper.__name__ = getattr(fn, "__name__", key)
    return wrapper


class _Re:
    """`re` as `accountguard` sees it, counting the patterns it compiles."""

    def __getattr__(self, name: str) -> Any:
        return getattr(re, name)

    @staticmethod
    def compile(*args: Any, **kwargs: Any) -> re.Pattern:
        _bump("regex_compiled")
        return re.compile(*args, **kwargs)


def traced_connect(real: Callable) -> Callable:
    """`db.connect` whose connections count their statements while a `Work` block is open: patched for the whole
    session (`conftest.traced`), so a store opened before a block is counted in it."""
    def connect(*args: Any, **kwargs: Any):
        conn = real(*args, **kwargs)
        conn.set_trace_callback(lambda _sql: _bump("sql"))
        return conn
    return connect


def _memo(real: Callable) -> Callable:
    def memo(self: Any, name: str, key: tuple, build: Callable, **kwargs: Any):
        def counted():
            _bump("memo_builds")
            return build()
        return real(self, name, key, counted, **kwargs)
    return memo


class Work:
    """Patches the hooks and counts into `self.counts`; statements need `db.connect` traced (`traced_connect`).
    `whole`: count the loops of all of magi's code."""

    def __init__(self, whole: bool = False) -> None:
        # a step is a loop's jump back, so what a builtin walks by itself (`x in a_list`) is none
        self._steps = _jumped("loop_steps", _MAGI) if whole else _jumped("line_steps", f"{_MAGI}exec/extract/")
        self.counts: Counter = Counter()
        self._stack = ExitStack()

    def __enter__(self) -> Counter:
        s = self._stack
        s.enter_context(mock.patch.object(db, "_decode", _counting(db._decode, "decoded")))
        s.enter_context(mock.patch.object(json, "loads", _counting(json.loads, "json")))
        s.enter_context(mock.patch.object(db, "events", _after(db.events, "events", len)))
        for name in ("events_after", "newest", "recorded_at"):
            s.enter_context(mock.patch.object(db, name, _after(getattr(db, name), "paged", len)))
        s.enter_context(mock.patch.object(db, "instance_narrow", _after(db.instance_narrow, "instance_rows", len)))
        s.enter_context(mock.patch.object(db, "instance_rows", _after(db.instance_rows, "instance_rows", len)))
        # a reader that changes what it borrowed copies it (`frozen.thaw`)
        s.enter_context(mock.patch.object(frozen, "_plain", _counting(frozen._plain, "copies")))
        # `detached`: the rows an apply copies to write into, never a whole snapshot
        s.enter_context(mock.patch.object(store, "_detach", _counting(store._detach, "detached")))
        s.enter_context(mock.patch.object(frozen, "_made", _counting(frozen._made, "frozen")))
        s.enter_context(mock.patch.object(store._Cache, "memo", _memo(store._Cache.memo)))
        s.enter_context(mock.patch.object(rows, "host_names", _counting(rows.host_names, "hosts_visited")))
        s.enter_context(mock.patch.object(leases, "creds_on", _counting(
            leases.creds_on, "creds_scanned",
            lambda st, *a, ix=None, **k: 0 if ix is not None else len(st["cred_approvals"]))))
        s.enter_context(mock.patch.object(gates, "gate_match", _counting(gates.gate_match, "gates_scanned")))
        s.enter_context(mock.patch.object(rows.Names, "__init__", _counting(
            rows.Names.__init__, "names_indexed", lambda self, st, *a, **k: len(st["coverage"]))))
        s.enter_context(mock.patch.object(lifecycle, "row_held", _counting(lifecycle.row_held, "rows_asked")))
        s.enter_context(mock.patch.object(lifecycle, "takes_work", _counting(     # an open row asks `row_held`
            lifecycle.takes_work, "rows_asked", lambda st, row: int(lifecycle.done(row)))))
        s.enter_context(mock.patch.object(reactions, "_closed", _counting(
            reactions._closed, "rows_asked",
            lambda st: 0 if reactions._kept is not None and reactions._kept[0] is st["coverage"]
            else len(st["coverage"]))))
        s.enter_context(mock.patch.object(placement, "own_addresses", _counting(placement.own_addresses,
                                                                                "facts_scanned")))
        s.enter_context(mock.patch.object(facets, "_walk_leads", _counting(
            facets._walk_leads, "findings_scanned", lambda found: len(found))))
        s.enter_context(mock.patch.object(inventory, "named_hosts", _counting(
            inventory.named_hosts, "members_read", lambda st: len(st.get("scope") or ()))))
        s.enter_context(mock.patch.object(accountguard, "re", _Re()))
        for name in ("rebuild", "reference", "built"):
            s.enter_context(mock.patch.object(projection, name, _counting(getattr(projection, name),
                                                                          "projection_rebuilds")))
        _active.append(self.counts)
        watch = sys.monitoring
        watch.use_tool_id(_MONITOR, "scale")
        s.callback(watch.free_tool_id, _MONITOR)
        s.callback(watch.set_events, _MONITOR, 0)
        watch.register_callback(_MONITOR, watch.events.JUMP, self._steps)
        watch.set_events(_MONITOR, watch.events.JUMP)
        watch.restart_events()
        return self.counts

    def __exit__(self, *exc: object) -> None:
        _active.pop()
        self._stack.close()


def measured(fn: Callable[[], Any]) -> Counter:
    """The work of one call of `fn`."""
    with Work() as counts:
        fn()
    return counts


