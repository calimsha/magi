"""Every surface that builds events writes a kind only as a writer the kinds table (`state/kinds.py`) gives it; a pair
the table refuses is one the store refuses at run time. The pairs are read from the source.

A surface's kinds are those of the events (an event dict or a model class) its functions build, followed through
what they refer to, the store, the models, the folds and what a gate kind's decision does aside. A call that names its
actor writes as that actor; a store write that names none writes as the coordinator."""
import ast
import inspect
from collections import defaultdict
from collections.abc import Callable, Iterator
from functools import cache, partial
from pathlib import Path
from typing import Any, get_args

from fixtures.content import SRC
from fixtures.source import base_of, module_of

from magi.commands import REGISTRY
from magi.config.schema import roles
from magi.coordinator import directives as DR
from magi.coordinator import gate_kinds as GK
from magi.mcp import registry
from magi.mcp import worker as MW
from magi.mcp.guard import Guard
from magi.mcp.tools_ledger import RECORDS
from magi.state import kinds as K
from magi.state import models as M
from magi.state.fold.registry import records, writer

_MODEL_OF = {f"{M.__name__}.{t.__name__}": t.model_fields["kind"].default for t in get_args(get_args(M.AnyEvent)[0])}
_UNFOLLOWED = ("magi.state.store", "magi.state.models", "magi.state.db", "magi.state.fold")
_CONTEXT = f"{MW.__name__}.{MW.WorkerContext.__qualname__}"
_TYPE_CHECKS = frozenset({"isinstance", "issubclass"})
# The store's reads that take an event and write none (`EventStore.loaded`: the instances its admission would read).
_READS = frozenset({"loaded"})
_WRITES = frozenset({"apply", "apply_many", "apply_decided", "admitted"})
_GUARD = frozenset(n for n, v in vars(Guard).items() if inspect.isfunction(v))
# The gate kinds by name: what a kind's decision does is written with the decision, by the coordinator
# (`gate_kinds.decision`), and by none who names the kind.
_GATE_KINDS = frozenset(f"{GK.__name__}.{n}" for n, v in vars(GK).items() if isinstance(v, GK.Kind))

# The consumers outside the core.
_CONSUMERS = ("magi.web.", "magi.cli.")

Pair = tuple[str, str]       # (kind, writer)


class _Mod:
    def __init__(self, path: Path) -> None:
        self.name, self.tree = module_of(path), ast.parse(path.read_text(), str(path))
        self.names: dict[str, str] = {}
        self.strings: dict[str, str] = {}
        for node in self.tree.body:
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                self.names[node.name] = f"{self.name}.{node.name}"
            elif isinstance(node, ast.Assign):
                for t in node.targets:
                    if isinstance(t, ast.Name):
                        self.names[t.id] = f"{self.name}.{t.id}"
                        if isinstance(node.value, ast.Constant) and isinstance(node.value.value, str):
                            self.strings[f"{self.name}.{t.id}"] = node.value.value
        for node in ast.walk(self.tree):
            if isinstance(node, ast.Import):
                self.names.update((a.asname, a.name) for a in node.names if a.asname)
            elif isinstance(node, ast.ImportFrom):
                base = base_of(self.name, path.name == "__init__.py", node)
                self.names.update((a.asname or a.name, f"{base}.{a.name}") for a in node.names)


@cache
def _modules() -> dict[str, _Mod]:
    return {m.name: m for m in map(_Mod, sorted(SRC.rglob("*.py")))}


@cache
def _functions() -> dict[str, tuple[ast.AST, _Mod, str | None]]:
    """Every function and method of the package by dotted name, and every module value that is no constant (a table of
    builders), each with its module and its class's name."""
    out: dict[str, tuple[ast.AST, _Mod, str | None]] = {}
    for mod in _modules().values():
        for node in mod.tree.body:
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                out[f"{mod.name}.{node.name}"] = (node, mod, None)
            elif (isinstance(node, (ast.Assign, ast.AnnAssign)) and node.value is not None
                  and not isinstance(node.value, ast.Constant)):
                out.update((f"{mod.name}.{t.id}", (node.value, mod, None))
                           for t in (node.targets if isinstance(node, ast.Assign) else [node.target])
                           if isinstance(t, ast.Name))
            elif isinstance(node, ast.ClassDef):
                cls = f"{mod.name}.{node.name}"
                out.update((f"{cls}.{n.name}", (n, mod, cls)) for n in node.body
                           if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)))
    return out


@cache
def _strings() -> dict[str, str]:
    return {q: v for mod in _modules().values() for q, v in mod.strings.items()}


def _canonical(q: str | None) -> str | None:
    """`q` as the module, function or model it names, through a package's re-export (`magi.state.Refused`)."""
    seen: set[str] = set()
    while (q is not None and q not in _modules() and q not in _functions() and q not in _MODEL_OF
           and q not in _strings() and q not in seen):
        seen.add(q)
        mod, _, name = q.rpartition(".")
        q = _modules()[mod].names.get(name) if mod in _modules() else None
    return q


def _resolve(node: ast.AST, mod: _Mod, cls: str | None) -> str | None:
    if isinstance(node, ast.Name):
        return _canonical(mod.names.get(node.id))
    if not isinstance(node, ast.Attribute):
        return None
    if isinstance(node.value, ast.Name) and node.value.id == "self" and cls is not None:
        return f"{cls}.{node.attr}"
    if (isinstance(node.value, ast.Name) and node.value.id == "ctx") or (
            isinstance(node.value, ast.Attribute) and node.value.attr == "ctx"):
        return f"{_CONTEXT}.{node.attr}"
    head = _resolve(node.value, mod, cls)
    return _canonical(f"{head}.{node.attr}") if head else None


def _kind(value: ast.AST, mod: _Mod, cls: str | None) -> str | None:
    if isinstance(value, ast.Constant):
        return value.value if value.value in K.KINDS else None
    held = _strings().get(_resolve(value, mod, cls) or "")
    return held if held in K.KINDS else None


def _actor(call: ast.Call, mod: _Mod, cls: str | None) -> str | None:
    """The writer a call names (`actor="..."`, or a module constant that holds it), None when it names none."""
    for kw in call.keywords:
        if kw.arg == "actor":
            if isinstance(kw.value, ast.Constant) and isinstance(kw.value.value, str):
                return writer(kw.value.value)
            if (held := _strings().get(_resolve(kw.value, mod, cls) or "")) is not None:
                return writer(held)
    return None


def _own_actor(call: ast.Call) -> bool:
    """A store write or admission that names no actor (`store.apply(ev)`): its events keep their own, the models'
    default, the coordinator."""
    return (isinstance(call.func, ast.Attribute) and call.func.attr in _WRITES
            and not any(kw.arg == "actor" for kw in call.keywords))


def _not_built(tree: ast.AST) -> set[int]:
    """The nodes that name a type without making an event: annotations and isinstance/issubclass's types."""
    held: list[ast.AST] = []
    for node in ast.walk(tree):
        if isinstance(node, (ast.AnnAssign, ast.arg)) and node.annotation is not None:
            held.append(node.annotation)
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.returns is not None:
            held.append(node.returns)
        elif (isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id in _TYPE_CHECKS
              and len(node.args) == 2):
            held.append(node.args[1])
    return {id(n) for h in held for n in ast.walk(h)}


def _walk(fn: ast.AST, mod: _Mod, cls: str | None, by: str) -> Iterator[tuple[str, str, int, str]]:
    """("site", kind, line, writer) for each event `fn` builds and ("ref", function, line, writer) for each function
    of the package it refers to, `by` the writer of what names no actor of its own."""
    skip = _not_built(fn)

    def visit(node: ast.AST, who: str) -> Iterator[tuple[str, str, int, str]]:
        if isinstance(node, ast.Call):
            if isinstance(node.func, ast.Attribute) and node.func.attr in _READS:
                return
            who = _actor(node, mod, cls) or (K.COORDINATOR if _own_actor(node) else who)
            for arg in node.args:          # a module handed as a value: a guard (`mcp/guard.py`), its protocol's calls
                if (m := _resolve(arg, mod, cls)) in _modules():
                    yield from (("ref", q, node.lineno, who) for n in _GUARD if (q := f"{m}.{n}") in _functions())
            if isinstance(node.func, ast.Name) and node.func.id == "dict":
                yield from (("site", k, node.lineno, who) for kw in node.keywords
                            if kw.arg == "kind" and (k := _kind(kw.value, mod, cls)))
        elif isinstance(node, ast.Dict):
            yield from (("site", k, node.lineno, who) for key, value in zip(node.keys, node.values)
                        if isinstance(key, ast.Constant) and key.value == "kind" and (k := _kind(value, mod, cls)))
        elif (isinstance(node, (ast.Name, ast.Attribute)) and isinstance(node.ctx, ast.Load)
              and id(node) not in skip and (q := _resolve(node, mod, cls)) is not None):
            if q in _MODEL_OF:
                yield "site", _MODEL_OF[q], node.lineno, who
            elif q in _functions() and q not in _GATE_KINDS and not q.startswith(_UNFOLLOWED):
                yield "ref", q, node.lineno, who
        for child in ast.iter_child_nodes(node):
            yield from visit(child, who)

    yield from visit(fn, by)


def built(root: ast.AST, mod: _Mod, cls: str | None, by: str) -> dict[Pair, list[str]]:
    """(kind, writer) -> where, for each event `root` builds itself or through what it refers to; `by` writes whatever
    names no actor of its own."""
    out: dict[Pair, list[str]] = defaultdict(list)
    seen: set[tuple[str, str]] = set()
    todo: list[tuple[ast.AST, _Mod, str | None, str, str]] = [(root, mod, cls, by, mod.name)]
    while todo:
        fn, m, c, who, name = todo.pop()
        for what, x, line, w in _walk(fn, m, c, who):
            if what == "site":
                out[x, w].append(f"{name}:{line}")
            elif (x, w) not in seen:
                seen.add((x, w))
                node, xm, xc = _functions()[x]
                todo.append((node, xm, xc, w, x))
    return dict(out)


def _root(fn: Callable[..., Any]) -> tuple[ast.AST, _Mod, str | None]:
    """The function node of `fn` (a partial is unwrapped, a lambda found by its line), its module and class."""
    while isinstance(fn, partial):
        fn = fn.func
    fn = inspect.unwrap(fn)
    q = f"{fn.__module__}.{fn.__qualname__}"
    if q in _functions():
        return _functions()[q]
    mod = _modules()[fn.__module__]
    line = fn.__code__.co_firstlineno
    node = next(n for n in ast.walk(mod.tree) if isinstance(n, (ast.Lambda, ast.FunctionDef, ast.AsyncFunctionDef))
                and line in (n.lineno, *(d.lineno for d in getattr(n, "decorator_list", ()))))
    return node, mod, None


def refused(pairs: dict[Pair, list[str]]) -> dict[Pair, list[str]]:
    """The pairs whose writer the kinds table does not give their kind."""
    return {(k, w): where for (k, w), where in pairs.items() if w not in K.KINDS[k].writers}


def _command(slug: str) -> dict[Pair, list[str]]:
    return built(*_root(REGISTRY[slug].run), K.OPERATOR)


def test_every_operator_command_writes_only_what_the_table_gives_the_operator():
    found = {slug: bad for slug in REGISTRY if (bad := refused(_command(slug)))}
    assert found == {}


def test_every_planner_directive_writes_only_what_the_table_gives_the_planner():
    """A card's event is the operator's where the table gives him the kind, else the planner's ask
    (`directives.admitted`)."""
    served = registry.served("planner") & DR.TABLE.keys()
    assert served, "the planner is served no directive"
    found = {name: bad for name in sorted(served) if (bad := refused(built(*_root(DR.TABLE[name].build), K.PLANNER)))}
    assert found == {}
    cards = [(name, card.event) for name in sorted(served) if (card := DR.TABLE[name].card) and card.event]
    carded = {name: [k for k, _ in built(*_root(event), K.PLANNER)
                     if not K.KINDS[k].writers & {K.OPERATOR, K.PLANNER}] for name, event in cards}
    assert {name: kinds for name, kinds in carded.items() if kinds} == {}


def _body(name: str) -> Callable[..., Any] | None:
    return next((getattr(cls, name) for cls in MW.BODIES if name in registry.body_names(cls)), None)


def _tool(name: str, by: str) -> dict[Pair, list[str]]:
    """What tool `name` records as `by`: a record tool's models, else what its body builds."""
    if (rec := next((r for r in RECORDS if r.name == name), None)) is not None:
        return {(m.model_fields["kind"].default, by): [f"{name} records it"] for m in rec.models}
    body = _body(name)
    return built(*_root(body), by) if body is not None else {}


def _served_tools() -> Iterator[tuple[str, str, dict[Pair, list[str]]]]:
    for role in roles("session"):
        if role != "planner":
            for name in sorted(registry.served(role)):
                yield role, name, _tool(name, K.WORKER)


def test_every_tool_a_worker_is_served_records_only_what_the_table_gives_the_worker():
    """Each record tool records only kinds its role's sessions may (`registry.records`). Which helper opens
    which gate is left to the guards (`gates.opens`, G1)."""
    found = {(role, name): bad for role, name, pairs in _served_tools() if (bad := refused(pairs))}
    assert found == {}
    unrecorded = {(role, rec.name): k for role in roles("session") for rec in RECORDS
                  if rec.name in registry.served(role) for m in rec.models
                  if not records(role, k := m.model_fields["kind"].default)}
    assert unrecorded == {}


def test_the_pipeline_driver_records_only_what_the_table_gives_the_coordinator():
    """The driver's context has the coordinator as actor (`mcp/worker.py::DRIVER`), so it and auto-ingest
    write as it."""
    found: dict[Pair, list[str]] = {}
    for q, (node, mod, cls) in _functions().items():
        if q.startswith(("magi.coordinator.driver.", "magi.mcp.autoingest.")):
            found.update(refused(built(node, mod, cls, K.COORDINATOR)))
    assert found == {}


def test_every_write_that_names_its_actor_writes_what_the_table_gives_it():
    """The core only: the web and CLI modules are not read."""
    found: dict[Pair, list[str]] = {}
    for q, (node, mod, cls) in _functions().items():
        if q.startswith((*_UNFOLLOWED, *_CONSUMERS)):
            continue
        for call in ast.walk(node):
            if isinstance(call, ast.Call) and (who := _actor(call, mod, cls)) is not None:
                for arg in (*call.args, *(kw.value for kw in call.keywords)):
                    found.update(refused(built(arg, mod, cls, who)))
    assert found == {}
