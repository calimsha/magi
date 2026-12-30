"""The files that write a control kind, pinned in `ledger_pins/control_writers.txt`: a new pair needs the operator's word
(ADR-0047), and one that goes leaves the list in the same commit."""
import ast
from collections import Counter, defaultdict
from collections.abc import Iterator
from functools import cache
from pathlib import Path
from typing import get_args

from fixtures.content import SRC
from fixtures.source import base_of, module_of

from magi.state import kinds as K
from magi.state import models as M

PINS = Path(__file__).resolve().parent / "ledger_pins"


# A file writes control kind k where it holds an event dict of k, or refers to k's model or a builder of k (`_builders`).
# Not scanned: the models and folds. Not seen: a kind named only through a variable or an attribute (`lc.events(...)`).
CONTROL = K.granted()
_MODEL_OF = {f"{M.__name__}.{t.__name__}": t.model_fields["kind"].default for t in get_args(get_args(M.AnyEvent)[0])}
CONTROL_MODELS = {name: kind for name, kind in _MODEL_OF.items() if kind in CONTROL}
_TYPE_CHECKS = frozenset({"isinstance", "issubclass"})
_ROW_COMMANDS = tuple(f"magi.coordinator.live_commands.{n}" for n in ("COMMANDS", "HOLD", "REOPEN"))
_BUILDERS_OUTSIDE_STATE = (*_ROW_COMMANDS, "magi.coordinator.gate_kinds.answer_held_asks")


def _scanned(path: Path) -> bool:
    rel = path.relative_to(SRC).as_posix()
    return rel != "state/models.py" and not rel.startswith("state/fold/")


@cache
def _modules() -> dict[str, tuple[Path, ast.Module, dict[str, str]]]:
    """Every module of the package: its file, its tree, and what each name it binds stands for (a dotted name)."""
    out = {}
    for path in sorted(SRC.rglob("*.py")):
        mod, tree = module_of(path), ast.parse(path.read_text(), str(path))
        names: dict[str, str] = {}
        for node in tree.body:
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                names[node.name] = f"{mod}.{node.name}"
            elif isinstance(node, ast.Assign):
                names.update((t.id, f"{mod}.{t.id}") for t in node.targets if isinstance(t, ast.Name))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                names.update((a.asname, a.name) for a in node.names if a.asname)
            elif isinstance(node, ast.ImportFrom):
                base = base_of(mod, path.name == "__init__.py", node)
                names.update((a.asname or a.name, f"{base}.{a.name}") for a in node.names)
        out[mod] = (path, tree, names)
    return out


def _resolve(node: ast.AST, names: dict[str, str]) -> str | None:
    if isinstance(node, ast.Name):
        return names.get(node.id)
    if isinstance(node, ast.Attribute) and (head := _resolve(node.value, names)):
        return f"{head}.{node.attr}"
    return None


@cache
def _constants() -> dict[str, str]:
    """Each module-level constant that holds a control kind, by its dotted name."""
    return {f"{mod}.{t.id}": node.value.value for mod, (_, tree, _) in _modules().items() for node in tree.body
            if isinstance(node, ast.Assign) and isinstance(node.value, ast.Constant) and node.value.value in CONTROL
            for t in node.targets if isinstance(t, ast.Name)}


def _kind_of(value: ast.AST, names: dict[str, str]) -> str | None:
    if isinstance(value, ast.Constant):
        return value.value if value.value in CONTROL else None
    return _constants().get(_resolve(value, names) or "")


def _not_writes(tree: ast.AST) -> set[int]:
    """The nodes of `tree` that name a type without making an event: annotations and isinstance/issubclass's types."""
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


def _sites(tree: ast.AST, names: dict[str, str]) -> Iterator[tuple[str, int]]:
    """(kind, line) of each event dict or model class of a control kind under `tree`."""
    skip = _not_writes(tree)
    for node in ast.walk(tree):
        if isinstance(node, ast.Dict):
            yield from ((kind, node.lineno) for key, value in zip(node.keys, node.values)
                        if isinstance(key, ast.Constant) and key.value == "kind" and (kind := _kind_of(value, names)))
        elif isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == "dict":
            yield from ((kind, node.lineno) for kw in node.keywords
                        if kw.arg == "kind" and (kind := _kind_of(kw.value, names)))
        elif (isinstance(node, (ast.Name, ast.Attribute)) and isinstance(node.ctx, ast.Load) and id(node) not in skip
              and (kind := CONTROL_MODELS.get(_resolve(node, names) or ""))):
            yield kind, node.lineno


def _functions(mod: str, tree: ast.Module) -> Iterator[tuple[str, ast.FunctionDef | ast.AsyncFunctionDef]]:
    return ((f"{mod}.{n.name}", n) for n in tree.body if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)))


def _bound(tree: ast.Module, name: str) -> Iterator[ast.AST]:
    """What module-level `name` is: its function, or the value assigned to it."""
    for n in tree.body:
        if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)) and n.name == name:
            yield n
        elif isinstance(n, (ast.Assign, ast.AnnAssign)) and n.value is not None and any(
                isinstance(t, ast.Name) and t.id == name for t in (n.targets if isinstance(n, ast.Assign) else [n.target])):
            yield n.value


@cache
def _builders() -> dict[str, frozenset[str]]:
    """Each builder of a control kind, with the kinds it builds: a function of `magi.state` (models and folds
    aside), or one of `_BUILDERS_OUTSIDE_STATE`, that holds a write site or refers to a builder."""
    state = [(mod, tree, names) for mod, (path, tree, names) in _modules().items()
             if mod.startswith("magi.state.") and _scanned(path)]
    held = [(q, fn, names) for mod, tree, names in state for q, fn in _functions(mod, tree)]
    for q in _BUILDERS_OUTSIDE_STATE:
        mod, _, name = q.rpartition(".")
        _, tree, names = _modules()[mod]
        held += [(q, node, names) for node in _bound(tree, name)]
    built = {q: frozenset(k for k, _ in _sites(fn, names)) for q, fn, names in held}
    while True:
        grown = {q: built[q].union(*(built[r] for node in ast.walk(fn) if (r := _resolve(node, names)) in built))
                 for q, fn, names in held}
        if grown == built:
            return {q: kinds for q, kinds in built.items() if kinds}
        built = grown


def _reads_events(tree: ast.AST) -> set[int]:
    """The nodes of the functions of `tree` that read an `.events` attribute (a row command's)."""
    return {id(n) for f in ast.walk(tree) if isinstance(f, (ast.FunctionDef, ast.AsyncFunctionDef))
            and any(isinstance(a, ast.Attribute) and a.attr == "events" for a in ast.walk(f)) for n in ast.walk(f)}


def control_writers() -> dict[tuple[str, str], list[str]]:
    """(file under src/magi, control kind) -> where the file writes it (`line`, or `line via builder`)."""
    out: dict[tuple[str, str], list[str]] = defaultdict(list)
    builders = _builders()
    for mod, (path, tree, names) in _modules().items():
        if not _scanned(path):
            continue
        rel = path.relative_to(SRC).as_posix()
        for kind, line in _sites(tree, names):
            out[rel, kind].append(str(line))
        recording = _reads_events(tree)
        for node in ast.walk(tree):
            if not isinstance(node, (ast.Name, ast.Attribute)):
                continue
            ref = _resolve(node, names)
            if ref in builders and ref.rpartition(".")[0] != mod and (ref not in _ROW_COMMANDS or id(node) in recording):
                for kind in builders[ref]:
                    out[rel, kind].append(f"{node.lineno} via {ref}")
    return dict(out)


def _listed() -> list[tuple[str, str]]:
    """The pairs `ledger_pins/control_writers.txt` lists (`<file> <kind>`, a `#` starting a comment)."""
    rows = (line.partition("#")[0].split() for line in (PINS / "control_writers.txt").read_text().splitlines())
    return [(f, k) for f, k in filter(None, rows)]


def test_no_file_writes_a_control_kind_it_is_not_listed_for():
    listed, found = _listed(), control_writers()
    assert [p for p, c in Counter(listed).items() if c > 1] == []
    new = {f"{f} {k}": found[f, k] for f, k in sorted(set(found) - set(listed))}
    assert new == {}, "a file writes a control kind it is not listed for (control has one writer: state/kinds.py)"
    assert sorted(set(listed) - set(found)) == [], "a listed pair is gone: remove it from the pin"
    assert [f"{f} {k}" for f, k in sorted(found) if f.startswith("mcp/")] == [], "a tool thread writes control"
