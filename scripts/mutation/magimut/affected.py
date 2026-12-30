"""Which tests of HEAD a change between two trees' tests directories affects, by name.

A module's changed names are kept as module-level names and attribute names apart. They start from its own imports,
statements and functions whose AST changed, and grow by every statement or function that loads a changed name, across
the support modules (the ones that are neither tests nor conftest.py), until nothing is added. A name reached at run
time, or through a fixture of another file, is not seen. `scripts/mutation/README.md` ("Changed units") has the rules
and the reasons a test is reported with.
"""
from __future__ import annotations

import ast
from collections import Counter
from collections.abc import Iterator
from dataclasses import dataclass, field
from pathlib import Path

from .mutants import qualnames
from .units import digest, statement_digest

_DEFS = (ast.FunctionDef, ast.AsyncFunctionDef)
_IMPORTS = (ast.Import, ast.ImportFrom)
STAR = "*"
Reads = frozenset[tuple[str, str]]      # (the dotted name an attribute is read off, the attribute)


@dataclass(frozen=True)
class _Uses:
    """What a function or statement uses. `names` holds its parameters too, since a test takes a fixture as one."""
    names: frozenset[str]
    attrs: frozenset[str]
    reads: Reads


@dataclass
class _Dirty:
    names: set[str] = field(default_factory=set)      # module-level names
    attrs: set[str] = field(default_factory=set)      # attribute names

    def function(self, qualname: str) -> None:
        if "." in qualname:
            self.names.add(qualname.split(".")[0])
            self.attrs.add(qualname.rsplit(".", 1)[-1])
        else:
            self.names.add(qualname)


@dataclass
class _Module:
    seeds: _Dirty = field(default_factory=_Dirty)          # from its own changes
    changed: set[str] = field(default_factory=set)         # functions whose own AST changed or which are new
    functions: dict[str, _Uses] = field(default_factory=dict)
    statements: list[tuple[frozenset[str], _Uses]] = field(default_factory=list)    # what each binds, what it uses
    imported: dict[str, tuple[str, str]] = field(default_factory=dict)    # local name: (support module, its name)
    aliases: dict[str, str] = field(default_factory=dict)                 # local dotted name: support module
    stars: set[str] = field(default_factory=set)                          # support modules it star-imports
    autouse: set[str] = field(default_factory=set)


def changed_tests(base: Path, head: Path, tests: str) -> dict[str, str]:
    """Each changed test (its node id without parameters), or test file when all its tests are changed, with why."""
    files = {str(p.relative_to(root)) for root in (base, head) for p in (root / tests).rglob("*.py")}
    support = {_dotted(rel, tests): rel for rel in files if _kind(rel) == "support"}
    modules = {name: _read(base, head, rel, support, _package(rel, name)) for name, rel in support.items()
               if (head / rel).exists()}
    names = _support_names(modules)
    out: dict[str, str] = {}
    for rel in sorted(r for r in files if _kind(r) == "test" and (head / r).exists()):
        out.update(_test_file(base, head, rel, support, names))
    conftests = [str(Path(rel).parent) for rel in sorted(files) if _kind(rel) == "conftest" and _differs(base, head, rel)]
    for rel in sorted(r for r in files if _kind(r) == "test" and (head / r).exists()):
        for d in conftests:
            if rel.startswith(d + "/"):
                out = {k: v for k, v in out.items() if k.split("::")[0] != rel}
                out[rel] = f"conftest changed: {d}/conftest.py"
    return out


def removed_functions(base: Path, head: Path, tests: str) -> int:
    """How many test functions BASE's test files have and HEAD's lack."""
    n = 0
    for path in (base / tests).rglob("test_*.py"):
        ours = head / path.relative_to(base)
        kept = _functions(ast.parse(ours.read_text())) if ours.exists() else {}
        n += sum(1 for q in _functions(ast.parse(path.read_text())) if _is_test(q) and q not in kept)
    return n


def _test_file(base: Path, head: Path, rel: str, support: dict[str, str],
               names: dict[str, set[str]]) -> dict[str, str]:
    if not (base / rel).exists():
        return {rel: "new test file"}
    mod = _read(base, head, rel, support, "")
    dirty, why = _changed(mod, names)
    if STAR in dirty.names or any(names.get(m) for m in mod.stars):
        return {rel: "star import"}
    autouse = sorted(q for q in why if q in mod.autouse)
    if autouse:
        return {rel: f"autouse fixture changed: {autouse[0]}"}
    return {f"{rel}::{q.replace('.', '::')}": "test changed" if hit is None else f"uses changed name: {hit}"
            for q, hit in why.items() if _is_test(q)}


def _support_names(modules: dict[str, _Module]) -> dict[str, set[str]]:
    """The changed module-level names of each support module, settled together: they import from one another."""
    names: dict[str, set[str]] = {}
    grown = True
    while grown:
        grown = False
        for name, mod in modules.items():
            dirty, _why = _changed(mod, names)
            if dirty.names != names.get(name, set()):
                names[name], grown = dirty.names, True
    return names


def _changed(mod: _Module, names: dict[str, set[str]]) -> tuple[_Dirty, dict[str, str | None]]:
    """The module's changed names, and its changed functions, each with the changed name it loads (None: its own AST
    changed)."""
    dirty = _Dirty(set(mod.seeds.names), set(mod.seeds.attrs))
    dirty.names |= {local for local, (m, n) in mod.imported.items() if _has(names.get(m, set()), n)}
    for m in mod.stars:
        dirty.names |= names.get(m, set())
    why: dict[str, str | None] = dict.fromkeys(mod.changed)
    grown = True
    while grown:
        grown = False
        for binds, uses in mod.statements:
            if not binds <= dirty.names and _hit(mod, uses, dirty, names):
                dirty.names |= binds
                grown = True
        for q, uses in mod.functions.items():
            if q not in why and (hit := _hit(mod, uses, dirty, names)):
                why[q] = hit
                dirty.function(q)
                grown = True
    return dirty, why


def _hit(mod: _Module, uses: _Uses, dirty: _Dirty, names: dict[str, set[str]]) -> str | None:
    """The first changed name `uses` holds, as the report shows it."""
    found = sorted(uses.names & dirty.names) or [f".{a}" for a in sorted(uses.attrs & dirty.attrs)]
    if found:
        return found[0]
    return next((f"{d}.{a}" for d, a in sorted(uses.reads)
                 if d in mod.aliases and _has(names.get(mod.aliases[d], set()), a)), None)


def _has(names: set[str], name: str) -> bool:
    return name in names or STAR in names


def _read(base: Path, head: Path, rel: str, support: dict[str, str], package: str) -> _Module:
    """Module `rel` of HEAD, against BASE's file of the same path (none: an empty module)."""
    ours = ast.parse((head / rel).read_text())
    theirs = ast.parse((base / rel).read_text()) if (base / rel).exists() else ast.Module(body=[], type_ignores=[])
    mod = _Module()
    _read_statements(mod, ours, theirs)
    _read_functions(mod, ours, theirs)
    _read_imports(mod, ours, support, package)
    return mod


def _read_statements(mod: _Module, ours: ast.Module, theirs: ast.Module) -> None:
    now, before = _bindings(ours), _bindings(theirs)
    mod.seeds.names |= {STAR if k.startswith(STAR) else k for k in now.keys() | before.keys() if now.get(k) != before.get(k)}
    now_stmts, before_stmts = _plain(ours), _plain(theirs)
    kept = Counter(statement_digest(s) for s in before_stmts)
    left = Counter(statement_digest(s) for s in now_stmts)
    for s in now_stmts:
        if kept[statement_digest(s)] < left[statement_digest(s)]:
            mod.seeds.names |= _binds(s)
        mod.statements.append((_binds(s), _uses(s)))
    for s in before_stmts:
        if left[statement_digest(s)] < kept[statement_digest(s)]:
            mod.seeds.names |= _binds(s)


def _read_functions(mod: _Module, ours: ast.Module, theirs: ast.Module) -> None:
    now, before = _functions(ours), _functions(theirs)
    mod.changed = {q for q, n in now.items() if q not in before or digest(n) != digest(before[q])}
    for q in mod.changed | (before.keys() - now.keys()):
        mod.seeds.function(q)
    mod.functions = {q: _uses(n) for q, n in now.items()}
    mod.autouse = {q for q, n in now.items() if _autouse(n)}


def _bindings(tree: ast.Module) -> dict[str, str]:
    """Each local name a top-level import binds, with where it comes from; a star import as `*module`."""
    out: dict[str, str] = {}
    for s in tree.body:
        if isinstance(s, ast.Import):
            out.update({a.asname or a.name.split(".")[0]: f"import {a.name}" for a in s.names})
        elif isinstance(s, ast.ImportFrom):
            source = "." * s.level + (s.module or "")
            out.update({f"{STAR}{source}" if a.name == STAR else a.asname or a.name: f"{source}:{a.name}"
                        for a in s.names})
    return out


def _plain(tree: ast.Module) -> list[ast.stmt]:
    return [s for s in tree.body if not isinstance(s, (*_DEFS, *_IMPORTS))]


def _read_imports(mod: _Module, tree: ast.AST, support: dict[str, str], package: str) -> None:
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            mod.aliases.update({a.asname or a.name: a.name for a in node.names if a.name in support})
        elif isinstance(node, ast.ImportFrom):
            _read_from(mod, node, _absolute(node, package), support)


def _read_from(mod: _Module, node: ast.ImportFrom, module: str, support: dict[str, str]) -> None:
    for a in node.names:
        if a.name == STAR and module in support:
            mod.stars.add(module)
        elif f"{module}.{a.name}" in support:
            mod.aliases[a.asname or a.name] = f"{module}.{a.name}"
        elif module in support:
            mod.imported[a.asname or a.name] = (module, a.name)


def _absolute(node: ast.ImportFrom, package: str) -> str:
    parts = package.split(".") if package else []
    stem = ".".join(parts[:len(parts) - node.level + 1]) if node.level else ""
    return ".".join(x for x in (stem, node.module or "") if x)


def _binds(stmt: ast.stmt) -> frozenset[str]:
    """The module names a top-level statement binds; STAR for a star import."""
    out: set[str] = set()
    todo: list[ast.AST] = [stmt]
    while todo:
        node = todo.pop()
        if isinstance(node, _IMPORTS):
            out |= {STAR if a.name == STAR else a.asname or a.name.split(".")[0] for a in node.names}
        elif isinstance(node, (*_DEFS, ast.ClassDef)):
            out.add(node.name)
        elif isinstance(node, ast.Name) and isinstance(node.ctx, ast.Store):
            out.add(node.id)
        if not isinstance(node, (*_DEFS, ast.ClassDef, ast.Lambda)):
            todo.extend(ast.iter_child_nodes(node))
    return frozenset(out)


def _uses(node: ast.AST) -> _Uses:
    walked = list(_walk(node))
    names = {n.id for n in walked if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Load)}
    attrs = [n for n in walked if isinstance(n, ast.Attribute)]
    return _Uses(frozenset(names | {a.arg for a in walked if isinstance(a, ast.arg)}), frozenset(n.attr for n in attrs),
                 frozenset((d, n.attr) for n in attrs if (d := _dotted_name(n.value))))


def _walk(node: ast.AST) -> Iterator[ast.AST]:
    """`node` and the nodes under it, annotations and their nodes left out."""
    todo = [node]
    while todo:
        n = todo.pop()
        yield n
        for name, value in ast.iter_fields(n):
            if name not in ("annotation", "returns"):
                todo.extend(c for c in (value if isinstance(value, list) else [value]) if isinstance(c, ast.AST))


def _dotted_name(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute) and (stem := _dotted_name(node.value)):
        return f"{stem}.{node.attr}"
    return ""


def _functions(tree: ast.AST) -> dict[str, ast.AST]:
    """The functions of a module not inside another function, by qualified name."""
    return {q: n for n, q in qualnames(tree).items() if isinstance(n, _DEFS) and "<locals>" not in q}


def _is_test(qualname: str) -> bool:
    return qualname.rsplit(".", 1)[-1].startswith("test")


def _autouse(node: ast.AST) -> bool:
    return any(k.arg == "autouse" and isinstance(k.value, ast.Constant) and k.value.value is True
               for d in getattr(node, "decorator_list", []) for k in getattr(d, "keywords", []))


def _kind(rel: str) -> str:
    name = Path(rel).name
    return "test" if name.startswith("test_") else "conftest" if name == "conftest.py" else "support"


def _dotted(rel: str, tests: str) -> str:
    parts = list(Path(rel).relative_to(tests).with_suffix("").parts)
    return ".".join(parts[:-1] if parts[-1] == "__init__" else parts)


def _package(rel: str, name: str) -> str:
    """The package a relative import of module `name` (file `rel`) starts from."""
    return name if Path(rel).name == "__init__.py" else name.rpartition(".")[0]


def _differs(base: Path, head: Path, rel: str) -> bool:
    ours, theirs = head / rel, base / rel
    if not (ours.exists() and theirs.exists()):
        return True
    return ast.dump(ast.parse(ours.read_text())) != ast.dump(ast.parse(theirs.read_text()))
