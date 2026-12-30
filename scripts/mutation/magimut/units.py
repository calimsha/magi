"""The units of a module a change is judged by, and the units a list written by `magimut changed` names in a tree.

A unit is a function or method at any depth, or a top-level statement other than a function, a class with its methods.
A line belongs to the innermost unit holding it. A unit's digest leaves out positions and, for a statement, every
function inside it, so a class whose methods alone changed keeps its digest.
"""
from __future__ import annotations

import ast
import copy
import hashlib
from collections.abc import Callable
from dataclasses import dataclass

from .mutants import qualnames

FUNCTION, STATEMENT = "function", "statement"
_DEFS = (ast.FunctionDef, ast.AsyncFunctionDef)


@dataclass(frozen=True)
class Unit:
    kind: str           # FUNCTION or STATEMENT
    name: str           # a function's qualified name; a statement's first line, stripped
    first: int
    last: int
    digest: str

    def entry(self, rel: str) -> dict:
        return {"file": rel, "kind": self.kind, "name": self.name, "lines": [self.first, self.last],
                "digest": self.digest}


def units(source: str) -> list[Unit]:
    tree = ast.parse(source)
    names, lines = qualnames(tree), source.splitlines()
    out = [Unit(FUNCTION, names[n], _first(n), n.end_lineno or n.lineno, digest(n))
           for n in ast.walk(tree) if isinstance(n, _DEFS)]
    out += [Unit(STATEMENT, lines[s.lineno - 1].strip(), _first(s), s.end_lineno or s.lineno, statement_digest(s))
            for s in tree.body if not isinstance(s, _DEFS)]
    return out


def digest(node: ast.AST) -> str:
    return hashlib.sha256(ast.dump(node).encode()).hexdigest()


def statement_digest(stmt: ast.stmt) -> str:
    return digest(_shell(stmt))


def unit_of(found: list[Unit], line: int) -> Unit | None:
    holding = [u for u in found if u.first <= line <= u.last]
    return min(holding, key=lambda u: u.last - u.first, default=None)


def chooser(entries: list[dict], sources: dict[str, str]) -> Callable[[str, int], bool]:
    """Whether a line of a file of `sources` (file: text, the tree's) lies in a unit `entries` resolve to there."""
    found = {rel: units(text) for rel, text in sources.items()}
    chosen = resolve(entries, found)
    return lambda rel, line: (rel, unit_of(found[rel], line)) in chosen


def resolve(entries: list[dict], found: dict[str, list[Unit]]) -> set[tuple[str, Unit]]:
    """The units of a tree (`found`, by file) that `entries` name: in the entry's own file or, when it has none, in any
    file, so moved code is found. An entry the tree lacks names nothing."""
    chosen: set[tuple[str, Unit]] = set()
    for e in entries:
        own = [(e["file"], u) for u in found.get(e["file"], []) if _named(u, e)]
        chosen.update(own or [(rel, u) for rel, us in found.items() for u in us if _named(u, e)])
    return chosen


def _named(u: Unit, e: dict) -> bool:
    return u.kind == e["kind"] and (u.name == e["name"] if u.kind == FUNCTION else u.digest == e["digest"])


def _first(node: ast.stmt) -> int:
    return min([d.lineno for d in getattr(node, "decorator_list", [])] + [node.lineno])


class _Unfunction(ast.NodeTransformer):
    def visit_FunctionDef(self, node: ast.AST) -> None:
        return None

    visit_AsyncFunctionDef = visit_FunctionDef


def _shell(stmt: ast.stmt) -> ast.AST:
    """`stmt` without the functions inside it, which are units of their own."""
    return _Unfunction().visit(copy.deepcopy(stmt))
