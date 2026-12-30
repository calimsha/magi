"""A module's mutants: each is one AST change at one place, made by patching the source text at the node's exact span.
`scripts/mutation/README.md` ("Mutants") lists the operators and the literals left alone.

A mutant is kept only if the patched module parses to the original tree with exactly that change and every line keeps
its number, so the coverage pass's lines map onto the mutant. Each mutant carries the lines of the statement whose
execution selects its tests: a simple statement's own lines, or a compound statement's header.
"""
from __future__ import annotations

import ast
import bisect
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import Any

ARITH: dict[type, type] = {ast.Add: ast.Sub, ast.Sub: ast.Add, ast.Mult: ast.Div, ast.Div: ast.Mult}
COMPARE: dict[type, type] = {ast.Lt: ast.LtE, ast.LtE: ast.Lt, ast.Gt: ast.GtE, ast.GtE: ast.Gt, ast.Eq: ast.NotEq,
                             ast.NotEq: ast.Eq, ast.In: ast.NotIn, ast.NotIn: ast.In, ast.Is: ast.IsNot,
                             ast.IsNot: ast.Is}
BOOLOP: dict[type, type] = {ast.And: ast.Or, ast.Or: ast.And}
TOKEN: dict[type, str] = {ast.Add: "+", ast.Sub: "-", ast.Mult: "*", ast.Div: "/", ast.Lt: "<", ast.LtE: "<=",
                          ast.Gt: ">", ast.GtE: ">=", ast.Eq: "==", ast.NotEq: "!=", ast.In: "in",
                          ast.NotIn: "not in", ast.Is: "is", ast.IsNot: "is not", ast.And: "and", ast.Or: "or"}
BOOL_CALLS = frozenset({"isinstance", "issubclass", "hasattr", "callable", "bool", "any", "all"})
SILENT = frozenset({"log", "debug", "info", "warning", "error", "exception", "journal", "note", "say", "print"})
RAISED = ("Error", "Exception", "Refused")
SHOW = 40                       # characters of a literal or expression shown as a mutant's before/after

Patch = tuple[int, int, str]    # replace source[start:end] (character offsets) with the text


@dataclass(frozen=True)
class Mutant:
    line: int                   # the changed token's line
    col: int                    # its character column (0-based)
    operator: str
    before: str
    after: str
    first: int                  # the selecting statement's lines
    last: int
    patches: tuple[Patch, ...]  # sorted, disjoint
    function: str               # the qualified name of the function or class holding it, or "<module>"
    text: str                   # its line, stripped

    @property
    def key(self) -> str:
        return f"{self.line}:{self.col}:{self.operator}:{self.after}"

    def to_json(self) -> dict:
        return {"line": self.line, "col": self.col, "op": self.operator, "before": self.before, "after": self.after,
                "first": self.first, "last": self.last, "patches": [list(p) for p in self.patches],
                "function": self.function, "text": self.text}


def apply(source: str, patches) -> str:
    """`source` with `patches` (sorted, disjoint `(start, end, text)`) applied."""
    out, at = [], 0
    for start, end, text in patches:
        out += [source[at:start], text]
        at = end
    return "".join(out) + source[at:]


def generate(source: str, executed: Callable[[int, int], object] = lambda first, last: True) -> list[Mutant]:
    """The mutants of `source` whose selecting lines `executed` accepts, in source order."""
    tree = ast.parse(source)
    finder = _Finder({child: node for node in ast.walk(tree) for child in ast.iter_child_nodes(node)})
    finder.block(tree.body, fn_bool=False, path=("body",))
    off, names = _Offsets(source), qualnames(tree)
    out = [m for c in finder.found
           if executed(c.first, c.last) and (m := _render(source, off, tree, names, c)) is not None]
    return sorted(out, key=lambda m: (m.line, m.col, m.operator, m.after))


def qualnames(tree: ast.AST) -> dict[ast.AST, str]:
    """Each function and class of `tree`, by node, with its name as `__qualname__` reads it."""
    out: dict[ast.AST, str] = {}

    def walk(node: ast.AST, prefix: str) -> None:
        for child in ast.iter_child_nodes(node):
            if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                out[child] = prefix + child.name
                walk(child, out[child] + (".<locals>." if not isinstance(child, ast.ClassDef) else "."))
            else:
                walk(child, prefix)
    walk(tree, "")
    return out


def keep(node: ast.Constant, parent: Mapping[ast.AST, ast.AST]) -> bool:
    """Whether the str literal `node` is mutated: not a docstring, an f-string's own text, or the text of a log line or
    an error message (`SILENT`, `RAISED`). `parent` maps each node of the module to the node holding it."""
    holder = parent.get(node)
    if isinstance(holder, (ast.Expr, ast.JoinedStr)):
        return False
    call = parent.get(holder) if isinstance(holder, ast.keyword) else holder
    if isinstance(call, ast.Call) and call.func is not node:
        name = _callee(call)
        if name in SILENT or (name.endswith(RAISED) and len(call.args) + len(call.keywords) == 1):
            return False
    below, up, fstring = node, holder, False
    while up is not None:
        if fstring and isinstance(up, ast.Call) and below is not up.func and _callee(up) in SILENT:
            return False
        fstring = fstring or isinstance(up, ast.JoinedStr)
        below, up = up, parent.get(up)
    return True


def _callee(call: ast.Call) -> str:
    f = call.func
    return f.id if isinstance(f, ast.Name) else f.attr if isinstance(f, ast.Attribute) else ""


@dataclass
class _Candidate:
    operator: str
    node: ast.AST               # the changed node; for `not`, the statement holding the test or the returned value
    stmt_path: tuple            # the path from the module to the statement compared after the change
    first: int
    last: int
    index: int = 0              # a compare's operator index; for `not`, 0 removes and 1 inserts


class _Finder:
    """The candidate changes of one module. Annotations are never visited, and so never mutated."""

    def __init__(self, parent: Mapping[ast.AST, ast.AST]) -> None:
        self.parent = parent
        self.found: list[_Candidate] = []

    def block(self, body: list[ast.stmt], *, fn_bool: bool, path: tuple) -> None:
        for i, stmt in enumerate(body):
            self.stmt(stmt, fn_bool, path + (i,))

    def stmt(self, s: ast.stmt, fn_bool: bool, path: tuple) -> None:
        own = (s.lineno, s.end_lineno or s.lineno)
        if isinstance(s, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            head = (min([d.lineno for d in s.decorator_list] + [s.lineno]), _header_end(s))
            for d in s.decorator_list:
                self.expr(d, path, (d.lineno, d.end_lineno or d.lineno))
            if isinstance(s, ast.ClassDef):
                for e in [*s.bases, *(k.value for k in s.keywords)]:
                    self.expr(e, path, head)
                self.block(s.body, fn_bool=False, path=path + ("body",))
            else:
                for e in [*s.args.defaults, *(d for d in s.args.kw_defaults if d is not None)]:
                    self.expr(e, path, head)
                self.block(s.body, fn_bool=_annotated_bool(s), path=path + ("body",))
            return
        head = (s.lineno, _header_end(s))
        if isinstance(s, (ast.If, ast.While)):
            self.flip_not(s, s.test, path, head)
            self.expr(s.test, path, head)
        elif isinstance(s, (ast.For, ast.AsyncFor)):
            self.expr(s.target, path, head)
            self.expr(s.iter, path, head)
        elif isinstance(s, (ast.With, ast.AsyncWith)):
            for item in s.items:
                self.expr(item.context_expr, path, head)
                if item.optional_vars is not None:
                    self.expr(item.optional_vars, path, head)
        elif isinstance(s, ast.Match):
            self.expr(s.subject, path, head)
            for i, case in enumerate(s.cases):
                case_head = (case.pattern.lineno, _header_end(case))
                for node in ast.walk(case.pattern):
                    if isinstance(node, ast.MatchValue):
                        self.expr(node.value, path, case_head)
                if case.guard is not None:
                    self.expr(case.guard, path, case_head)
                self.block(case.body, fn_bool=fn_bool, path=path + ("cases", i, "body"))
        elif isinstance(s, (ast.Try, ast.TryStar)):
            for i, h in enumerate(s.handlers):
                if h.type is not None:
                    self.expr(h.type, path, (h.lineno, _header_end(h)))
                self.block(h.body, fn_bool=fn_bool, path=path + ("handlers", i, "body"))
        elif isinstance(s, ast.Return):
            if s.value is not None:
                if _boolean_return(s.value, fn_bool):
                    self.flip_not(s, s.value, path, own)
                self.expr(s.value, path, own)
        elif isinstance(s, ast.AnnAssign):
            self.expr(s.target, path, own)
            if s.value is not None:
                self.expr(s.value, path, own)
        elif isinstance(s, ast.AugAssign):
            if type(s.op) in ARITH:
                self.found.append(_Candidate("arith", s, path, *own))
            self.expr(s.target, path, own)
            self.expr(s.value, path, own)
        else:
            for child in ast.iter_child_nodes(s):
                if isinstance(child, ast.expr):
                    self.expr(child, path, own)
        for name in ("body", "orelse", "finalbody"):
            sub = getattr(s, name, None)
            if isinstance(sub, list) and sub:
                self.block(sub, fn_bool=fn_bool, path=path + (name,))

    def flip_not(self, s: ast.stmt, value: ast.expr, path: tuple, lines: tuple[int, int]) -> None:
        if isinstance(value, ast.UnaryOp) and isinstance(value.op, ast.Not):
            self.found.append(_Candidate("not", s, path, *lines, index=0))
        elif not (isinstance(value, ast.Constant) and isinstance(value.value, bool)):
            self.found.append(_Candidate("not", s, path, *lines, index=1))

    def expr(self, e: ast.expr, path: tuple, lines: tuple[int, int]) -> None:
        for node in ast.walk(e):
            if isinstance(node, ast.BinOp) and type(node.op) in ARITH:
                self.found.append(_Candidate("arith", node, path, *lines))
            elif isinstance(node, ast.Compare):
                for i, op in enumerate(node.ops):
                    if type(op) in COMPARE:
                        self.found.append(_Candidate("compare", node, path, *lines, index=i))
            elif isinstance(node, ast.BoolOp):
                self.found.append(_Candidate("boolop", node, path, *lines))
            elif isinstance(node, ast.Constant):
                v = node.value
                if isinstance(v, bool):
                    self.found.append(_Candidate("bool", node, path, *lines))
                elif isinstance(v, (int, float)):
                    self.found.append(_Candidate("number", node, path, *lines))
                elif isinstance(v, str) and keep(node, self.parent):
                    self.found.append(_Candidate("string", node, path, *lines))


def _header_end(s: ast.AST) -> int:
    """The last line of the header of a compound statement, a handler or a case."""
    body = getattr(s, "body", None)
    lineno = getattr(s, "lineno", None) or getattr(getattr(s, "pattern", None), "lineno", 1)
    if isinstance(body, list) and body:
        return max(lineno, body[0].lineno - 1)
    return getattr(s, "end_lineno", None) or lineno


def _annotated_bool(fn: ast.FunctionDef | ast.AsyncFunctionDef) -> bool:
    r = fn.returns
    return (isinstance(r, ast.Name) and r.id == "bool") or (isinstance(r, ast.Constant) and r.value == "bool")


def _boolean_return(value: ast.expr, fn_bool: bool) -> bool:
    if isinstance(value, ast.Constant) and isinstance(value.value, bool):
        return False
    if isinstance(value, ast.UnaryOp) and isinstance(value.op, ast.Not):
        return True
    if fn_bool:
        return not isinstance(value, ast.Tuple)
    if isinstance(value, ast.Compare):
        return True
    return isinstance(value, ast.Call) and isinstance(value.func, ast.Name) and value.func.id in BOOL_CALLS


class _Offsets:
    """AST positions (line, UTF-8 byte column) as character offsets into the source, and back."""

    def __init__(self, source: str):
        self.lines = source.split("\n")
        self.starts = [0]
        for line in self.lines:
            self.starts.append(self.starts[-1] + len(line) + 1)

    def at(self, lineno: int, col: int) -> int:
        return self.starts[lineno - 1] + len(self.lines[lineno - 1].encode()[:col].decode(errors="replace"))

    def start(self, node: ast.expr) -> int:
        return self.at(node.lineno, node.col_offset)

    def end(self, node: ast.expr) -> int:
        return self.at(node.end_lineno or node.lineno, node.end_col_offset or 0)

    def position(self, offset: int) -> tuple[int, int]:
        """The 1-based line and the character column of `offset`."""
        i = bisect.bisect_right(self.starts, offset) - 1
        return i + 1, offset - self.starts[i]


def _tokens_between(source: str, a: int, b: int) -> list[tuple[int, int, str]] | None:
    """The operator tokens of `source[a:b]`, the text between two operands; None when it holds anything but those,
    parentheses, whitespace, line continuations and comments."""
    out, i = [], a
    while i < b:
        c = source[i]
        if c in " \t\f\r\n()\\":
            i += 1
        elif c == "#":
            nl = source.find("\n", i, b)
            i = b if nl < 0 else nl
        elif c.isalpha() or c == "_" or c in "+-*/<>=!":
            word = c.isalpha() or c == "_"
            j = i
            while j < b and ((source[j].isalnum() or source[j] == "_") if word else source[j] in "+-*/<>=!"):
                j += 1
            out.append((i, j, source[i:j]))
            i = j
        else:
            return None
    return out


def _short(text: str) -> str:
    text = " ".join(text.split())
    return text if len(text) <= SHOW else text[:SHOW - 1] + "…"


def _new_value(value: object) -> object:
    if isinstance(value, bool):
        return not value
    if isinstance(value, (int, float)):
        return type(value)(1) if value == 0 else type(value)(0) if value == 1 else value + 1
    return "X" if value == "" else ""


def _changed(c: _Candidate) -> tuple[Callable[[], None], Callable[[], None]]:
    """The candidate's change on the original tree, and its undo."""
    node = c.node
    if isinstance(node, (ast.BinOp, ast.AugAssign, ast.BoolOp)):
        old_op = node.op
        table = BOOLOP if isinstance(node, ast.BoolOp) else ARITH
        return (lambda: setattr(node, "op", table[type(old_op)]()), lambda: setattr(node, "op", old_op))
    if isinstance(node, ast.Compare):
        ops, old = node.ops, node.ops[c.index]
        return (lambda: ops.__setitem__(c.index, COMPARE[type(old)]()), lambda: ops.__setitem__(c.index, old))
    if isinstance(node, ast.Constant):
        value, kind, new = node.value, node.kind, _new_value(node.value)
        return (lambda: _set_constant(node, new, None), lambda: _set_constant(node, value, kind))
    field = "test" if isinstance(node, (ast.If, ast.While)) else "value"
    held = getattr(node, field)
    swapped = held.operand if c.index == 0 else ast.UnaryOp(op=ast.Not(), operand=held)
    return (lambda: setattr(node, field, swapped), lambda: setattr(node, field, held))


def _set_constant(node: ast.Constant, value: Any, kind: str | None) -> None:
    node.value, node.kind = value, kind


def _render(source: str, off: _Offsets, tree: ast.Module, names: dict[ast.AST, str], c: _Candidate) -> Mutant | None:
    built = _patches(source, off, c)
    if built is None:
        return None
    patches, before, after = built
    if any(text.count("\n") != source.count("\n", start, end) for start, end, text in patches):
        return None
    try:
        new_tree = ast.parse(apply(source, patches))
    except SyntaxError:
        return None
    do, undo = _changed(c)
    do()
    try:
        expected = ast.dump(_follow(tree, c.stmt_path))
    finally:
        undo()
    if ast.dump(_follow(new_tree, c.stmt_path)) != expected:
        return None
    line, col = off.position(patches[0][0])
    return Mutant(line, col, c.operator, before, after, c.first, c.last, tuple(patches), _scope(tree, names, c.stmt_path),
                  off.lines[line - 1].strip())


def _scope(tree: ast.Module, names: dict[ast.AST, str], path: tuple) -> str:
    """The qualified name of the function or class whose body holds the statement at `path`. A decorator, a default or a
    base belongs to the scope its definition sits in."""
    node: object = tree
    holder = "<module>"
    for step in path[:-1]:
        node = node[step] if isinstance(step, int) else getattr(node, step)   # type: ignore[index]
        if isinstance(node, ast.AST):
            holder = names.get(node, holder)
    return holder


def _follow(tree: ast.AST, path: tuple) -> ast.AST:
    node: object = tree
    for step in path:
        node = node[step] if isinstance(step, int) else getattr(node, step)   # type: ignore[index]
    assert isinstance(node, ast.AST)
    return node


def _patches(source: str, off: _Offsets, c: _Candidate) -> tuple[list[Patch], str, str] | None:
    node = c.node
    if isinstance(node, ast.AugAssign):
        old, new = TOKEN[type(node.op)] + "=", TOKEN[ARITH[type(node.op)]] + "="
        return _swap(source, [(off.end(node.target), off.start(node.value))], [old], old, new)
    if isinstance(node, ast.BinOp):
        old, new = TOKEN[type(node.op)], TOKEN[ARITH[type(node.op)]]
        return _swap(source, [(off.end(node.left), off.start(node.right))], [old], old, new)
    if isinstance(node, ast.Compare):
        left = node.left if c.index == 0 else node.comparators[c.index - 1]
        op = node.ops[c.index]
        old, new = TOKEN[type(op)], TOKEN[COMPARE[type(op)]]
        return _swap(source, [(off.end(left), off.start(node.comparators[c.index]))], old.split(), old, new)
    if isinstance(node, ast.BoolOp):
        old, new = TOKEN[type(node.op)], TOKEN[BOOLOP[type(node.op)]]
        gaps = [(off.end(a), off.start(b)) for a, b in zip(node.values, node.values[1:], strict=False)]
        return _swap(source, gaps, [old], old, new)
    if isinstance(node, ast.Constant):
        start, end = off.start(node), off.end(node)
        value = _new_value(node.value)
        if value == node.value:
            return None                                     # a float so large that n+1 is n
        text = repr(value)
        newlines = source.count("\n", start, end)
        if newlines:
            text = "(" + text + "\n" * newlines + ")"
        return [(start, end, text)], _short(source[start:end]), _short(repr(value))
    value_node = getattr(node, "test" if isinstance(node, (ast.If, ast.While)) else "value")
    start, end = off.start(value_node), off.end(value_node)
    if c.index == 0:
        if source[start:start + 3] != "not":
            return None
        return [(start, start + 3, "")], _short(source[start:end]), _short(source[start + 3:end])
    return ([(start, start, "not ("), (end, end, ")")], _short(source[start:end]),
            _short("not (" + source[start:end] + ")"))


def _swap(source: str, gaps: list[tuple[int, int]], expect: list[str], old: str,
          new: str) -> tuple[list[Patch], str, str] | None:
    """The patches replacing the operator tokens `expect` with `new` in each gap between two operands."""
    patches: list[Patch] = []
    for a, b in gaps:
        tokens = _tokens_between(source, a, b)
        if tokens is None or [t[2] for t in tokens] != expect:
            return None
        patches.append((tokens[0][0], tokens[-1][1], new))
    return patches, old, new
