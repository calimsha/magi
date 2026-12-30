"""What a program's source repeats: its loops, functions and comprehensions, and how many rounds a loop makes as far as the text
states them. A Python program is read by its own grammar, any other by its lines. The noise guard counts requests by it, and the
delete guard finds the loop that a delete stands in."""
from __future__ import annotations

import ast
import itertools
import math
import re
import warnings
from collections import Counter
from collections.abc import Callable, Collection, Iterable, Iterator, Mapping
from typing import NamedTuple

LOOP, SOURCE = "request loop", -1

# A line of a program's source that opens the block of the deeper-indented lines after it: a loop or a named function.
_BLOCK = re.compile(r"([ \t]*)(?:(?:async[ \t]+)?(?:for|while)\b.*:|.*\b(?:for|while|foreach)\b.*\{|"
                    r"(?:async[ \t]+)?def[ \t]+(\w+)[ \t]*\(.*:|.*\bfunction[ \t]+(\w+)[ \t]*\(.*\{)[ \t]*(?:(?:#|//).*)?")
INLINE = re.compile(r"\bfor\b[^\n]*\bin\b")                      # a comprehension / one-line loop: the line is the body

# what a loop header states about its count: range(N), range(a, b[, step]), a..b[..s], seq [a [s]] b, i < N, N.times
_RANGE = re.compile(r"range\(\s*(?:(-?\d+)\s*,\s*)?(-?\d+)\s*(?:,\s*(-?\d+)\s*)?\)")
_DOTS = re.compile(r"(?<![\w.])(-?\d+)\.\.(-?\d+)(?:\.\.(-?\d+))?(?![\w.])")
_OPTION = r"(?:\s+-(?:w|-equal-width|(?:[sf]|-separator|-format)(?:=|[ \t]*)(?:'[^']*'|\"[^\"]*\"|[^\s'\"$`;|&()]+)))*"      # of `seq`
_SEQ = re.compile(rf"\bseq{_OPTION}\s+(?:(-?\d+)\s+(?:(-?\d+)\s+)?)?(-?\d+){_OPTION}(?![\w.$`]|[ \t]+[\w.$`'\"-](?!>))")
_BOUND = re.compile(r"(?:<|-lt|-le)\s*=?\s*(\d+)(?![\w.$`])|\b(\d+)\.times\b")
_ITEMS = re.compile(r"\b(?:in|of)\s*[\[(]([^\[\]()]*)[\])]")      # a list literal: `in [a, b, c]`, `in (1, 2)`


def stated(header: str) -> int | None:
    """The largest count of rounds that a loop's header states; None when it states none, as `seq 1 $N` does."""
    ranges = [(a or 0, b, s, 1) for a, b, s in _RANGE.findall(header)]                 # its end is no round
    ranges += [(a, b, s, 0) for a, b, s in _DOTS.findall(header)] + [(a or 1, b, s, 0) for a, s, b in _SEQ.findall(header)]
    found = [(abs(int(b) - int(a)) - less) // max(1, abs(int(s or 1))) + 1 for a, b, s, less in ranges]
    found += [int(n or times) for n, times in _BOUND.findall(header)]
    found += [sum(map(bool, map(str.strip, body.split(",")))) for body in _ITEMS.findall(header)]
    return max(found, default=None)


def combined(of: Callable[[Iterable[int]], int], counts: Collection[int | None]) -> int | None:
    """The rounds of loops in one another (`of`: `math.prod`) or after one another (`sum`); None when one is not stated."""
    return None if None in counts else of(n for n in counts if n is not None)


# The calls that go once through what their first argument holds, the views of a dict and the calls that change a list.
_THROUGH = frozenset({"enumerate", "list", "reversed", "set", "sorted", "tuple", "zip"})
_VIEWS, _CHANGES = frozenset({"items", "keys", "values"}), frozenset({"add", "append", "extend", "insert", "setdefault", "update"})
# What only reads a list whose name stands in it. Anything else may hand the list on to what adds to it (`q = p`, `fill(p)`).
_READS = _THROUGH | {"any", "all", "len", "max", "min", "print", "range", "str"}
_READERS = (ast.For, ast.AsyncFor, ast.While, ast.If, ast.comprehension, ast.Attribute, ast.Subscript, ast.Compare, ast.BinOp,
            ast.UnaryOp, ast.FormattedValue, ast.Starred)


def _items(e: ast.expr, given: Mapping[str, ast.expr]) -> int | None:
    """The rounds of a Python loop over `e`, at most; None where the program does not spell them. `given`: the value of each
    name that keeps the one it is given (`_given`)."""
    match e:
        case ast.List(elts) | ast.Tuple(elts) | ast.Set(elts) | ast.Dict(keys=elts):
            return None if any(x is None or isinstance(x, ast.Starred) for x in elts) else len(elts)
        case ast.Constant(str(text)):
            return len(text)
        case ast.Call(ast.Name("range"), ends):
            return stated(f"range({', '.join(ast.unparse(given.get(x.id, x) if isinstance(x, ast.Name) else x) for x in ends)})")
        case ast.Call(ast.Name(name), [inner, *_]) if name in _THROUGH:
            return _items(inner, given)
        case ast.Call(ast.Attribute(inner, name), []) if name in _VIEWS:
            return _items(inner, given)
        case ast.Subscript(_, ast.Slice(_, ast.Constant(int(most)), None)) if most >= 0:
            return most
        case ast.Name(name) if name in given:                             # an empty one is filled somewhere else
            return _items(given[name], {n: v for n, v in given.items() if n != name}) or None
    return None


class Block(NamedTuple):
    """A loop, a function, or a command that sends many requests itself."""
    name: str                      # a function's, "" for another
    header: str                    # what opens it
    body: str
    inside: range                  # the commands in it; the lines, in a program's source
    opens: int                     # the one that opens it
    rounds: int | None             # a loop's, or the requests of a command; None: the text does not state them
    text: int = SOURCE             # which text of the line holds it (`Line.texts`)
    kind: str = LOOP               # as `Volume.kind`
    tool: str | None = None        # as `Volume.tool`


def _python(source: str) -> list[Block] | None:
    """The blocks of a Python program by its own grammar (`_grammar`); None for a source that is no whole one, or nested too deep."""
    try:
        with warnings.catch_warnings(action="ignore"):                    # of an escape that no string has
            return [*_grammar(source, [*ast.walk(ast.parse(source))])]
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        return None


def _given(nodes: list[ast.AST]) -> dict[str, ast.expr]:
    """The value of each name that a program of `nodes` gives one once, and neither changes nor hands on to what may."""
    names = Counter(n.id for n in nodes if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Store))
    names.update(n.arg for n in nodes if isinstance(n, ast.arg))
    for n in nodes:
        changes = isinstance(n, ast.Attribute) and n.attr in _CHANGES or isinstance(n, ast.Subscript) and isinstance(n.ctx, ast.Store)
        if changes or not (isinstance(n, _READERS) or isinstance(n, ast.Call) and isinstance(n.func, ast.Name) and n.func.id in _READS):
            names.update(c.id for c in ast.iter_child_nodes(n) if isinstance(c, ast.Name) and isinstance(c.ctx, ast.Load))
    values = [(t, n.value) for n in nodes if isinstance(n, ast.Assign) for t in n.targets]
    values += [(n.target, n.value) for n in nodes if isinstance(n, ast.AnnAssign) and n.value is not None]
    return {t.id: v for t, v in values if isinstance(t, ast.Name) and names[t.id] == 1}


def _grammar(source: str, nodes: list[ast.AST]) -> Iterator[Block]:
    """The blocks among the `nodes` of Python program `source`, one that stands in another after it. The header of a
    comprehension is the lines it stands on, its body what it does each round."""
    given, lines = _given(nodes), source.split("\n")
    for n in nodes:
        if isinstance(n, ast.For | ast.AsyncFor | ast.While | ast.FunctionDef | ast.AsyncFunctionDef):
            opens, first, last = n.lineno - 1, n.body[0].lineno - 1, n.body[-1].end_lineno or 0       # an `else` is no round
            header, name = "\n".join(lines[opens:max(first, opens + 1)]), getattr(n, "name", "")
            rounds = 1 if name else _items(n.iter, given) if isinstance(n, ast.For | ast.AsyncFor) else stated(header)
            yield Block(name, header, "\n".join(lines[first:last]), range(first, last), opens, rounds)
        elif isinstance(n, ast.ListComp | ast.SetComp | ast.DictComp | ast.GeneratorExp):
            each = [n.key, n.value] if isinstance(n, ast.DictComp) else [n.elt]
            each += [x for g in n.generators for x in g.ifs] + [g.iter for g in n.generators[1:]]
            opens, last = n.lineno - 1, n.end_lineno or 0
            yield Block("", "\n".join(lines[opens:last]), "\n".join(map(ast.unparse, each)), range(opens, last), opens,
                        combined(math.prod, [_items(g.iter, given) for g in n.generators]))


def blocks(source: str, held: Iterable[tuple[int, str]] = ()) -> Iterator[Block]:
    """Each block of a program's source, or of a line and the programs `held` in it, each with where it starts: by the grammar of
    Python (`_python`), and what is no whole Python program by its lines: each block, then each one-line comprehension, whose
    line is its header and its body."""
    for at, program in held:
        if (found := _python(program)) is not None:
            n = source.count("\n", 0, at)
            yield from (b._replace(inside=range(b.inside.start + n, b.inside.stop + n), opens=b.opens + n) for b in found)
            source = source[:at] + re.sub(r"[^\n]", " ", program) + source[at + len(program):]
    if (found := _python(source)) is not None:
        yield from found
        return
    lines = source.split("\n")
    for n, line in enumerate(lines):
        if (m := _BLOCK.fullmatch(line)) is not None:
            indent, name = len(m[1].expandtabs()), m[2] or m[3] or ""
            body = [*itertools.takewhile(lambda ln, indent=indent: not ln.strip() or len(ln) - len(ln.lstrip()) > indent,
                                         itertools.islice(lines, n + 1, None))]
            yield Block(name, line, "\n".join(body), range(n + 1, n + 1 + len(body)), n, 1 if name else stated(line))
    yield from (Block("", ln, ln, range(n, n + 1), n, combined(math.prod, [*map(stated, re.split(r"\bfor\b(?=.*\bin\b)", ln)[1:])]))
                for n, ln in enumerate(lines) if INLINE.search(ln) and not re.search(r":[ \t]*(?:#.*)?$|\bdo\b|\{[ \t]*$", ln))
