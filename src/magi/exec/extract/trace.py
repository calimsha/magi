"""Host variables: what a host-position `$VAR` holds (`Env`), the values of a word in one, and the changes a line's
commands make to them, which the walk applies in order (`walk.Line.env`). A variable whose value cannot be traced is
untraced: it names no host."""
from __future__ import annotations

import re
from collections.abc import Callable, Collection, Iterator, Sequence

from magi.exec.extract.arguments import made
from magi.exec.extract.shell import (
    EXPANSION,
    FILE_READER,
    VAR_REF,
    command_start,
    readable,
    unquote,
)
from magi.exec.extract.tables import (
    PASS_THROUGH,
)

# The shell variables traced at a point of a line: {name: values}. An absent name is untraced; an empty tuple stands for
# content checked on its own (a file read into it) and names no destination. Positionals are "0"…"9", "@" and "*".
Env = dict[str, tuple[str, ...]]
POSITIONALS = tuple(str(n) for n in range(10)) + ("@", "*")
# A script checked where it is written: its positionals come from the line that runs it, checked there.
ARGS_LATER: Env = dict.fromkeys(POSITIONALS, ())
# A host-position variable ends at a quote or a closing parenthesis (`"http://$H"`, `$(curl http://$H)`).
VAR_HOST_END = re.compile(r"[^\"'`)]*")
MAX_VALUES = 4096                  # more values than this (a brace range, combinations) leave a variable untraced
VARIABLE = re.compile(r"[A-Za-z_]\w*")                   # a variable's name
ASSIGN = re.compile(r"([A-Za-z_]\w*)(\+?)=(.*)", re.DOTALL)
# A word that is a substitution whose output is a file's content: `$(cat f)`, `$(<f)`, `` `cat f` ``.
_SUBST_FILE = re.compile(rf"""(["']?)(?:\$\(\s*{FILE_READER}(?P<a>[^\s)`|;&<>]+)\s*\)"""
                         r"""|`\s*cat\s+(?:-\w+\s+)*(?P<b>[^\s`|;&<>]+)\s*`)\1""")
RANGE = r"(?:-?\d+\.\.-?\d+|[A-Za-z]\.\.[A-Za-z])(?:\.\.-?\d+)?"      # in braces: of numbers or letters, a step behind it
_BRACE = re.compile(rf"(?<!\$)\{{(?:({RANGE})|([^{{}}\s,]*(?:,[^{{}}\s,]*)+))\}}")
_NO_BRACES = re.compile(r"[\"'\\`(]")                    # what a word whose braces are not read holds
_DONE_FROM = re.compile(r"\bdone\b[ \t]*<[ \t]*([^\s;|&<>()]+)")
# The names a shell text binds: by an assignment, or among the words of a loop, of arithmetic (`((i++))`) or of a builtin
# that binds its own (`_NAME`).
_BINDS = re.compile(r"\b([A-Za-z_]\w*)\+?=|(?:\b(?:for|select|read|readarray|mapfile|printf|unset|getopts|let)\b|(?<!\$)\(\()"
                    r"([^;\n|&]*)")
_NAME = re.compile(r"(?<![\w$.{/-])[A-Za-z_]\w*")
_REFERENCE = re.compile(r"(?<!\\)\$(?:\{[^}]*|\w+)")         # an expansion, its subscript and its operator too
_ARGUMENT = re.compile(r"(?<!\\)\$\{?[!#]?[\d@*]")          # of a function or a script: `$1`, `${@:2}`
_SUBSCRIPT = re.compile(r"\[[^\]]*\]")                   # an array reference's subscript: `${H[1]}`, `${H[@]}`


def _ranged(first: str, last: str, by: str = "1") -> Iterator[str]:
    """The words of `{first..last..by}`, the first `MAX_VALUES`: all as wide as the wider end where one begins with a zero."""
    letters, padded = first.isalpha(), any(re.match(r"-?0\d", end) for end in (first, last))
    a, b = (ord(first), ord(last)) if letters else (int(first), int(last))
    turn, width = 1 if b >= a else -1, max(len(first), len(last)) if padded else 0
    return (chr(n) if letters else f"{n:0{width}d}" for n in range(a, b + turn, turn * (abs(int(by)) or 1))[:MAX_VALUES])


def braces(word: str) -> list[str]:
    """The words bash makes of `word`, as written, by its braces (`10.0.0.{1..254}`, `{a,b}`), the first `MAX_VALUES`; the
    word itself where it holds a quote, an escape or a substitution, whose braces are not read."""
    m = None if _NO_BRACES.search(word) else _BRACE.search(word)
    if m is None:
        return [word]
    out: list[str] = []
    for it in _ranged(*m[1].split("..")) if m[1] else m[2].split(","):
        if len(out) < MAX_VALUES:
            out += braces(word[:m.start()] + it + word[m.end():])
    return out[:MAX_VALUES]


def union(*parts: tuple[str, ...]) -> tuple[str, ...]:
    """The values of `parts`, each once, in order."""
    return tuple(dict.fromkeys(v for p in parts for v in p))


def word_values(raw: str, env: Env) -> tuple[str, ...] | None:
    """Every value of shell word `raw`, its variables expanded as `env` holds them, quotes removed; None when one is
    untraced or they are more than `MAX_VALUES`. `$(cat f)` has no value: the file is checked on its own. `$(mktemp)` has the
    path that its row says (`arguments.made`)."""
    if "`" in raw or "$(" in raw:
        m = _SUBST_FILE.fullmatch(raw)
        path = m and (m.group("a") or m.group("b"))
        return () if path and readable(path.strip("'\"")) else made(raw, lambda word: word_values(word, env))
    if "$'" in raw or "\0" in raw:
        return None
    refs = list(VAR_REF.finditer(raw))
    # quotes are removed from the whole word, so one that opens before a reference closes after it
    lits = unquote(VAR_REF.sub("\0", raw)).split("\0")
    outs = [lits[0]]
    for m, lit in zip(refs, lits[1:], strict=True):
        vals = _ref(m, env)
        if vals is None:
            return None
        outs = [o + v + lit for o in outs for v in vals]
        if len(outs) > MAX_VALUES:
            return None
    return tuple(dict.fromkeys(outs))


def binds(text: str) -> Iterator[tuple[str, int]]:
    """(a name, where) for each variable shell text `text` may bind, the ones of bash where a builtin names none (`read -r`)."""
    return ((n, m.start()) for m in _BINDS.finditer(text)
            for n in ([m[1]] if m[1] else _NAME.findall(m[2]) or ("REPLY", "MAPFILE")))


def varies(word: str, names: Collection[str]) -> bool:
    """Whether what `word`, as written, expands to may differ from one time to the next: it holds one of the variables
    `names`, in a subscript too (`${P[$i]}`), an argument (`$1`) or a substitution."""
    return _ARGUMENT.search(word) is not None or EXPANSION.search(word) is not None or any(
        n in names for m in _REFERENCE.finditer(word) for n in re.findall(r"[A-Za-z_]\w*", m[0]))


def element(op: str) -> str:
    """What follows the name in a `${…}` reference (`shell.VAR_REF`'s `op`) past an array subscript: a variable holds the
    values of all its elements, so one element and the whole (`${H[1]}`, `${H[@]}`) read alike."""
    m = _SUBSCRIPT.match(op)
    return op if m is None else op[m.end():]


def _ref(m: re.Match[str], env: Env) -> tuple[str, ...] | None:
    name, op = m.group("b") or m.group("n"), element(m.group("op") or "")
    vals = env.get(name)
    if not op or vals is None:
        return vals
    default = re.fullmatch(r":?[-=](.*)", op, re.DOTALL)    # ${H:-x}: its value, or x
    more = word_values(default.group(1), env) if default else None
    return None if more is None else union(vals, more)


def bound(words: Sequence[str], raws: Sequence[str], env: Callable[[], Env]) -> tuple[str, ...]:
    """`words` (`raws`: as written) with the command word as the one value its variables hold: `T=hydra; $T …` runs hydra.
    Unchanged where that is untraced, several values or one with a blank, which bash may split."""
    k = command_start(words)
    vals = word_values(raws[k], env()) if k < len(words) and "$" in raws[k] else None
    if vals is None or len(vals) != 1 or vals[0].split() != [vals[0]]:
        return tuple(words)
    return (*words[:k], vals[0], *words[k + 1:])


def bind(env: Env, name: str, vals: tuple[str, ...] | None, cond: bool) -> None:
    """Variable `name` of `env` holds `vals` (None: it is untraced); `cond`: the change may not be made, so what it
    held stays possible (a union; an untraced name stays untraced)."""
    if vals is None or (cond and name not in env):
        env.pop(name, None)
    else:
        env[name] = union(env[name], vals) if cond else vals


def leave(frames: list, env: Env) -> None:
    """Close the compound or `&&` chain `frames` opened last: each variable it kept holds what it held before or what it
    was given since, untraced where either is."""
    if not frames:
        return
    _, restores = frames.pop()
    for name, prior in restores:
        cur = env.get(name)
        if prior is None or cur is None:
            env.pop(name, None)
        else:
            env[name] = union(prior, cur)


def loop_file(text: str, end: int) -> bool:
    """Whether the loop of shell text `text` whose condition ends at `end` reads a file the line names (`done < f`)."""
    m = _DONE_FROM.search(text, end)
    return m is not None and readable(unquote(m.group(1)))


def fed_by_file(feed: list[str]) -> bool:
    """Whether `feed`, the words of the command that pipes into a loop's `read`, passes files the line names through
    (`cat f |`)."""
    files = [unquote(a) for a in feed[1:] if not a.startswith("-")]
    return bool(feed) and unquote(feed[0]) in PASS_THROUGH and bool(files) and all(map(readable, files))


