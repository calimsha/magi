"""The scope check engine's budget: each module's agreed size (`LINES`), and the tool names and option spellings engine
code holds as string literals (`KNOWN_NAMES`, `KNOWN_OPTIONS`). The engine is `exec/extract/` with the rows' loader,
`exec/scope.py`, `mcp/linecheck.py`, `mcp/logins.py` and `mcp/*guard.py`."""
import ast
import collections
from pathlib import Path
from typing import get_args

import magi
from magi.exec.extract import specs

SRC = Path(magi.__file__).parent
SPECS = Path(specs.__file__).parent
# The attributes of a row, a variant or a slot that hold metadata, never a tool name or an option: the words they are
# compared with name a kind, a form, a class or a syntax of the rows' grammar, not a tool.
_ROW_FIELDS = frozenset({"classes", "forms", "holds", "kind", "part", "shell", "syntax", "where"})


def _places(words: str) -> collections.Counter[str]:
    """`word` or `word*N` per literal, blank-separated: each literal with its places."""
    out: collections.Counter[str] = collections.Counter()
    for w in words.split():
        literal, star, n = w.rpartition("*")
        out[literal if star else n] = int(n) if star else 1
    return out


# Agreed lines per module. Growth past a tenth (`SLACK` lines in a small one), or an unlisted module, is put to the
# operator, who sets the new number; a shrunk module keeps its number, so small steps add up.
SLACK = 25
LINES = {
    "exec/extract/__init__.py": 290,
    "exec/extract/acts.py": 222,
    "exec/extract/arguments.py": 218,
    "exec/extract/assembly.py": 945,
    "exec/extract/files.py": 875,
    "exec/extract/hosts.py": 526,
    "exec/extract/readings.py": 149,
    "exec/extract/resolve.py": 436,
    "exec/extract/roles.py": 426,
    "exec/extract/session.py": 82,
    "exec/extract/shell.py": 981,
    "exec/extract/signals.py": 124,
    "exec/extract/specs/__init__.py": 284,
    "exec/extract/tables.py": 244,
    "exec/extract/trace.py": 152,
    "exec/extract/walk.py": 1950,
    "exec/scope.py": 890,
    "mcp/accountguard.py": 263,
    "mcp/actguard.py": 136,
    "mcp/bruteguard.py": 219,
    "mcp/credguard.py": 258,
    "mcp/deleteguard.py": 848,
    "mcp/guard.py": 66,
    "mcp/killguard.py": 58,
    "mcp/linecheck.py": 992,
    "mcp/loginguard.py": 497,
    "mcp/logins.py": 689,
    "mcp/noiseguard.py": 446,
    "mcp/once.py": 266,
    "mcp/pocguard.py": 324,
    "mcp/reconguard.py": 263,
    "mcp/rounds.py": 146,
}

# The literals each module holds, with their places: a place more fails, one gone from the code does not.
KNOWN_NAMES = {
    "exec/extract/assembly.py": _places("source"),
    "exec/extract/files.py": _places("cat echo exec printf read*3 tee"),
    "exec/extract/readings.py": _places("jq powershell"),
    "exec/extract/signals.py": _places("kill"),
    "exec/extract/tables.py": _places("""
        apk builtin command diff docker env eval*2 exec*2 exit*2 ftp git go http
        java*2 lua mariadb mysql nmap perl php python read rsync ruby scp script service sftp sh sleep source sqlite ssh telnet
        tftp time*2 trap ts az
    """),
    "exec/extract/walk.py": _places("printf read*2"),
    "mcp/credguard.py": _places("type"),
    "mcp/deleteguard.py": _places("cat*2 date*4 echo env printf tee*2"),
    "mcp/linecheck.py": _places("""
        awk busybox cc cmd crontab env exec*7 expect go java lua php toybox ts
    """),
    "mcp/loginguard.py": _places("at"),               # when a login was counted
    "mcp/pocguard.py": _places("exec"),
}

KNOWN_OPTIONS = {
    "exec/extract/tables.py": _places("""
        --aes-key --aesKey --hash --hashes --key --pass --password --user --username -H -P -U -aesKey -hashes -k -p
        pwd
    """),
    "exec/extract/walk.py": _places("-N -d -i -n -p -t -u -v"),
    # the parts of a text and the fields of a record, which a tool's own words `user=` and `username=` are too
    "mcp/accountguard.py": _places("user*3 username"),
    "mcp/credguard.py": _places("password username"),
    "mcp/logins.py": _places("user*4"),
    "mcp/noiseguard.py": _places("user"),
}


def _engine() -> dict[str, Path]:
    """The engine's modules by their path below `magi/`."""
    paths = [*SRC.glob("exec/extract/*.py"), SPECS / "__init__.py", SRC / "exec/scope.py", SRC / "mcp/linecheck.py",
             SRC / "mcp/once.py", SRC / "mcp/rounds.py", SRC / "mcp/logins.py", *SRC.glob("mcp/*guard.py")]
    return {p.relative_to(SRC).as_posix(): p for p in paths}


def _vocabulary() -> tuple[frozenset[str], frozenset[str]]:
    """(the rows' tool names, the option spellings of rows and variants), without the slot kinds and the places, which are
    neither."""
    grammar = {*get_args(specs.Kind), *get_args(specs.Where)}
    # `.` is the `source` builtin's other name, punctuation in code; `--` is the end of the options
    names = {n for r in specs.rows() for n in r.names} - grammar - {"."}
    options = {o for r in specs.rows() for g in (r, *r.variants) for o in g.options} - grammar - {"--"}
    return frozenset(names), frozenset(options)


def _unread(tree: ast.Module) -> set[int]:
    """The ids of the constants of `tree` that are no literal of the code: docstrings, `getattr`'s attribute names,
    regex group names, `Literal[...]` members, and the words a row's metadata field (`_ROW_FIELDS`) is compared with."""
    out: set[int] = set()
    for n in ast.walk(tree):
        body = getattr(n, "body", None)
        if (isinstance(n, ast.Module | ast.ClassDef | ast.FunctionDef | ast.AsyncFunctionDef) and body
                and isinstance(body[0], ast.Expr) and isinstance(body[0].value, ast.Constant)):
            out.add(id(body[0].value))
        if isinstance(n, ast.Call):
            f = n.func
            if isinstance(f, ast.Name) and f.id in ("getattr", "hasattr", "setattr", "delattr") and len(n.args) > 1:
                out.add(id(n.args[1]))
            if isinstance(f, ast.Attribute) and f.attr in ("group", "span", "start", "end"):
                out.update(id(a) for a in n.args)
        if isinstance(n, ast.Subscript) and isinstance(n.value, ast.Name) and n.value.id == "Literal":
            out.update(id(x) for x in ast.walk(n.slice))
        if isinstance(n, ast.Compare):
            sides = [n.left, *n.comparators]
            for side in sides:
                if isinstance(side, ast.Attribute) and side.attr in _ROW_FIELDS:
                    out.update(id(x) for other in sides if other is not side for x in ast.walk(other))
    return out


def _literals(source: str, words: frozenset[str]) -> collections.Counter[str]:
    """The places each of `words` stands as a string literal of `source` (`_unread` left out)."""
    tree = ast.parse(source)
    unread = _unread(tree)
    return collections.Counter(n.value for n in ast.walk(tree)
                               if isinstance(n, ast.Constant) and isinstance(n.value, str) and id(n) not in unread
                               and n.value in words)


def _found(words: frozenset[str]) -> dict[str, collections.Counter[str]]:
    found = {rel: _literals(p.read_text(encoding="utf-8"), words)
             for rel, p in _engine().items() if SPECS not in p.parents}
    return {rel: c for rel, c in found.items() if c}


def _drift(found: dict[str, collections.Counter[str]], known: dict[str, collections.Counter[str]]) -> list[str]:
    return [f"{rel}: {literal!r} stands {n} time(s), {known.get(rel, collections.Counter())[literal]} known: a row says it"
            for rel, have in sorted(found.items()) for literal, n in sorted(have.items())
            if n > known.get(rel, collections.Counter())[literal]]


def _outgrown(have: dict[str, int], agreed: dict[str, int]) -> list[str]:
    """What the operator is asked of the engine's sizes: a module past its room, one not listed, one listed and gone."""
    return ([f"{rel}: {n} lines, {agreed[rel]} agreed" for rel, n in sorted(have.items())
             if rel in agreed and n > agreed[rel] + max(SLACK, agreed[rel] // 10)]
            + [f"{rel}: {have.get(rel, 'no')} lines, {agreed.get(rel, 'none')} agreed" for rel in sorted(have.keys() ^ agreed.keys())])


def test_no_engine_module_outgrows_the_size_agreed_for_it():
    drift = _outgrown({rel: len(p.read_text(encoding="utf-8").splitlines()) for rel, p in _engine().items()}, LINES)
    assert not drift, "engine size: put it to the operator, or take code out:\n" + "\n".join(drift)


def test_a_module_may_grow_by_a_tenth_and_shrink_freely():
    agreed = {"big": 900, "small": 60, "gone": 10}
    assert _outgrown({"big": 990, "small": 85, "gone": 1}, agreed) == []
    assert [x.split(":")[0] for x in _outgrown({"big": 991, "small": 86, "new": 5}, agreed)] == ["big", "small", "gone", "new"]


def test_engine_code_names_no_tool_beyond_the_known_literals():
    names, _ = _vocabulary()
    drift = _drift(_found(names), KNOWN_NAMES)
    assert not drift, "\n".join(drift)


def test_engine_code_spells_no_option_beyond_the_known_literals():
    _, options = _vocabulary()
    drift = _drift(_found(options), KNOWN_OPTIONS)
    assert not drift, "\n".join(drift)


def test_a_tool_name_is_counted_where_code_uses_it_and_nowhere_else():
    """A name the code uses counts; one in a docstring, a `getattr` or regex group name, a `Literal` or a comparison
    with a row's metadata field does not."""
    source = '''
"""hydra"""
from typing import Literal
TOOLS = {"hydra": 1}
def f(name, m, x: Literal["hydra"]):
    """hydra"""
    return name == "hydra" or getattr(m, "hydra", None) or m.group("hydra")
VIEW = sorted(lambda r: "hydra" in r)
KIND = lambda s: s.kind == "hydra" or "hydra" in s.forms or s.shell in ("hydra", "sh")
OPT = lambda r: "hydra" in r.options
'''
    assert _literals(source, frozenset({"hydra"})) == {"hydra": 4}
