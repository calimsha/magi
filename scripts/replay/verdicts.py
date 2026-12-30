"""The scope check's verdicts over a fixed set of texts, dumped from one code root and compared with another's.

    verdicts.py dump CODE_ROOT OUT.json [TESTS_ROOT]
    verdicts.py compare BASE.json NEW.json

`dump` imports `magi` from CODE_ROOT (run it with `PYTHONPATH=CODE_ROOT/src`, inside `scripts/sandbox.sh`; it stops when
another tree's `magi` is imported) and records `ScopeCheck.verdict` for every string constant of the scope test files
of TESTS_ROOT (default CODE_ROOT), plus URLs that splice a second host after a userinfo-like separator, under two
scopes (empty, and one host plus one name) and five reading modes. Give both dumps the same TESTS_ROOT, so they read the
same texts. `compare` prints the keys whose verdict differs, grouped by direction: lifted (refused, then passes), newly
refused, other (refused for another host or an exception)."""
from __future__ import annotations

import ast
import json
import sys
from pathlib import Path

TEST_FILES = ("test_scope*.py", "test_extract.py", "test_linecheck_*.py", "fixtures/scope_verdicts.py",
              "fixtures/linecheck_scope.py")    # globs under tests/
SHOWN = 40                                 # the most keys printed for each direction


def texts(tests_root: Path) -> list[str]:
    found: set[str] = set()
    for pattern in TEST_FILES:
        for path in sorted((tests_root / "tests").glob(pattern)):
            for node in ast.walk(ast.parse(path.read_text())):
                if isinstance(node, ast.Constant) and isinstance(node.value, str) and 3 < len(node.value) < 4000:
                    found.add(node.value)
    pairs = (("evilbox", "10.0.0.1"), ("10.0.0.1", "evilbox"), ("evil.test", "box.in.test"), ("$H", "10.0.0.1"),
             ("10.0.0.1", "$H"), ("site.com", "b.com"))
    prefixes = ("curl ", "curl -x ", "wget -q ", "H=evilbox; curl ", "x = ", "ssh -o ProxyJump=", "see ", "git clone ",
                "U=")
    for a, b in pairs:
        for sep in ("#@", "?@", "?x=a@", ":80#@", "#a@c@", "/?@"):
            for pre in prefixes:
                for q in ("'", '"', ""):
                    found.add(f"{pre}{q}http://{a}{sep}{b}/{q}")
    return sorted(found)


def dump(code_root: Path, out: Path, tests_root: Path) -> None:
    import magi
    from magi.engagement.models import ScopeEntry
    from magi.exec.extract.assembly import found
    from magi.exec.extract.tables import Reader
    from magi.exec.extract.walk import walk
    from magi.exec.scope import ScopeCheck, assess

    if not magi.__file__ or not Path(magi.__file__).resolve().is_relative_to(code_root.resolve()):
        sys.exit(f"magi imported from {magi.__file__}, not {code_root}: set PYTHONPATH={code_root}/src")
    scopes = {"empty": ScopeCheck.from_entries([]),
              "box": ScopeCheck.from_entries([ScopeEntry(kind="host", value="10.0.0.1"),
                                              ScopeEntry(kind="host", value="box.in.test")])}
    modes: dict[str, tuple[Reader, dict | None]] = {
        "bash": (Reader.SCRIPT, {}), "typed": (Reader.TYPED, {}), "code": (Reader.PROGRAM, None),
        "content": (Reader.CONTENT, None), "shell-noenv": (Reader.SCRIPT, None)}
    result: dict[str, str | None] = {}
    corpus = texts(tests_root)
    for text in corpus:
        for scope_name, check in scopes.items():
            for mode_name, (reader, env) in modes.items():
                try:
                    v = assess(found(walk(text), reader, env, check.tlds), check).verdict()
                    answer = None if v is None else str(getattr(v, "host", v))
                except Exception as e:  # noqa: BLE001 - a crash is a verdict to compare
                    answer = f"EXC {type(e).__name__}"
                result[f"{scope_name}|{mode_name}|{text}"] = answer
    out.write_text(json.dumps(result))
    print(len(corpus), "texts", len(result), "comparisons")


def compare(base: Path, new: Path) -> None:
    a, b = json.loads(base.read_text()), json.loads(new.read_text())
    groups: dict[str, list[str]] = {"lifted": [], "newly refused": [], "other": []}
    for k, old in a.items():
        now = b.get(k)
        if old == now:
            continue
        groups["lifted" if now is None else "newly refused" if old is None else "other"].append(k)
    print("comparisons", len(a), "".join(f" | {name} {len(keys)}" for name, keys in groups.items()))
    for name, keys in groups.items():
        for k in keys[:SHOWN]:
            print(f"  {name}: {k!r}: {a[k]!r} -> {b.get(k)!r}")


def main(argv: list[str]) -> None:
    if len(argv) >= 3 and argv[0] == "dump":
        root = Path(argv[1])
        dump(root, Path(argv[2]), Path(argv[3]) if len(argv) > 3 else root)
    elif len(argv) == 3 and argv[0] == "compare":
        compare(Path(argv[1]), Path(argv[2]))
    else:
        sys.exit(__doc__)


if __name__ == "__main__":
    main(sys.argv[1:])
