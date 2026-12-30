"""`magimut changed`: the units of HEAD's measured package a change between two trees can have affected, each with why
it is there. There are three sets: units whose code changed, units a changed test runs, and units a removed test ran
in BASE. `scripts/mutation/README.md` ("Changed units") describes them.

A function is matched by its qualified name in any file and a top-level statement by its AST, so code moved to another
file unchanged is not changed.
"""
from __future__ import annotations

import json
import re
from collections import Counter
from pathlib import Path

from . import affected
from .covmap import CovMap
from .units import FUNCTION, STATEMENT, Unit, resolve, units

Key = tuple[str, Unit]
TOP_FILES = 10


def run(base: Path, head: Path, cov: CovMap, tests: str, out: Path, base_cov: CovMap | None) -> str:
    """Write UNITS.json to `out`; the summary."""
    ours, theirs = tree_units(head, str(cov.source)), tree_units(base, str(cov.source))
    code = changed_code(theirs, ours)
    why = affected.changed_tests(base, head, tests)
    reasons = {i: r for i, nodeid in enumerate(cov.tests) if (r := why.get(_bare(nodeid), why.get(_file(nodeid))))}
    covered = covered_units(ours, cov, set(reasons))
    removed, said = _removed(base, head, tests, ours, theirs, cov, base_cov)
    keys = sorted(set(code) | set(covered) | set(removed), key=lambda k: (k[0], k[1].first))
    entries = [{**u.entry(rel), **({"code": code[rel, u]} if (rel, u) in code else {}),
                **({"tests": [cov.tests[t] for t in sorted(covered[rel, u])]} if (rel, u) in covered else {}),
                **({"removed": sorted(removed[rel, u])} if (rel, u) in removed else {})} for rel, u in keys]
    out.write_text(json.dumps({"magimut": 1, "base": str(base.resolve()), "head": str(head.resolve()),
                               "cov": {"path": str(cov.path.resolve()), "sha256": cov.sha256}, "tests": why,
                               "units": entries}, separators=(",", ":")))
    return "\n".join([_files("changed code", code), _by_reason(reasons, covered),
                      _files("units the changed tests run", covered), _top(cov, covered), said,
                      f"{len(entries)} units -> {out}"]) + "\n"


def changed_code(theirs: dict[str, list[Unit]], ours: dict[str, list[Unit]]) -> dict[Key, str]:
    """Each unit of HEAD (`ours`) no unit of BASE (`theirs`) matches, with `new` or `edited`; a statement is always
    `new`."""
    functions: dict[str, set[str]] = {}
    statements: set[str] = set()
    for us in theirs.values():
        for u in us:
            if u.kind == FUNCTION:
                functions.setdefault(u.name, set()).add(u.digest)
            else:
                statements.add(u.digest)
    out: dict[Key, str] = {}
    for rel, us in ours.items():
        for u in us:
            if u.digest not in (functions.get(u.name, set()) if u.kind == FUNCTION else statements):
                out[rel, u] = "edited" if u.kind == FUNCTION and u.name in functions else "new"
    return out


def tree_units(root: Path, sub: str) -> dict[str, list[Unit]]:
    return {str(p.relative_to(root)): units(p.read_text()) for p in sorted((root / sub).rglob("*.py"))}


def covered_units(found: dict[str, list[Unit]], cov: CovMap, picked: set[int]) -> dict[Key, frozenset[int]]:
    """Each unit of `found`, the tree `cov` measured, that one of the tests `picked` ran, with those tests. Only a
    unit's own lines count, not those of the functions inside it."""
    out: dict[Key, frozenset[int]] = {}
    among: dict[int, frozenset[int]] = {}
    for rel, us in found.items():
        lines, imports, module = cov.executed(rel)
        ran: dict[Unit, set[int]] = {}
        for n, u in _owners(us).items():
            hit = among.setdefault(id(lines[n]), lines[n] & picked) if n in lines else frozenset()
            # a line run at import counts as run by every test that ran a line of the file, as for the mutants
            if u.kind == STATEMENT and n in imports:
                hit = hit | (module & picked)
            if hit:
                ran.setdefault(u, set()).update(hit)
        out.update({(rel, u): frozenset(ts) for u, ts in ran.items()})
    return out


def _owners(us: list[Unit]) -> dict[int, Unit]:
    """Each line of a module's units: the innermost unit holding it."""
    out: dict[int, Unit] = {}
    for u in sorted(us, key=lambda u: u.last - u.first, reverse=True):
        out.update(dict.fromkeys(range(u.first, u.last + 1), u))
    return out


def _removed(base: Path, head: Path, tests: str, ours: dict[str, list[Unit]], theirs: dict[str, list[Unit]],
             cov: CovMap, base_cov: CovMap | None) -> tuple[dict[Key, set[str]], str]:
    """The units of HEAD the removed tests ran in BASE, with those tests, and what the output says of them."""
    if base_cov is None:
        return {}, (f"removed tests: not looked at (no --base-cov); BASE's test files have "
                    f"{affected.removed_functions(base, head, tests)} test functions HEAD's lack")
    kept = set(cov.tests)
    gone = {i for i, nodeid in enumerate(base_cov.tests) if nodeid not in kept}
    out: dict[Key, set[str]] = {}
    for (rel, u), ran in covered_units(theirs, base_cov, gone).items():
        for key in resolve([u.entry(rel)], ours):
            out.setdefault(key, set()).update(base_cov.tests[t] for t in ran)
    return out, f"removed tests: {len(gone)} tests\n" + _files("units the removed tests ran", out)


def _by_reason(reasons: dict[int, str], covered: dict[Key, frozenset[int]]) -> str:
    kinds = {i: r.split(":")[0] for i, r in reasons.items()}
    lines = [f"changed tests: {len(reasons)} tests"]
    for kind, n in sorted(Counter(kinds.values()).items()):
        tests = {i for i, k in kinds.items() if k == kind}
        lines.append(f"  {kind}: {n} tests, {sum(1 for ts in covered.values() if ts & tests)} units")
    return "\n".join(lines)


def _top(cov: CovMap, covered: dict[Key, frozenset[int]]) -> str:
    files = Counter(f for ts in covered.values() for f in {_file(cov.tests[t]) for t in ts})
    return "test files whose changed tests run the most units:" + "".join(
        f"\n  {f}  {n}" for f, n in files.most_common(TOP_FILES))


def _files(label: str, found: dict) -> str:
    files = Counter(rel for rel, _u in found)
    return f"{label}: {len(found)} units" + "".join(f"\n  {rel}  {n}" for rel, n in sorted(files.items()))


def _bare(nodeid: str) -> str:
    """A node id without its parameters."""
    return re.sub(r"\[.*\]$", "", nodeid)


def _file(nodeid: str) -> str:
    return nodeid.split("::")[0]
