"""`magimut compare`: the mutants a run on one tree (BASE) kills and a run on another (HEAD) leaves alive.

A mutant is the same on both sides when its function's qualified name, its operator, its line's text and its occurrence
among the mutants of its side that share those three agree. File paths and line numbers may differ, and functions of
one qualified name in several files count as one. A mutant with no partner is counted and never a regression. One that
BASE kills and HEAD leaves pending, an error or left out is counted apart and not judged.
"""
from __future__ import annotations

from collections import Counter
from dataclasses import dataclass

from .report import ERROR, KILLED, LEFT_OUT, MEMORY, PENDING, SURVIVED, TIMEOUT, matrix

CAUGHT = (KILLED, MEMORY, TIMEOUT)
Identity = tuple[str, str, str, int]    # function, operator, line text, occurrence


class Refused(Exception):
    pass


@dataclass(frozen=True)
class Side:
    name: str
    doc: dict
    mutants: dict[Identity, tuple[str, dict]]    # identity: (file, mutant), in path then source order
    status: dict[str, str]                      # mutant id: its status

    def of(self, key: Identity) -> str:
        return self.status[self.mutants[key][1]["id"]]


def identities(name: str, doc: dict, modules: list[str]) -> dict[Identity, tuple[str, dict]]:
    """Each mutant of the run `doc` by its identity, over the files at or under `modules` (all when empty). Occurrences
    are numbered in path order, then in source order."""
    seen: Counter[tuple[str, str, str]] = Counter()
    mutants: dict[Identity, tuple[str, dict]] = {}
    for rel in sorted(doc["files"]):
        if modules and not any(rel == p or rel.startswith(p.rstrip("/") + "/") for p in modules):
            continue
        for m in doc["files"][rel]["mutants"]:
            if "function" not in m:
                raise Refused(f"{name} was planned before magimut recorded each mutant's function; run it again into "
                              "a new RUN.json")
            shared = (m["function"], m["op"], m["text"])
            mutants[(*shared, seen[shared])] = (rel, m)
            seen[shared] += 1
    return mutants


def side(name: str, doc: dict, modules: list[str]) -> Side:
    return Side(name, doc, identities(name, doc, modules), matrix(doc).status)


def render(base_doc: dict, head_doc: dict, modules: list[str]) -> tuple[str, bool]:
    """The Markdown comparison, and whether a mutant BASE kills survives in HEAD."""
    limited = _limited_to(base_doc, head_doc)
    base, head = side("BASE", base_doc, modules), side("HEAD", head_doc, modules)
    matched = [k for k in base.mutants if k in head.mutants]
    lost = [k for k in matched if base.of(k) in CAUGHT and head.of(k) == SURVIVED]
    open_ = sum(1 for k in matched if base.of(k) in CAUGHT and head.of(k) in (PENDING, ERROR, LEFT_OUT))
    apart = sum(1 for k in matched if base.of(k) == SURVIVED and head.of(k) == LEFT_OUT)
    out = ["# Mutation compare", "",
           f"BASE at {_commits(base_doc)}, HEAD at {_commits(head_doc)}"
           + (f", modules {', '.join(f'`{p}`' for p in modules)}" if modules else "")
           + (f", tests under {', '.join(f'`{p}`' for p in limited)}" if limited else "") + ".", ""]
    out += _regressions(base, head, lost)
    out += _unmatched(base, head)
    out += _counts(base, head, len(matched), open_, apart)
    return "\n".join(out) + "\n", bool(lost)


def _limited_to(base_doc: dict, head_doc: dict) -> list[str] | None:
    """The tests both runs are limited to; refused when they differ."""
    if base_doc.get("limited_to") != head_doc.get("limited_to"):
        raise Refused(f"BASE ran the tests under {base_doc.get('limited_to') or 'every path'}, HEAD those under "
                      f"{head_doc.get('limited_to') or 'every path'}; compare two runs of the same tests")
    return base_doc.get("limited_to")


def _regressions(base: Side, head: Side, lost: list[Identity]) -> list[str]:
    out = ["## Regressions", ""]
    for key in lost:
        function, op, text, _n = key
        rel, m = head.mutants[key]
        out.append(f"- `{function}`  {op}  `{text}` (HEAD `{rel}:{m['line']}`): " + _caught(base, key))
    if not lost:
        out.append("None.")
    return [*out, ""]


def _caught(base: Side, key: Identity) -> str:
    """How BASE caught the mutant, from the pairs whose outcome is the mutant's status."""
    mid = base.mutants[key][1]["id"]
    rows = base.doc["results"][mid]
    outcome = base.status[mid]
    tests = [base.doc["tests"][row[0]] for row in rows if row[1] == outcome]
    more = f" (+{len(tests) - 1} more)" if len(tests) > 1 else ""
    how = {KILLED: "killed in BASE by", MEMORY: "out of memory in BASE on", TIMEOUT: "timed out in BASE on"}[outcome]
    return f"{how} `{tests[0]}`{more}"


def _unmatched(base: Side, head: Side) -> list[str]:
    out = ["## Unmatched", ""]
    for one, other in ((base, head), (head, base)):
        alone = sorted({k[0] for k in one.mutants} - {k[0] for k in other.mutants})
        if alone:
            out += [f"Functions in {one.name} only: {', '.join(f'`{f}`' for f in alone)}.", ""]
    if len(out) == 2:
        out += ["Every function is on both sides.", ""]
    return out


def _counts(base: Side, head: Side, matched: int, open_: int, apart: int) -> list[str]:
    rows = ["## Counts", "", "| | BASE | HEAD |", "|---|---:|---:|",
            f"| Mutants | {len(base.mutants)} | {len(head.mutants)} |", f"| Matched | {matched} | {matched} |",
            f"| Unmatched | {len(base.mutants) - matched} | {len(head.mutants) - matched} |",
            f"| Survivors | {_survivors(base)} | {_survivors(head)} |",
            f"| Survived in BASE, not run in HEAD | | {apart} |", ""]
    if open_:
        rows += [f"Not judged: {open_} matched mutants BASE kills are pending, errors or left out in HEAD.", ""]
    return rows


def _survivors(s: Side) -> int:
    return sum(1 for _rel, m in s.mutants.values() if s.status[m["id"]] == SURVIVED)


def _commits(doc: dict) -> str:
    commits = sorted({s["commit"] for s in doc["sessions"] if s.get("commit")})
    return ", ".join(c[:12] + c[40:] for c in commits) or "no recorded commit"
