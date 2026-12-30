"""`magimut report RUN.json`: the Markdown report of a run, described in `scripts/mutation/README.md` ("Report").

A mutant the fork's memory limit or a deadline caught counts as caught in the score and is shown apart, since no test
failed on it. For redundancy only a killed pair is a kill: a timeout or a memory pair may come from the host's load or
from the other tests of the fork, so it makes no test a witness, and a test with such a pair is never a candidate, as
that pair may be the only catch of its mutant. A first-kill run holds at most one killer per mutant, so its survivors
are exact and redundancy is not judged.
"""
from __future__ import annotations

from collections import Counter, defaultdict
from dataclasses import dataclass

KILLED, MEMORY, TIMEOUT, SURVIVED, ERROR, PENDING = "killed", "memory", "timeout", "survived", "error", "pending"
LEFT_OUT = "left out"
SHOWN_TESTS = 5
SLOWEST = 10


@dataclass
class Matrix:
    status: dict[str, str]          # mutant id: its status
    kills: dict[int, set[str]]      # every test that ran against a mutant: the mutants it killed
    timed_out: set[int]             # the tests with a timed-out or memory pair


def pairs(doc: dict) -> list[tuple[str, int, str, float, str]]:
    """Every pair run: (mutant id, test, outcome, seconds, detail)."""
    return [(mid, row[0], row[1], row[2], row[3] if len(row) > 3 else "")
            for mid, rows in doc["results"].items() for row in rows]


def matrix(doc: dict) -> Matrix:
    bad = excluded(doc)
    rows: dict[str, dict[int, str]] = defaultdict(dict)
    kills: dict[int, set[str]] = {}
    timed_out: set[int] = set()
    for mid, test, outcome, _seconds, _detail in pairs(doc):
        rows[mid][test] = outcome
        kills.setdefault(test, set())
        if outcome == KILLED:
            kills[test].add(mid)
        elif outcome in (TIMEOUT, MEMORY):
            timed_out.add(test)
    status = {m["id"]: status_of(doc, m, rows[m["id"]], bad) for f in doc["files"].values() for m in f["mutants"]}
    return Matrix(status, kills, timed_out)


def excluded(doc: dict) -> set[int]:
    """The tests whose baseline did not pass."""
    return {int(t) for t, b in doc["baseline"].items() if b[0] != "passed"}


def status_of(doc: dict, m: dict, outcomes: dict[int, str], bad: set[int]) -> str:
    """The status of mutant `m`: the strongest of its pairs' `outcomes` (by test), the tests `bad` left aside."""
    seen = [outcomes.get(t) for t in doc["testsets"][m["tests"]] if t not in bad]
    return (LEFT_OUT if m.get("left_out") else KILLED if KILLED in seen else MEMORY if MEMORY in seen
            else TIMEOUT if TIMEOUT in seen else PENDING if None in seen else SURVIVED if SURVIVED in seen else ERROR)


def _killers(kills: dict[int, set[str]]) -> dict[str, set[int]]:
    out: dict[str, set[int]] = defaultdict(set)
    for t, ms in kills.items():
        for m in ms:
            out[m].add(t)
    return out


def redundant(kills: dict[int, set[str]], timed_out: set[int]) -> dict[int, list[tuple[int, int]]]:
    """Each test whose every kill another test also makes, judged alone, with a greedy cover of its kills by the other
    tests, as (test, how many kills it covers)."""
    killers = _killers(kills)
    return {t: cover(ms, killers, {t}) for t, ms in kills.items()
            if t not in timed_out and all(len(killers[m]) > 1 for m in ms)}


def together(kills: dict[int, set[str]], order: list[int]) -> list[int]:
    """The tests of `order` that can all go at once: every mutant they kill keeps a killer outside the set. The order
    decides which ones are taken."""
    outside = {m: len(ts) for m, ts in _killers(kills).items()}
    chosen = []
    for t in order:
        if all(outside[m] >= 2 for m in kills[t]):
            chosen.append(t)
            for m in kills[t]:
                outside[m] -= 1
    return chosen


def cover(mutants: set[str], killers: dict[str, set[int]], exclude: set[int]) -> list[tuple[int, int]]:
    left, picks = set(mutants), []
    while left:
        counts = Counter(u for m in left for u in killers[m] if u not in exclude)
        if not counts:
            break
        u, n = max(counts.items(), key=lambda kv: (kv[1], -kv[0]))
        picks.append((u, n))
        left = {m for m in left if u not in killers[m]}
    return picks


def render(doc: dict) -> str:
    mx = matrix(doc)
    tests, seconds = doc["tests"], doc["seconds"]
    out = ["# Mutation report", ""]
    sessions = doc["sessions"]
    total = sum(s["seconds"] for s in sessions)
    run = sum(len(rows) for rows in doc["results"].values())
    commits = sorted({s["commit"] for s in sessions if s.get("commit")})
    groups = list(dict.fromkeys(f["group"] for f in doc["files"].values()))
    out += [f"Modules {', '.join(f'`{g}`' for g in groups)}: {_n(run, 'pair')} and "
            f"{_n(len(doc['baseline']), 'baseline')} in {_hms(total)}, {_n(len(sessions), 'session')}"
            + (f" at {', '.join(c[:12] + c[40:] for c in commits)}" if commits else "")
            + (f", the first started {sessions[0]['started']}" if sessions else "") + ".", ""]
    out += _limited(doc)
    out += _modules(doc, mx)
    out += _left_out(doc)
    out += _survivors(doc, mx, tests)
    out += _first_kill(doc) if doc.get("first_kill") else _redundancy(doc, mx, tests, seconds)
    out += _slowest(doc, tests)
    out += _errors(doc, tests)
    return "\n".join(out) + "\n"


def _limited(doc: dict) -> list[str]:
    if not doc.get("limited_to"):
        return []
    return [f"Tests limited to those under {', '.join(f'`{p}`' for p in doc['limited_to'])} (`run --tests`).", ""]



def _modules(doc: dict, mx: Matrix) -> list[str]:
    rows = ["## Modules", "",
            "| Module | Mutants | Killed | Memory | Timed out | Survived | Errors | Pending | Score |",
            "|---|---:|---:|---:|---:|---:|---:|---:|---:|"]
    by_group: dict[str, Counter[str]] = defaultdict(Counter)
    files_of: Counter[str] = Counter()
    every: Counter[str] = Counter()
    idle = []
    for rel, f in doc["files"].items():
        c = Counter(s for m in f["mutants"] if (s := mx.status[m["id"]]) != LEFT_OUT)
        if not f["mutants"]:
            idle.append(rel)
            continue
        rows.append(_row(f"`{rel}`", c, sum(c.values())))
        by_group[f["group"]].update(c)
        files_of[f["group"]] += 1
        every.update(c)
    for group, c in by_group.items():
        if files_of[group] > 1:
            rows.append(_row(f"**`{group}`**", c, sum(c.values())))
    if len(by_group) > 1:
        rows.append(_row("**all**", every, sum(every.values())))
    rows.append("")
    if idle:
        rows += [f"No mutant (no passing test executes a mutable line): {', '.join(f'`{r}`' for r in idle)}.", ""]
    return rows


def _left_out(doc: dict) -> list[str]:
    if "killed_in" not in doc:
        return []
    return [(f"Left out, and in no row above: {_n(doc['killed_in']['left_out'], 'mutant')} whose match in "
             f"`{doc['killed_in']['path']}` survived there (`--killed-in`), so none of them can be a regression."), ""]


def _row(name: str, c: Counter[str], n: int) -> str:
    caught = c[KILLED] + c[MEMORY] + c[TIMEOUT]
    decided = caught + c[SURVIVED]
    score = f"{100 * caught / decided:.1f}%" if decided else "–"
    return (f"| {name} | {n} | {c[KILLED]} | {c[MEMORY]} | {c[TIMEOUT]} | {c[SURVIVED]} | {c[ERROR]} | {c[PENDING]} "
            f"| {score} |")


def _survivors(doc: dict, mx: Matrix, tests: list[str]) -> list[str]:
    out = ["## Survivors", ""]
    for rel, f in doc["files"].items():
        lines = []
        for m in f["mutants"]:
            if mx.status[m["id"]] == SURVIVED:
                ran = [tests[t] for t in doc["testsets"][m["tests"]]]
                more = f" (+{len(ran) - SHOWN_TESTS} more)" if len(ran) > SHOWN_TESTS else ""
                lines.append(f"- `{rel}:{m['line']}  {m['op']}  {m['before']} -> {m['after']}`: "
                             + ", ".join(f"`{t}`" for t in ran[:SHOWN_TESTS]) + more)
        if lines:
            out += [f"### `{rel}`", "", *lines, ""]
    if len(out) == 2:
        out += ["None.", ""]
    return out


def _first_kill(doc: dict) -> list[str]:
    skipped = sum(len(ts) for ts in doc["unneeded"].values())
    return ["## Redundant tests", "",
            (f"Not drawn: a first-kill run stops each mutant at its first kill or memory pair ({_n(skipped, 'pair')} "
             "not run), so which tests no mutant needs cannot be told."), ""]


def _redundancy(doc: dict, mx: Matrix, tests: list[str], seconds: list[float]) -> list[str]:
    out = ["## Redundant tests", ""]
    pending = sum(1 for s in mx.status.values() if s == PENDING)
    if pending:
        out += [f"Provisional: pairs of {_n(pending, 'mutant')} are still to run.", ""]
    candidates = redundant(mx.kills, mx.timed_out)
    killing = {t: c for t, c in candidates.items() if mx.kills[t]}
    idle = sorted((t for t in candidates if not mx.kills[t]), key=lambda t: tests[t])
    group = together(mx.kills, sorted(killing, key=lambda t: (-seconds[t], tests[t])))
    killers = _killers(mx.kills)
    if killing:
        out += [(f"Each of these {len(killing)} has every kill matched by another test; the {len(group)} marked "
                 f"together ({sum(seconds[t] for t in group):.1f}s in the coverage pass) can go at once, every "
                 "mutant they kill still killed by a test outside them."), "",
                "| Test | Kills | Covered by | Together |", "|---|---:|---|---|"]
        for t in sorted(killing, key=lambda t: (t not in group, -seconds[t], tests[t])):
            by = cover(mx.kills[t], killers, set(group) if t in group else {t})
            out.append(f"| `{tests[t]}` | {len(mx.kills[t])} | "
                       + ", ".join(f"`{tests[u]}` ({n})" for u, n in by) + f" | {'yes' if t in group else ''} |")
        out.append("")
    else:
        out += ["No test has every kill matched by another test.", ""]
    if idle:
        out += [f"Ran against mutants of these modules and killed none ({len(idle)}):", "",
                *(f"- `{tests[t]}`" for t in idle), ""]
    return out


def _slowest(doc: dict, tests: list[str]) -> list[str]:
    run = pairs(doc)
    if not run:
        return []
    out = ["## Slowest pairs", "", "| Seconds | Outcome | Mutant | Test |", "|---:|---|---|---|"]
    out += [f"| {r[3]:.2f} | {r[2]} | `{r[0]}` | `{tests[r[1]]}` |" for r in sorted(run, key=lambda r: -r[3])[:SLOWEST]]
    out += ["", f"{_n(len(run), 'pair')}, {sum(r[3] for r in run) / len(run):.2f}s each on average.", ""]
    return out


def _errors(doc: dict, tests: list[str]) -> list[str]:
    out = []
    errors = [r for r in pairs(doc) if r[2] == ERROR]
    if errors:
        out += ["## Errors", "", *(f"- `{r[0]}` x `{tests[r[1]]}`: {_first(r[4])}" for r in errors), ""]
    excluded = [(int(t), b) for t, b in doc["baseline"].items() if b[0] != "passed"]
    if excluded:
        out += ["## Tests that do not pass their baseline (excluded)", "",
                *(f"- `{tests[t]}`: {b[0]}, {_first(b[2])}" for t, b in sorted(excluded)), ""]
    return out


def _first(detail: str) -> str:
    lines = [x for x in detail.splitlines() if x.strip()]
    return lines[0] if lines else "no output"


def _n(count: int, noun: str) -> str:
    return f"{count} {noun}{'' if count == 1 else 's'}"


def _hms(seconds: float) -> str:
    s = int(seconds)
    return f"{s // 3600}h{s % 3600 // 60:02d}m{s % 60:02d}s"
