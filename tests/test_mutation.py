"""The mutation runner (`scripts/mutation`, `magimut`): coverage, mutants, forks and deadlines, resumed and
first-kill runs, the report and `compare`. The fakes are a tiny package under tmp_path, run in a subprocess;
nothing imports `magi`."""
import ast
import json
import os
import subprocess
import sys
import time
import types
from pathlib import Path

import pytest
from fixtures.frozen import REPO
from magimut import affected, compare, runner
from magimut.mutants import apply, generate
from magimut.report import matrix, pairs, redundant, render, together

TOOL = REPO / "scripts" / "mutation"
CALC = '''LIMIT = 10


def add(a, b):
    return a + b


def clamp(x):
    return x if x < LIMIT else LIMIT
'''
LOOP = '''def count(n):
    i = 0
    while i < n:
        i += 1
    return i
'''
TESTS = '''import os
import subprocess
import sys

import pytest
from toy import loop
from toy.calc import add, clamp


def test_add():
    assert add(2, 3) == 5


def test_clamp():
    assert clamp(3) == 3


def test_count():
    assert loop.count(3) == 3


def test_stray():
    if "TOY_PIDS" in os.environ:
        p = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"])
        with open(os.environ["TOY_PIDS"], "a") as f:
            f.write(f"{p.pid}\\n")
    assert add(1, 1) == 2


def test_broken():
    assert add(1, 1) == 3


@pytest.mark.skip(reason="fake")
def test_skipped():
    assert loop.count(1) == 1
'''
STEPS = '''STEP = 1


def count(n):
    i = 0
    while i < n:
        i += STEP
    return i


def bump(x):
    return x + STEP


def double(x):
    return x * 2
'''
STALLS = '''import os

from toy import steps


def test_first():
    assert steps.double(2) == 4


def test_stubborn():
    done = 0
    while done < 3:
        try:
            done = steps.count(done + 1)
        except BaseException:
            if "TOY_STUBBORN" not in os.environ:
                raise


def test_last():
    assert steps.bump(1) == 2
'''
STEP_TESTS = '''from toy import steps


def test_bump():
    assert steps.bump(2) == 3


def test_double():
    assert steps.double(3) == 6
'''
STEPPED = {"src/toy/steps.py": STEPS, "tests/test_stalls.py": STALLS, "tests/test_steps.py": STEP_TESTS}
CRASHES = '''import os
import signal

from toy import steps


def crash(name):
    if steps.STEP == 0 and name in os.environ.get("TOY_CRASH", "").split():
        os.kill(os.getpid(), signal.SIGKILL)


def test_one():
    crash("one")
    assert steps.double(2) == 4


def test_two():
    crash("two")
    assert steps.double(3) == 6


def test_three():
    crash("three")
    assert steps.double(4) == 8
'''
CRASHING = {"src/toy/steps.py": STEPS, "tests/test_crashes.py": CRASHES}
SCALE = '''FACTOR = 1
RATE = 10 / FACTOR


def rate():
    return RATE
'''
SCALE_TESTS = '''from toy import scale


def test_rate():
    assert scale.rate() > 0


def test_rate_bound():
    assert scale.rate() < 100
'''
SCALED = {"src/toy/scale.py": SCALE, "tests/test_scale.py": SCALE_TESTS}
DRIVER = """import sys
from pathlib import Path
from magimut import runner
cov, module, out, limit, floor, factor, startup, first_kill, killed_in, units, tests, memory_mb = sys.argv[1:]
sys.exit(runner.run(Path(cov), [module], Path(out), jobs=2, limit=None if limit == "-" else int(limit),
                    first_kill=first_kill == "1", killed_in=Path(killed_in) if killed_in else None,
                    units=Path(units) if units else None, test_paths=tests.split(",") if tests else None,
                    floor=float(floor), factor=runner.FACTOR if factor == "-" else float(factor),
                    startup=float(startup), memory_mb=int(memory_mb)))
"""


def fake_repo(tmp_path: Path, extra: dict[str, str] | None = None) -> Path:
    repo = tmp_path / "repo"
    (repo / "src" / "toy").mkdir(parents=True)
    (repo / "tests").mkdir()
    (repo / "pytest.ini").write_text("[pytest]\n")
    (repo / "src" / "toy" / "__init__.py").write_text("")
    (repo / "src" / "toy" / "calc.py").write_text(CALC)
    (repo / "src" / "toy" / "loop.py").write_text(LOOP)
    (repo / "tests" / "test_toy.py").write_text(TESTS)
    for rel, text in (extra or {}).items():
        (repo / rel).write_text(text)
    return repo


def python(repo: Path, args: list[str], env: dict | None = None) -> subprocess.CompletedProcess:
    return subprocess.run([sys.executable, *args], cwd=repo, capture_output=True, text=True, timeout=120, check=False,
                          env={**os.environ, **(env or {}), "PYTHONPATH": str(TOOL)})


def magimut(repo: Path, *args: str) -> subprocess.CompletedProcess:
    return python(repo, ["-m", "magimut", *args])


def drive(repo: Path, cov: Path, module: str, out: Path, *, limit: int | None = None, floor: float = 20.0,
          factor: float | None = None, startup: float = 10.0, env: dict | None = None, first_kill: bool = False,
          killed_in: Path | None = None, units: Path | None = None, tests: list[str] | None = None,
          memory_mb: int = 1024) -> subprocess.CompletedProcess:
    """`magimut run` through `runner.run` with the floor and startup allowance in seconds, lowered so hangs end soon;
    `factor` 0 leaves each deadline the floor alone, None keeps the runner's."""
    return python(repo, ["-c", DRIVER, str(cov), module, str(out), "-" if limit is None else str(limit), str(floor),
                         "-" if factor is None else str(factor), str(startup), "1" if first_kill else "0",
                         str(killed_in or ""), str(units or ""), ",".join(tests or []), str(memory_mb)], env)

def covered(tmp_path: Path, extra: dict[str, str] | None = None) -> tuple[Path, Path]:
    repo = fake_repo(tmp_path, extra)
    cov = tmp_path / "cov.json"
    r = magimut(repo, "coverage", "--tests", "tests", "--source", "src/toy", "--out", str(cov))
    assert r.returncode == 0, r.stderr
    return repo, cov


def driven(tmp_path: Path, extra: dict[str, str] | None, module: str, **kw) -> tuple[dict, subprocess.CompletedProcess]:
    """`covered`, then `drive` of `module`, which must exit 0: the run's JSON document and its process."""
    repo, cov = covered(tmp_path, extra)
    out = tmp_path / "run.json"
    r = drive(repo, cov, module, out, **kw)
    assert r.returncode == 0, r.stderr
    return json.loads(out.read_text()), r


def name(nodeid: str) -> str:
    return nodeid.split("::")[1]


def test_the_coverage_map_credits_each_passing_test_with_the_lines_it_ran_and_import_time_lines_to_none(tmp_path):
    """A failing or skipped test is kept with its outcome and no line; the warm list holds neither package nor suite."""
    _repo, cov = covered(tmp_path)
    doc = json.loads(cov.read_text())
    assert {name(t["id"]): t["outcome"] for t in doc["tests"]} == {
        "test_add": "passed", "test_clamp": "passed", "test_count": "passed", "test_stray": "passed",
        "test_broken": "failed", "test_skipped": "skipped"}
    assert all(t["seconds"] > 0 for t in doc["tests"] if t["outcome"] == "passed")

    def ran(rel: str, line: int) -> set[str]:
        return {name(doc["tests"][i]["id"]) for i in doc["testsets"][doc["files"][rel]["lines"][str(line)]]}
    assert ran("src/toy/calc.py", 5) == {"test_add", "test_stray"}
    assert ran("src/toy/calc.py", 9) == {"test_clamp"}
    assert ran("src/toy/loop.py", 4) == {"test_count"}
    calc = doc["files"]["src/toy/calc.py"]
    assert "4" not in calc["lines"] and {1, 4, 8} <= set(calc["import_lines"])
    assert "pytest" in doc["warm"] and not [w for w in doc["warm"] if w.split(".")[0] in ("toy", "test_toy")]


OPERATORS = [
    ("x = a + b\n", "arith", "+", "-", "x = a - b"),
    ("x = a - b\n", "arith", "-", "+", "x = a + b"),
    ("x = a * b\n", "arith", "*", "/", "x = a / b"),
    ("x = a / b\n", "arith", "/", "*", "x = a * b"),
    ("x += y\n", "arith", "+=", "-=", "x -= y"),
    ("y = a < b\n", "compare", "<", "<=", "y = a <= b"),
    ("y = a <= b\n", "compare", "<=", "<", "y = a < b"),
    ("y = a > b\n", "compare", ">", ">=", "y = a >= b"),
    ("y = a >= b\n", "compare", ">=", ">", "y = a > b"),
    ("y = a == b\n", "compare", "==", "!=", "y = a != b"),
    ("y = a != b\n", "compare", "!=", "==", "y = a == b"),
    ("y = a in b\n", "compare", "in", "not in", "y = a not in b"),
    ("y = a not in b\n", "compare", "not in", "in", "y = a in b"),
    ("y = a is b\n", "compare", "is", "is not", "y = a is not b"),
    ("y = a is not b\n", "compare", "is not", "is", "y = a is b"),
    ("y = a and (b) and c\n", "boolop", "and", "or", "y = a or (b) or c"),
    ("y = a or b\n", "boolop", "or", "and", "y = a and b"),
    ("n = 41\n", "number", "41", "42", "n = 42"),
    ("n = 0\n", "number", "0", "1", "n = 1"),
    ("n = 1\n", "number", "1", "0", "n = 0"),
    ("n = 2.5\n", "number", "2.5", "3.5", "n = 3.5"),
    ("s = 'abc'\n", "string", "'abc'", "''", "s = ''"),
    ("s = ''\n", "string", "''", "'X'", "s = 'X'"),
    ("f = True\n", "bool", "True", "False", "f = False"),
    ("f = False\n", "bool", "False", "True", "f = True"),
    ("if not a:\n    pass\n", "not", "not a", "a", "if  a:"),
    ("while a:\n    pass\n", "not", "a", "not (a)", "while not (a):"),
    ("def f(a) -> bool:\n    return a.ok\n", "not", "a.ok", "not (a.ok)", "    return not (a.ok)"),
    ("def f(a):\n    return isinstance(a, int)\n", "not", "isinstance(a, int)", "not (isinstance(a, int))",
     "    return not (isinstance(a, int))"),
]


@pytest.mark.parametrize(("source", "operator", "before", "after", "line"), OPERATORS,
                         ids=[f"{case[1]}:{case[2]}" for case in OPERATORS])
def test_each_operator_makes_one_change_at_its_token_and_keeps_every_line_in_place(source, operator, before, after,
                                                                                    line):
    [m] = [m for m in generate(source) if m.operator == operator and m.before == before]
    mutated = apply(source, m.patches)
    assert m.after == after and line in mutated.splitlines()
    assert mutated.count("\n") == source.count("\n") and ast.parse(mutated)


def test_docstrings_annotations_and_the_text_of_an_f_string_are_not_mutated_and_a_header_selects_its_tests():
    """A literal over two lines is replaced without moving a line, and a mutant in an `if` header selects its lines."""
    source = ('"""Doc."""\nX: "Lit" = 1\n\n\ndef f(a: int = 2) -> str:\n    """Doc."""\n    return f"n={a + 1}"\n\n\n'
              'Y = ("abc"\n     "def")\nif (a and\n        b):\n    z = 3\n')
    ms = generate(source)
    assert [(m.line, m.operator, m.before) for m in ms] == [
        (2, "number", "1"), (5, "number", "2"), (7, "arith", "+"), (7, "number", "1"), (10, "string", '"abc" "def"'),
        (12, "not", "a and b"), (12, "boolop", "and"), (14, "number", "3")]
    [joined] = [m for m in ms if m.operator == "string"]
    mutated = apply(source, joined.patches)
    y = next(n for n in ast.parse(mutated).body if isinstance(n, ast.Assign) and ast.unparse(n.targets[0]) == "Y")
    assert mutated.splitlines()[11:] == source.splitlines()[11:] and ast.literal_eval(y.value) == ""
    assert [(m.first, m.last) for m in ms if m.line >= 12] == [(12, 13), (12, 13), (14, 14)]


UNMUTATED_STRINGS = [
    ("module-docstring", '"""Doc."""\nX = 1\n'),
    ("class-docstring", 'class C:\n    """Doc."""\n'),
    ("function-docstring", 'def f():\n    """Doc."""\n    return 1\n'),
    ("log-argument", 'log("starting")\n'),
    ("method-keyword-argument", 'c.journal("run", text="stopped")\n'),
    ("print-arguments", 'print("a", "b", sep="")\n'),
    ("f-string-argument", "c.say(f\"{x or 'none'}\")\n"),
    ("f-string-within-the-arguments", "log.warning(f\"{', '.join(a)}\" + f\"{b['k']}\")\n"),
    ("raised-exception", 'raise ValueError("bad")\n'),
    ("constructed-exception", 'e = errors.WrongException("bad")\n'),
    ("refusal", 'raise ToolRefused("no")\n'),
]
MUTATED_STRINGS = [
    ("dict-key", 'd = {"key": v}\n', '"key"'),
    ("comparison", 'if x == "a":\n    y = 1\n', '"a"'),
    ("format-string-as-data", 'k = "{}:{}".format(a, b)\n', '"{}:{}"'),
    ("percent-format-as-data", 'p = "%s/%s" % (a, b)\n', '"%s/%s"'),
    ("returned-value", 'def f():\n    return "x"\n', '"x"'),
    ("one-of-two-exception-arguments", 'raise ValueError("bad", 2)\n', '"bad"'),
    ("argument-of-another-call-in-a-log-call", 'log(fmt("x"))\n', '"x"'),
]


@pytest.mark.parametrize("source", [s for _shape, s in UNMUTATED_STRINGS], ids=[i for i, _s in UNMUTATED_STRINGS])
def test_a_docstring_and_a_string_only_logged_printed_or_raised_are_not_mutated(source):
    assert not [m for m in generate(source) if m.operator == "string"]


@pytest.mark.parametrize(("source", "literal"), [(s, lit) for _shape, s, lit in MUTATED_STRINGS],
                         ids=[i for i, *_ in MUTATED_STRINGS])
def test_every_other_string_is_mutated(source, literal):
    assert [m.before for m in generate(source) if m.operator == "string"] == [literal]


def test_each_mutant_runs_with_each_test_file_in_a_fork_that_imports_it_first_and_ends_with_its_group(tmp_path):
    """A name imported at collection still runs the mutant, a looping test ends at its deadline, and no process a
    test started outlives its fork."""
    repo, cov = covered(tmp_path)
    pids, out, floor, startup = tmp_path / "pids", tmp_path / "run.json", 4.0, 30.0
    r = drive(repo, cov, "src/toy", out, floor=floor, factor=0.0, startup=startup, env={"TOY_PIDS": str(pids)})
    assert r.returncode == 0, r.stderr
    doc = json.loads(out.read_text())
    tests = doc["tests"]
    got = {(m.split(":", 1)[1], name(tests[t])): o for m, t, o, _s, _d in pairs(doc)}
    assert got == {
        ("1:8:number:11", "test_add"): "survived", ("1:8:number:11", "test_clamp"): "survived",
        ("1:8:number:11", "test_stray"): "survived",
        ("5:13:arith:-", "test_add"): "killed", ("5:13:arith:-", "test_stray"): "killed",
        ("9:18:compare:<=", "test_clamp"): "survived",
        ("2:8:number:1", "test_count"): "survived", ("3:10:not:not (i < n)", "test_count"): "killed",
        ("3:12:compare:<=", "test_count"): "killed", ("4:10:arith:-=", "test_count"): "timeout",
        ("4:13:number:0", "test_count"): "timeout"}
    assert {name(tests[int(t)]): b[0] for t, b in doc["baseline"].items()} == {
        "test_add": "passed", "test_clamp": "passed", "test_count": "passed", "test_stray": "passed"}
    timeouts = [s for _m, _t, o, s, _d in pairs(doc) if o == "timeout"]
    assert len(timeouts) == 2 and all(floor <= s < floor + 10 for s in timeouts)   # its own deadline, not its fork's
    assert doc["sessions"][0]["forks"] == 9          # test_toy.py's baselines, then one fork per mutant
    started = [int(p) for p in pids.read_text().split()]
    assert len(started) == 3                            # test_stray's baseline and its two pairs
    deadline = time.monotonic() + 30
    while any(_alive(p) for p in started) and time.monotonic() < deadline:
        time.sleep(0.05)
    assert not any(_alive(p) for p in started)


def _alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    try:
        return Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()[0] != "Z"
    except OSError:
        return False


def test_a_rerun_skips_the_pairs_its_file_holds_and_a_changed_source_is_refused(tmp_path):
    repo, cov = covered(tmp_path)
    out = tmp_path / "run.json"
    assert drive(repo, cov, "src/toy/calc.py", out, limit=0).returncode == 0
    assert json.loads(out.read_text())["results"] == {}
    first = drive(repo, cov, "src/toy/calc.py", out, limit=4)
    assert first.returncode == 0, first.stderr
    head = pairs(json.loads(out.read_text()))
    assert len(head) == 4
    rest = drive(repo, cov, "src/toy/calc.py", out)
    assert rest.returncode == 0 and "to run: 2 pairs" in rest.stderr
    doc = json.loads(out.read_text())
    assert set(head) <= set(pairs(doc)) and len({(m, t) for m, t, *_ in pairs(doc)}) == len(pairs(doc)) == 6
    assert [s["pairs"] for s in doc["sessions"]] == [4, 2] and [s["forks"] for s in doc["sessions"]] == [3, 2]
    (repo / "src" / "toy" / "calc.py").write_text(CALC.replace("10", "12"))
    stale = drive(repo, cov, "src/toy/calc.py", out)
    assert stale.returncode == 2 and "changed since the coverage pass" in stale.stderr
    inside = magimut(repo, "run", "--cov", str(cov), "--modules", "src/toy", "--out", str(REPO / "run.json"))
    assert inside.returncode == 2 and "inside a git work tree" in inside.stderr


def test_first_kill_stops_a_killed_mutant_at_its_first_kill_runs_a_survivor_in_full_and_is_resumed_as_such(tmp_path):
    """The test not needed is recorded, so a resumed run has nothing left; a run without first-kill refuses the file."""
    repo, cov = covered(tmp_path)
    out = tmp_path / "run.json"
    first = drive(repo, cov, "src/toy/calc.py", out, first_kill=True)
    assert first.returncode == 0, first.stderr
    doc = json.loads(out.read_text())
    by_mutant: dict[str, dict[str, str]] = {}
    for m, t, o, _s, _d in pairs(doc):
        by_mutant.setdefault(m.split(":", 1)[1], {})[name(doc["tests"][t])] = o
    assert by_mutant == {"1:8:number:11": {"test_add": "survived", "test_clamp": "survived", "test_stray": "survived"},
                         "5:13:arith:-": {"test_add": "killed"}, "9:18:compare:<=": {"test_clamp": "survived"}}
    assert {m: [name(doc["tests"][t]) for t in ts] for m, ts in doc["unneeded"].items()} == {
        "src/toy/calc.py:5:13:arith:-": ["test_stray"]}
    assert matrix(doc).status["src/toy/calc.py:5:13:arith:-"] == "killed"
    again = drive(repo, cov, "src/toy/calc.py", out, first_kill=True)
    assert again.returncode == 0 and "to run: at most 0 pairs" in again.stderr
    assert json.loads(out.read_text())["results"] == doc["results"]
    section = render(doc).split("## Redundant tests")[1].split("\n## ")[0]
    [line] = [line for line in section.splitlines() if line.strip()]
    assert "1 pair not run" in line and "test_" not in line
    other = drive(repo, cov, "src/toy/calc.py", out)
    assert other.returncode == 2 and "with --first-kill" in other.stderr


def test_one_fork_runs_a_mutant_against_a_test_file_each_test_keeping_its_verdict_and_a_rerun_resumes_by_file(tmp_path):
    """A deadline raised inside the looping test leaves the session going, and a rerun skips a file already held."""
    repo, cov = covered(tmp_path, STEPPED)
    out, floor, startup = tmp_path / "run.json", 2.0, 30.0
    first = drive(repo, cov, "src/toy/steps.py", out, limit=3, floor=floor, factor=0.0, startup=startup)
    assert first.returncode == 0, first.stderr
    doc = json.loads(out.read_text())
    head = pairs(doc)
    got = {(m.split(":", 1)[1], name(doc["tests"][t])): (o, s) for m, t, o, s, _d in head}
    assert {k: o for k, (o, _s) in got.items()} == {
        ("1:7:number:0", "test_first"): "survived", ("1:7:number:0", "test_stubborn"): "timeout",
        ("1:7:number:0", "test_last"): "killed"}
    stubborn = got["1:7:number:0", "test_stubborn"][1]       # its own deadline, not its fork's 30 s later
    assert floor <= stubborn < floor + 10 and doc["sessions"][0]["forks"] == 2
    rest = drive(repo, cov, "src/toy/steps.py", out, limit=2, floor=floor, factor=0.0, startup=startup)
    assert rest.returncode == 0 and "to run: 2 pairs in 1 forks" in rest.stderr
    doc = json.loads(out.read_text())
    assert set(head) <= set(pairs(doc)) and [s["forks"] for s in doc["sessions"]] == [2, 2]
    assert {name(doc["tests"][t]): o for _m, t, o, _s, _d in pairs(doc)} == {
        "test_first": "survived", "test_stubborn": "timeout", "test_last": "killed", "test_bump": "killed",
        "test_double": "survived"}


def test_a_fork_killed_at_its_deadline_times_out_only_the_test_it_was_running_and_the_next_runs_in_a_later_fork(
        tmp_path):
    """The stubborn test swallows its deadline, so the fork is killed at its tests' deadlines plus the startup."""
    floor, startup = 2.0, 1.0
    doc, r = driven(tmp_path, STEPPED, "src/toy/steps.py", limit=3, floor=floor, factor=0.0, startup=startup,
                    env={"TOY_STUBBORN": "1"})
    got = {name(doc["tests"][t]): (o, s) for _m, t, o, s, _d in pairs(doc)}
    assert {t: o for t, (o, _s) in got.items()} == {
        "test_first": "survived", "test_stubborn": "timeout", "test_last": "killed"}
    fork = 3 * floor + startup
    assert got["test_stubborn"][1] > floor and got["test_last"][1] < fork / 2
    assert "requeued 1 of 3 tests of tests/test_stalls.py" in r.stderr
    session = doc["sessions"][0]
    assert session["forks"] == 3 and session["pairs"] == 3 and fork <= session["seconds"] < fork + 20


def test_a_fork_killed_by_a_signal_kills_only_the_test_it_was_running_and_the_next_runs_in_a_later_fork(tmp_path):
    doc, r = driven(tmp_path, CRASHING, "src/toy/steps.py", limit=3, env={"TOY_CRASH": "two"})
    got = {name(doc["tests"][t]): (o, d) for _m, t, o, _s, d in pairs(doc)}
    assert got == {"test_one": ("survived", ""), "test_two": ("killed", "signal 9"), "test_three": ("survived", "")}
    assert "requeued 1 of 3 tests of tests/test_crashes.py" in r.stderr and doc["sessions"][0]["forks"] == 3


def test_a_mutant_and_test_file_whose_second_fork_ends_early_too_leave_each_test_it_never_started_an_error(tmp_path):
    doc, _r = driven(tmp_path, CRASHING, "src/toy/steps.py", limit=3, env={"TOY_CRASH": "one two"})
    got = {name(doc["tests"][t]): (o, d.splitlines()[0]) for _m, t, o, _s, d in pairs(doc)}
    assert got == {"test_one": ("killed", "signal 9"), "test_two": ("killed", "signal 9"),
                   "test_three": ("error", "fork ended before the test started, twice")}
    assert doc["sessions"][0]["forks"] == 3 and doc["sessions"][0]["pairs"] == 3


def test_a_fork_whose_test_file_does_not_collect_makes_each_of_its_tests_an_error_and_is_not_run_again(tmp_path):
    """FACTOR = 0 makes `toy.scale` raise as the test file imports it."""
    doc, r = driven(tmp_path, SCALED, "src/toy/scale.py", limit=2)
    got = {(m.split(":", 1)[1], name(doc["tests"][t])): (o, d) for m, t, o, _s, d in pairs(doc)}
    assert {k: o for k, (o, _d) in got.items()} == {
        ("1:9:number:0", "test_rate"): "error", ("1:9:number:0", "test_rate_bound"): "error"}
    assert all(d.splitlines()[0].endswith("its file did not collect, or the test is gone") and "ZeroDivisionError" in d
               for _o, d in got.values())
    assert "requeued" not in r.stderr and doc["sessions"][0]["forks"] == 2


def test_a_fork_is_judged_by_where_it_stopped_and_one_that_started_no_test_makes_each_test_an_error():
    """The running test takes the fork's end; one never started gets no row unless the fork was a retry."""
    nodeids = ("a.py::a", "a.py::b", "a.py::c")
    job, retry = (runner.Job((0, 1, 2), nodeids, (10.0,) * 3, 60.0, retry=r) for r in (False, True))
    started, ended = {"a.py::a": 100.0, "a.py::b": 101.0}, {"a.py::a": ("passed", 1.0, "")}

    def fork(timed_out: bool, started: dict, ended: dict) -> runner.Fork:
        return runner.Fork(9, timed_out, 105.0, started, ended, "tail")    # status 9: SIGKILL
    assert runner.verdicts(job, fork(True, started, ended), baseline=False) == [
        (0, "survived", 1.0, ""), (1, "timeout", 4.0, "")]
    assert runner.verdicts(job, fork(False, started, ended), baseline=False) == [
        (0, "survived", 1.0, ""), (1, "killed", 4.0, "signal 9")]
    assert runner.verdicts(retry, fork(False, started, ended), baseline=True)[1:] == [
        (1, "failed", 4.0, "signal 9\ntail"), (2, "error", 0.0, "fork ended before the test started, twice\ntail")]
    assert runner.verdicts(job, fork(True, {}, {}), baseline=False) == [
        (t, "error", 0.0, "the fork ran past its deadline before its first test\ntail") for t in (0, 1, 2)]
    assert {d for _t, _o, _s, d in runner.verdicts(retry, fork(False, {}, {}), baseline=True)} == {
        "signal 9 before the first test\ntail"}


def test_the_parent_refuses_to_fork_once_it_has_imported_the_measured_package(monkeypatch):
    monkeypatch.setitem(sys.modules, "toy.calc", types.ModuleType("toy.calc"))
    with pytest.raises(runner.Refused, match="imported toy.calc before forking"):
        runner.warm([], "toy")


def test_a_test_is_redundant_only_if_each_of_its_kills_has_a_killer_outside_the_set_being_judged():
    """Candidates are taken slowest first, so of two tests that cover only each other one goes."""
    kills = {0: {"m1", "m2"}, 1: {"m1"}, 2: {"m2", "m3"}, 3: {"m3"}, 4: {"m4"}, 5: {"m5"}, 6: {"m5"}, 7: set()}
    found = redundant(kills, set())
    assert set(found) == {0, 1, 2, 3, 5, 6, 7}
    assert found[0] == [(1, 1), (2, 1)] and found[1] == [(0, 1)] and found[7] == []
    assert together(kills, [5, 6, 0, 1, 2, 3]) == [5, 0, 3]


def test_only_a_killed_pair_is_a_kill_so_a_timeout_makes_no_witness_and_a_test_that_timed_out_is_no_candidate():
    tests = [f"tests/test_toy.py::test_{i}" for i in range(5)]
    mutant = {"op": "number", "before": "1", "after": "0", "first": 1, "last": 1, "line": 1, "patches": [], "col": 0}
    doc = {"tests": tests, "seconds": [0.1] * 5, "testsets": [[0, 1, 4], [2, 3], [2]],
           "files": {"src/toy/calc.py": {"group": "src/toy", "module": "toy.calc", "sha256": "", "executed": True,
                                         "mutants": [{**mutant, "id": m, "tests": i}
                                                     for i, m in enumerate(("m1", "m2", "m3"))]}},
           "baseline": {str(t): ["passed", 0.1, ""] for t in range(5)},
           "results": {"m1": [[0, "killed", 0.1], [1, "timeout", 10.0], [4, "error", 0.1, "exit 3"]],
                       "m2": [[2, "killed", 0.1], [3, "killed", 0.1]], "m3": [[2, "timeout", 10.0]]},
           "sessions": []}
    mx = matrix(doc)
    assert mx.kills == {0: {"m1"}, 1: set(), 2: {"m2"}, 3: {"m2"}, 4: set()} and mx.timed_out == {1, 2}
    found = redundant(mx.kills, mx.timed_out)
    assert not {0, 1, 2} & set(found) and found[3] == [(2, 1)]
    section = render(doc).split("## Redundant tests")[1].split("\n## ")[0]
    assert "| `tests/test_toy.py::test_3` | 1 | `tests/test_toy.py::test_2` (1) | yes |" in section
    assert "test_1`" not in section and "test_2` |" not in section


def test_the_report_counts_each_module_lists_survivors_with_their_tests_and_names_the_slowest_pairs():
    tests = ["tests/test_toy.py::test_add", "tests/test_toy.py::test_clamp", "tests/test_toy.py::test_slow"]
    mutant = {"op": "number", "before": "1", "after": "0", "first": 1, "last": 1, "patches": [], "col": 0}
    doc = {"tests": tests, "seconds": [0.01, 0.02, 0.5], "testsets": [[0, 2], [1], [0]],
           "files": {"src/toy/calc.py": {"group": "src/toy", "module": "toy.calc", "sha256": "", "executed": True,
                                         "mutants": [{**mutant, "id": "a", "line": 5, "tests": 0},
                                                     {**mutant, "id": "b", "line": 9, "op": "compare", "before": "<",
                                                      "after": "<=", "tests": 1},
                                                     {**mutant, "id": "c", "line": 13, "tests": 2}]},
                     "src/toy/__init__.py": {"group": "src/toy", "module": "toy", "sha256": "", "executed": False,
                                             "mutants": []}},
           "baseline": {"0": ["passed", 0.3, ""], "1": ["passed", 0.3, ""], "2": ["passed", 0.9, ""]},
           "results": {"a": [[0, "killed", 0.31], [2, "killed", 0.8]], "b": [[1, "survived", 0.29]],
                       "c": [[0, "timeout", 10.2]]},
           "sessions": [{"started": "2026-10-31T10:00:00+0000", "commit": "f" * 40, "seconds": 65.0, "pairs": 4,
                         "baselines": 3, "jobs": 14, "interrupted": False}]}
    text = render(doc)
    assert "4 pairs and 3 baselines in 0h01m05s, 1 session at ffffffffffff" in text
    assert "| `src/toy/calc.py` | 3 | 1 | 0 | 1 | 1 | 0 | 0 | 66.7% |" in text
    assert "No mutant (no passing test executes a mutable line): `src/toy/__init__.py`." in text
    assert "- `src/toy/calc.py:9  compare  < -> <=`: `tests/test_toy.py::test_clamp`" in text
    assert "| `tests/test_toy.py::test_slow` | 1 | `tests/test_toy.py::test_add` (1) | yes |" in text
    assert text.index("| 10.20 | timeout | `c` | `tests/test_toy.py::test_add` |") < text.index("| 0.80 | killed |")


BASE_TREE = {"src/toy/calc.py": CALC + "\n\ndef halve(x):\n    return x / 2\n"}
HEAD_TREE = {"src/toy/calc.py": "LIMIT = 10\n\n\ndef clamp(x):\n    return x if x < LIMIT else LIMIT\n\n\n"
                                "def twice(x):\n    return x * 2\n",
             "src/toy/arith.py": '"""Sums."""\n\n\ndef add(a, b):\n    return a + b\n'}


def planned(sources: dict[str, str], killed: set[str]) -> dict:
    """A RUN.json of `sources`' mutants against test_a and test_b: test_a kills those of the functions in `killed`."""
    files = {rel: {"group": "src/toy", "module": "", "sha256": "", "executed": True,
                   "mutants": [{"id": f"{rel}:{m.key}", **m.to_json(), "tests": 0} for m in generate(text)]}
             for rel, text in sources.items()}
    results = {m["id"]: [[0, "killed", 0.1]] if m["function"] in killed else [[0, "survived", 0.1], [1, "survived", 0.1]]
               for f in files.values() for m in f["mutants"]}
    return {"tests": ["tests/test_toy.py::test_a", "tests/test_toy.py::test_b"], "seconds": [0.1, 0.1],
            "testsets": [[0, 1]], "files": files, "baseline": {"0": ["passed", 0.1, ""], "1": ["passed", 0.1, ""]},
            "results": results, "sessions": []}


def test_compare_matches_a_mutant_by_function_operator_and_line_text_across_files_and_fails_on_a_lost_kill(tmp_path):
    """A function is matched by its qualified name; one on a single side is unmatched and no regression."""
    nested = "class C:\n    def f(self):\n        def g():\n            return 1\n        return 2\nN = 3\n"
    assert [m.function for m in generate(nested)] == ["C.f.<locals>.g", "C.f", "<module>"]
    base = planned(BASE_TREE, {"add", "clamp", "halve"})
    lost, kept = planned(HEAD_TREE, {"clamp"}), planned(HEAD_TREE, {"add", "clamp"})
    text, regressed = compare.render(base, lost, [])
    regressions = text.split("## Regressions")[1].split("\n## ")[0]
    [item] = [line for line in regressions.splitlines() if line.startswith("- ")]
    assert regressed and item.startswith("- `add`  arith  `return a + b`") and "src/toy/arith.py:5" in item
    assert "`tests/test_toy.py::test_a`" in item
    unmatched = text.split("## Unmatched")[1].split("\n## ")[0]
    assert "BASE only: `halve`." in unmatched and "HEAD only: `twice`." in unmatched
    assert "| Matched | 3 | 3 |" in text and "| Unmatched | 2 | 2 |" in text and "| Survivors | 1 | 4 |" in text
    assert compare.render(base, kept, [])[1] is False
    paths = {}
    for label, doc in (("base", base), ("lost", lost), ("kept", kept)):
        paths[label] = tmp_path / f"{label}.json"
        paths[label].write_text(json.dumps(doc))
    assert magimut(tmp_path, "compare", str(paths["base"]), str(paths["lost"])).returncode == 1
    assert magimut(tmp_path, "compare", str(paths["base"]), str(paths["kept"])).returncode == 0


TRIPLE = "\n\ndef triple(x):\n    return x * 3\n"
TRIPLE_TESTS = "from toy.calc import triple\n\n\ndef test_triple():\n    assert triple(2) == 6\n"


def test_a_killed_in_run_leaves_out_what_survived_in_base_and_compare_counts_it_apart(tmp_path):
    base_repo, base_cov = covered(tmp_path / "base")
    base_out = tmp_path / "base.json"
    assert drive(base_repo, base_cov, "src/toy/calc.py", base_out).returncode == 0
    base = json.loads(base_out.read_text())
    assert sorted(matrix(base).status.values()) == ["killed", "survived", "survived"]
    head_repo, head_cov = covered(tmp_path / "head", {"src/toy/calc.py": CALC + TRIPLE,
                                                      "tests/test_triple.py": TRIPLE_TESTS})
    head_out = tmp_path / "head.json"
    r = drive(head_repo, head_cov, "src/toy/calc.py", head_out, killed_in=base_out)
    assert r.returncode == 0, r.stderr
    assert "2 mutants left out" in r.stderr
    head = json.loads(head_out.read_text())
    mutants = head["files"]["src/toy/calc.py"]["mutants"]
    assert sorted(m["function"] for m in mutants if not m.get("left_out")) == ["add", "triple", "triple"]
    assert {m["id"] for m in mutants if not m.get("left_out")} == set(head["results"])
    assert head["killed_in"] == {"path": str(base_out.resolve()), "left_out": 2}
    text = render(head)
    assert "| `src/toy/calc.py` | 3 | 3 | 0 | 0 | 0 | 0 | 0 | 100.0% |" in text and "2 mutants whose match" in text
    same = magimut(tmp_path, "compare", str(base_out), str(head_out))
    assert same.returncode == 0 and "| Survived in BASE, not run in HEAD | | 2 |" in same.stdout
    assert "Not judged" not in same.stdout
    [add] = [m for m in mutants if m["function"] == "add"]
    head["results"][add["id"]] = [[t, "survived", 0.1] for t in head["testsets"][add["tests"]]]
    head_out.write_text(json.dumps(head))
    lost = magimut(tmp_path, "compare", str(base_out), str(head_out))
    assert lost.returncode == 1 and "- `add`  arith" in lost.stdout


def test_under_first_kill_the_base_killer_runs_first_alone_and_no_status_depends_on_it(tmp_path):
    """Every mutant HEAD plans has the status of a plain run, so the survivors differ only by those left out."""
    weak = TESTS.replace("assert add(2, 3) == 5", "assert add(2, 0) == 2")
    base_repo, base_cov = covered(tmp_path / "base", {"tests/test_toy.py": weak})
    base_out = tmp_path / "base.json"
    assert drive(base_repo, base_cov, "src/toy/calc.py", base_out).returncode == 0
    head_repo, head_cov = covered(tmp_path / "head")
    runs = {}
    for label, killed_in in (("plain", None), ("hinted", base_out)):
        out = tmp_path / f"{label}.json"
        r = drive(head_repo, head_cov, "src/toy/calc.py", out, first_kill=True, killed_in=killed_in)
        assert r.returncode == 0, r.stderr
        runs[label] = json.loads(out.read_text())
    add = "src/toy/calc.py:5:13:arith:-"
    killers = {label: [(name(doc["tests"][t]), o) for t, o, *_ in doc["results"][add]] for label, doc in runs.items()}
    assert killers == {"plain": [("test_add", "killed")], "hinted": [("test_stray", "killed")]}
    assert [name(runs["hinted"]["tests"][t]) for t in runs["hinted"]["unneeded"][add]] == ["test_add"]
    plain, hinted = matrix(runs["plain"]).status, matrix(runs["hinted"]).status
    left_out = {mid for mid, s in hinted.items() if s == "left out"}
    assert left_out and {mid: s for mid, s in hinted.items() if mid not in left_out} == {
        mid: s for mid, s in plain.items() if mid not in left_out}
    assert {mid for mid, s in plain.items() if s == "survived"} == left_out


def test_the_first_kill_progress_line_counts_the_planned_mutants_decided():
    """Of calc.py's three mutants, `add`'s is killed, LIMIT's survived and `clamp`'s has no pair yet."""
    doc = planned({"src/toy/calc.py": CALC}, {"add"})
    mutants = doc["files"]["src/toy/calc.py"]["mutants"]
    [clamp] = [m for m in mutants if m["function"] == "clamp"]
    del doc["results"][clamp["id"]]
    progress = runner._Progress(runner.Run(Path("run.json"), doc), {})
    progress.phase("pairs", 6, mutants)
    assert "mutants 2/3 decided: 1 killed, 1 survived, 1 pending" in progress._where(time.monotonic())


DOUBLE_TESTS = "from toy.calc import double\n\n\ndef test_double():\n    assert double(2) == 4\n"
LIMIT_TESTS = "from toy.calc import clamp\n\n\ndef test_limit():\n    assert clamp(11) == 10\n"
GATE_BASE = {"src/toy/calc.py": CALC + "\n\ndef double(x):\n    return x * 2\n", "tests/test_double.py": DOUBLE_TESTS,
             "tests/test_limit.py": LIMIT_TESTS}
GATE_HEAD = {"src/toy/calc.py": "from toy.edge import double  # noqa: F401\n\n" + CALC.replace("a + b", "b + a"),
             "src/toy/edge.py": "def double(x):\n    return x * 2\n", "tests/test_double.py": DOUBLE_TESTS,
             "tests/test_limit.py": LIMIT_TESTS,
             "tests/test_toy.py": TESTS.replace("assert loop.count(3) == 3", "assert loop.count(4) == 4")}


def gate(tmp_path: Path, base: tuple[Path, Path], head_files: dict[str, str], label: str) -> tuple[dict, dict, int]:
    """(UNITS.json, HEAD's run, `compare`'s exit status) of the gate on a HEAD of `head_files` against `base`
    (its repo and coverage map)."""
    head_repo, head_cov = covered(tmp_path / label, head_files)
    units = tmp_path / f"{label}-units.json"
    listed = magimut(tmp_path, "changed", "--base", str(base[0]), "--head", str(head_repo), "--cov", str(head_cov),
                     "--base-cov", str(base[1]), "--out", str(units))
    assert listed.returncode == 0, listed.stderr
    base_out, head_out = tmp_path / f"base-{label}.json", tmp_path / f"{label}.json"
    r = drive(base[0], base[1], "src/toy", base_out, floor=2.0, first_kill=True, units=units)
    assert r.returncode == 0, r.stderr
    r = drive(head_repo, head_cov, "src/toy", head_out, floor=2.0, first_kill=True, units=units, killed_in=base_out)
    assert r.returncode == 0, r.stderr
    return (json.loads(units.read_text()), json.loads(head_out.read_text()),
            magimut(tmp_path, "compare", str(base_out), str(head_out)).returncode)


def test_the_gate_lists_changed_code_and_what_changed_tests_run_and_plans_only_their_mutants_on_both_trees(tmp_path):
    """Code moved unchanged is not listed. A weakened or removed test fails `compare`; without BASE's coverage map
    `changed` says it did not look."""
    base = covered(tmp_path / "base", GATE_BASE)
    listed, head, same = gate(tmp_path, base, GATE_HEAD, "head")
    got = {(u["file"], u["name"]): (u.get("code"), u.get("tests")) for u in listed["units"]}
    assert got == {("src/toy/calc.py", "from toy.edge import double  # noqa: F401"): ("new", None),
                   ("src/toy/calc.py", "add"): ("edited", None),
                   ("src/toy/loop.py", "count"): (None, ["tests/test_toy.py::test_count"])}
    assert listed["tests"] == {"tests/test_toy.py::test_count": "test changed"}
    for tree, doc in ((tmp_path / "base", json.loads((tmp_path / "base-head.json").read_text())),
                      (tmp_path / "head", head)):
        whole = tree / "whole.json"
        assert drive(tree / "repo", tree / "cov.json", "src/toy", whole, limit=0).returncode == 0
        every = json.loads(whole.read_text())
        assert {m["id"] for f in doc["files"].values() for m in f["mutants"]} == {
            m["id"] for f in every["files"].values() for m in f["mutants"] if m["function"] in ("add", "count")}
        assert {m["function"] for f in doc["files"].values() for m in f["mutants"]} == {"add", "count"}
    assert same == 0
    weak = {**GATE_HEAD, "tests/test_toy.py": TESTS.replace("assert loop.count(3) == 3", "assert loop.count(4) >= 0")}
    assert gate(tmp_path, base, weak, "weak")[2] == 1
    removed = {rel: text for rel, text in GATE_HEAD.items() if rel != "tests/test_limit.py"}
    listed, _head, lost = gate(tmp_path, base, removed, "removed")
    assert {u["name"]: u["removed"] for u in listed["units"] if "removed" in u} == {
        "LIMIT = 10": ["tests/test_limit.py::test_limit"], "clamp": ["tests/test_limit.py::test_limit"]}
    assert lost == 1
    unlooked = magimut(tmp_path, "changed", "--base", str(base[0]), "--head", str(tmp_path / "removed" / "repo"),
                       "--cov", str(tmp_path / "removed" / "cov.json"), "--out", str(tmp_path / "unlooked.json"))
    assert unlooked.returncode == 0 and "not looked at" in unlooked.stdout and "have 1 test functions" in unlooked.stdout


COORD = '''from toy import calc as C
from toy import loop


def adder():
    return C.add


def counter():
    return loop.count
'''
USES_COORD = '''from fixtures.coord import adder, counter


def test_adds():
    assert adder()(1, 2) == 3


def test_counts():
    assert counter()(2) == 2
'''
USES_CALC = '''from toy import calc as C
from toy import loop


def test_add():
    assert C.add(1, 1) == 2


def test_count():
    assert loop.count(1) == 1
'''


def test_an_import_line_that_changed_affects_only_the_tests_that_load_what_it_binds(tmp_path):
    trees = {"base": {"tests/fixtures/coord.py": COORD, "tests/test_b.py": USES_CALC},
             "head": {"tests/fixtures/coord.py": COORD.replace("calc as C", "calc as K").replace("C.add", "K.add"),
                      "tests/test_b.py": USES_CALC.replace("from toy import calc as C", "import toy.calc as C")}}
    for label, files in trees.items():
        for rel, text in {**files, "tests/fixtures/__init__.py": "", "tests/test_a.py": USES_COORD}.items():
            (tmp_path / label / rel).parent.mkdir(parents=True, exist_ok=True)
            (tmp_path / label / rel).write_text(text)
    assert affected.changed_tests(tmp_path / "base", tmp_path / "head", "tests") == {
        "tests/test_a.py::test_adds": "uses changed name: adder", "tests/test_b.py::test_add": "uses changed name: C"}


def test_a_bounded_run_uses_only_the_tests_under_its_paths_and_compare_refuses_runs_bounded_otherwise(tmp_path):
    """The run file refuses other paths, and an absolute path and `.` are read against the repository."""
    repo, cov = covered(tmp_path, {"tests/test_limit.py": LIMIT_TESTS})
    runs = {}
    for label in ("toy", "limit"):
        runs[label] = tmp_path / f"{label}.json"
        r = drive(repo, cov, "src/toy/calc.py", runs[label], tests=[f"tests/test_{label}.py"])
        assert r.returncode == 0, r.stderr
    doc = json.loads(runs["toy"].read_text())
    files = {doc["tests"][t].split("::")[0] for _m, t, *_ in pairs(doc)} | {
        doc["tests"][int(t)].split("::")[0] for t in doc["baseline"]}
    assert files == {"tests/test_toy.py"} and matrix(doc).status["src/toy/calc.py:1:8:number:11"] == "survived"
    assert "`tests/test_toy.py`" in render(doc).split("## Modules")[0]
    other = drive(repo, cov, "src/toy/calc.py", runs["toy"], tests=["tests"])
    assert other.returncode == 2 and "with --tests tests/test_toy.py" in other.stderr
    assert magimut(tmp_path, "compare", str(runs["toy"]), str(runs["toy"])).returncode == 0
    assert magimut(tmp_path, "compare", str(runs["limit"]), str(runs["toy"])).returncode == 2
    absolute = tmp_path / "absolute.json"
    assert drive(repo, cov, "src/toy/calc.py", absolute, tests=[str(repo / "tests/test_toy.py")]).returncode == 0
    assert json.loads(absolute.read_text())["limited_to"] == ["tests/test_toy.py"]
    everything = tmp_path / "everything.json"
    assert drive(repo, cov, "src/toy/calc.py", everything, tests=["."]).returncode == 0
    assert matrix(json.loads(everything.read_text())).status["src/toy/calc.py:1:8:number:11"] == "killed"
    assert drive(repo, cov, "src/toy/calc.py", tmp_path / "out.json", tests=["../elsewhere"]).returncode == 2


HUNGRY = '''def gather(n):
    out = []
    while n > 0:
        out.append("x" * 1024)
        n -= 1
    return len(out)
'''
HUNGRY_TESTS = "from toy.hungry import gather\n\n\ndef test_gather():\n    assert gather(3) == 3\n"


def test_a_fork_over_its_address_space_limit_is_recorded_memory_and_the_run_goes_on(tmp_path):
    """The mutant of `n -= 1` appends without end; `memory` counts as caught. The allowance is in MiB."""
    repo, cov = covered(tmp_path, {"src/toy/hungry.py": HUNGRY, "tests/test_hungry.py": HUNGRY_TESTS})
    out = tmp_path / "run.json"
    r = drive(repo, cov, "src/toy/hungry.py", out, memory_mb=256)
    assert r.returncode == 0, r.stderr
    doc = json.loads(out.read_text())
    assert doc["memory_mb"] == 256
    status = matrix(doc).status
    line = {m: int(m.split(":")[1]) for m in status}
    eaten = {m for m, _t, o, *_ in pairs(doc) if o == "memory"}
    assert eaten and {line[m] for m in eaten} == {5} and all(status[m] == "memory" for m in eaten)
    assert "killed" in {status[m] for m in status if line[m] == 3} and "pending" not in status.values()
    other = drive(repo, cov, "src/toy/hungry.py", out, memory_mb=512)
    assert other.returncode == 2 and "memory allowance 256 MiB" in other.stderr
