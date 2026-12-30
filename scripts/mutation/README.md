# Mutation runner

Host-side mutation testing of the unit suite against `src/magi`: which lines each test executes, the mutants of those
lines, each mutant run against the tests of one test file at a time in a fork of its own, a report of the mutants no
test kills and of the tests no mutant needs, the units a change can have affected, and a comparison of two runs made on
two trees, which together make the gate of a change (below). The operator runs each step by hand; nothing here is
wired into `scripts/check.sh`, CI, a hook or a schedule, and the tests below drive a fake package and start nothing of
MAGI.

```bash
export PYTHONPATH=scripts/mutation
# from the repository root; COV.json and RUN.json go outside the checkout (a path inside a git work tree is refused)
# the coverage pass and the run start pytest sessions of the unit suite, which runs only in the sandbox
# (scripts/sandbox.sh): --rw keeps their output directory writable
mkdir -p /tmp/magimut
# the coverage pass: the unit suite once, serially (--tests tests and --source src/magi by default)
scripts/sandbox.sh --rw /tmp/magimut .venv/bin/python -m magimut coverage --out /tmp/magimut/cov.json
# every (mutant, test) pair of these modules not yet in run.json; --limit N runs at most N pairs, --limit 0 only plans;
# a run starts in a memory-capped scope (the host has no swap), so the kernel ends a runaway inside it alone
systemd-run --user --scope -q -p MemoryMax=16G -p MemorySwapMax=0 \
    scripts/sandbox.sh --rw /tmp/magimut .venv/bin/python -m magimut run --cov /tmp/magimut/cov.json \
    --modules src/magi/coordinator src/magi/state --out /tmp/magimut/run.json --jobs 14
# the same, each mutant stopped at its first kill: the survivors exact, the redundant tests not drawn
systemd-run --user --scope -q -p MemoryMax=16G -p MemorySwapMax=0 \
    scripts/sandbox.sh --rw /tmp/magimut .venv/bin/python -m magimut run --cov /tmp/magimut/cov.json \
    --modules src/magi/coordinator src/magi/state --out /tmp/magimut/run-fk.json --jobs 14 --first-kill
# a run on HEAD's tree that leaves out the mutants whose match survived in base.json, a run made on the base tree
systemd-run --user --scope -q -p MemoryMax=16G -p MemorySwapMax=0 \
    scripts/sandbox.sh --rw /tmp/magimut .venv/bin/python -m magimut run --cov /tmp/magimut/cov.json \
    --modules src/magi/coordinator src/magi/state --out /tmp/magimut/head.json --jobs 14 --first-kill \
    --killed-in /tmp/magimut/base.json
# the report, Markdown on stdout
uv run python -m magimut report /tmp/magimut/run.json > /tmp/magimut/report.md
# the mutants a run on BASE's tree kills and one on HEAD's leaves alive; exit 1 when there is one
uv run python -m magimut compare /tmp/magimut/base.json /tmp/magimut/head.json > /tmp/magimut/compare.md
```

## Coverage pass

The suite runs once, in one process with xdist off, under coverage.py's C tracer, and each test's setup, call and
teardown are recorded under the test's node id. COV.json holds each test's outcome and wall time, the lines of the
measured package each passing test executed, the lines executed outside every test (module and class bodies, run while
the suite is collected), each file's sha256, and the modules of the standard library and site-packages the suite
imported. Setup that a module- or session-scoped fixture runs once is credited to the first test that requests it. A
failing, skipped or xfail test is kept with its outcome and runs against no mutant.

## Mutants

| Operator | Change |
|---|---|
| `arith` | `+` and `-`, `*` and `/` swapped, in a binary operation or an augmented assignment |
| `compare` | `<`/`<=`, `>`/`>=`, `==`/`!=`, `in`/`not in`, `is`/`is not` swapped |
| `boolop` | `and` and `or` swapped (every keyword of a chain) |
| `number` | an int or float literal n to n+1, 0 to 1, 1 to 0 |
| `string` | a str literal to `''` (`'X'` for an empty one) |
| `bool` | `True` and `False` flipped |
| `not` | a `not` removed from or inserted on an `if`, `elif` or `while` test or a boolean return: one in a function annotated `-> bool`, or one of a comparison, a `not`, or an `isinstance`, `issubclass`, `hasattr`, `callable`, `bool`, `any` or `all` call |

Docstrings and other bare string statements, annotations and the literal text of f-strings are not mutated. Nor are
the arguments, positional or keyword, of a call named `log`, `debug`, `info`, `warning`, `error`, `exception`,
`journal`, `note`, `say` or `print`, as a function or as a method of any object, with every literal inside an f-string
among those arguments, nor the sole argument of a constructor whose name ends in `Error`, `Exception` or `Refused`,
raised or not. Every other string is mutated: a dict key, an operand of a comparison, a format string used as data, a
returned value. A mutant is the module's source with one change patched at the node's exact span. It is kept only if
the patched source parses to the original tree with that one change and every line stays where it was, so tracebacks
and coverage lines read the same on the mutant. The plan records with each mutant the qualified name of the function
or class whose body holds its statement, as `__qualname__` reads (`<module>` at module level; a decorator, a default
or a base belongs to the scope its definition sits in), and its line's text, stripped.

## Pairs

A mutant runs against the tests that executed its statement, or the header of a compound statement. A statement run
only at import, in a module or class body, counts as executed by every test that ran a line of its file. The tests of
one test file run together, in one pytest session in a fork of their own: first those the run needs, once with no
mutant, their baseline, then for each mutant those of them that executed it. A test that does not pass its baseline
runs against no mutant and is listed in the report.

The parent imports pytest and the warm list of COV.json, and refuses to fork if that imported `magi` or left a thread
running. A fork starts its own process group, puts the mutant first on `sys.meta_path` as the loader of the target's
module name, then runs its tests by node id, in the file's order, with pytest (xdist and the cache plugin off, a
basetemp of its own). The test module, a `from x import f` included, and every module that imports the target get the
mutant. Each test has its own deadline, max(10 s, 20 x its time in the coverage pass): a plugin in the fork arms a
timer around the test and, once the deadline passes, raises an exception inside the test's setup, call or teardown,
so the test is a timeout and the session goes on with the next one. The plugin writes each test's start, then its
outcome and time, to a file the parent reads when the fork ends. The fork's own deadline is the sum of its tests' plus
30 s for pytest's start: a fork past it is killed with its process group. The process group of a fork that finished is
killed too, so nothing a test started outlives its fork. `--jobs` defaults to the host's cores less two and is capped
there; forks run at nice 10.

Each fork, baseline and mutant alike, caps its address space (`RLIMIT_AS`) as it starts, before pytest or its log is
set up: its virtual size then, the pages `/proc/self/statm` gives times the page size, plus `--memory-mb` MiB, 1024 by
default. A lower limit the fork inherited is kept, never raised. Baselines run under the same limit, so a test that
needs more than the allowance does not pass its baseline and, like any such test, runs against no mutant. RUN.json
records the allowance when it is made; a `run` on it with another `--memory-mb` is refused. The limit turns a mutant
that grows memory without bound into a `MemoryError` in its fork before the host runs short. It bounds each fork, not
their sum: a heavy run starts inside a memory-capped scope (`systemd-run --user --scope -p MemoryMax=... -p
MemorySwapMax=0`, as above) on a host without swap, so a runaway the limits miss is ended by the kernel inside that
scope and nowhere else.

A fork that ends before reporting every test, killed at its deadline, by a signal or on an exit, charges its end to
the test it was running, the one that started and never ended, and to no other. A test it never started gets nothing
from it: once the forks under way are done the run plans again, and the tests left without an outcome run in a fork of
their own. A mutant's test is in at most two forks in one run; a test the second leaves unstarted is an error,
`fork ended before the test started, twice`. Baselines go the same way. A fork that started no test, its test file
failing to collect (a module that does not import under the mutant), makes each of its tests an error, or `memory`
when it ran out of memory (below), and is not run again: there is no test to blame, and a rerun would end the same.

| Outcome | When |
|---|---|
| `killed` | the test failed, or its fork died of a signal or exited 2 while running it |
| `memory` | the fork ran out of memory while running the test: its setup, call or teardown raised a `MemoryError` it did not catch, or one reached the fork's top level, and the fork exited 96 at once |
| `timeout` | the test ran past its deadline, or its fork past the fork's deadline while running it |
| `survived` | the test passed |
| `error` | anything else: a node id selected no test, the test file did not collect, the test skipped, the test never imported the target, the target resolved outside the measured package's directory, pytest itself failed, or the second fork of the mutant's test ended before it started |

A pair is `memory` only on that evidence, the fork's own exit code: text a test prints is never read for it. A hook
that runs before pytest formats a failing test's report, so before the traceback and its locals, the formatting a
short heap could fail in, sees the uncaught `MemoryError` and ends the fork with the reserved exit 96; a
`MemoryError` outside every test ends it the same way. The parent charges exit 96 to the test that started and
never ended, as a timeout is charged, and the tests the fork never started are planned again; when the fork started
no test, each test it was given is `memory`. A `MemoryError` pytest catches while it collects a test file is an
`error`. A fork killed by a signal with no such evidence is `killed`, as before, never `memory`. A test that catches
a `MemoryError` itself and then fails as any test fails, on an assertion, is killed. A killed pair is a test the
mutant failed; a memory pair is a test the mutant drove past the fork's limit, which the tests run before it in the
same fork may share the blame for. Both catch the mutant.

RUN.json holds the plan (each file's mutants with the tests that executed each), the baselines, every pair's outcome
and the test's own time in its fork, and the sessions. It is rewritten every five minutes and when the run ends, on
Ctrl-C and SIGTERM too, and the pairs of forks still running are left out. A `run` on an existing RUN.json made from
the same COV.json adds the modules it is given and skips every pair the file holds, so a stopped run resumes where it
stopped: a mutant and test file whose pairs are all there get no fork, and one with pairs missing gets a fork for those
alone. `--limit N` takes the first N pairs, the last fork cut to fit. A target file changed since the coverage pass is
refused: run the coverage pass again, into a new RUN.json.

## First-kill

`run --first-kill` stops a mutant at its first kill. Its test files run one at a time, one fork each, the file holding
the mutant's fastest test in the coverage pass first, then the file holding the next fastest, each file's tests in the
file's order, the order their baseline passed in; the next file waits for the fork before it and the run's next plan.
A fork stops after the first test the mutant fails or runs out of memory on. Once a fork kills the mutant or runs it
out of memory, its pairs with no result are recorded in RUN.json as not needed and never run, by this run or a resumed
one. A timeout does not stop the mutant, and a mutant no test kills or runs out of memory runs against every test that
executed it. The test recorded is the first found, not the only one: the order decides which test that is, whether
its pair is killed or memory, and how many pairs run, never whether a mutant is caught or survives.
The progress line counts the planned mutants decided, killed, survived and pending, beside the pair rate, since the
pairs to run are an upper bound. RUN.json records that it is a first-kill run when it is made; a `run` on it that asks
the other way is refused.

## Killed-in

`run --killed-in BASE.json` plans for regressions against a run made on another tree. A mutant whose match in BASE (by
`compare`'s key, below) survived there is left out: it is in the plan, marked, with no pair to run, since it cannot be
a regression and a survivor is the costliest mutant, run against every test that executed it. A mutant whose match
BASE killed, ran out of memory on or timed out on, left pending or an error, or with no match in BASE, is planned as
usual. RUN.json records BASE's path and how many mutants were left out, the plan line says how many and why, and a
`run` on it that names another BASE, or none, is refused. It works with or without `--first-kill`. Under
`--first-kill` a mutant whose match BASE killed runs the test of BASE's first killed pair first, alone in a fork, when
a test of that node id executed it here; the rest of that test's file follows in a fork of its own, then the other
files as above.

## Bounded run

A bounded run takes one module against its own test file: `run --tests PATH ...` uses only the tests whose node id
lies under one of the paths, a test file or a directory, for the baselines, the pairs, the `--killed-in` hints and the
plan line alike, and a mutant none of them executed is not planned. A survivor of such a run is a mutant those tests
leave alive, not the suite. RUN.json records the paths, a `run` on it with other paths, or none, is refused, the
report names them under its first line, and `compare` refuses two runs limited to different paths.

## Changed units

`changed --base TREE --head TREE --cov HEAD_COV.json --out UNITS.json` lists the units of HEAD's measured package a
change can have affected. A unit is a function or method, at any depth, by its qualified name in its file, from its
decorators to its last line, or a top-level statement other than a function, a class with its methods; a line belongs
to the innermost unit holding it. Two units are the same code when their ASTs are, positions aside, a statement's with
the functions inside it taken out, so a class whose methods alone changed is not changed.

Changed code is each unit of HEAD that no unit of BASE equals: for a function, none of BASE's functions of that
qualified name in any file, so one moved to another file unchanged is not listed and one renamed or edited is; for a
statement, none of BASE's top-level statements in any module. Changed tests are the units HEAD's coverage map credits
to a changed test, by the unit's own lines (without the functions inside it; a statement's lines run at import count
as run by every test that ran a line of its file, as for the mutants).

Which tests changed is found by name, module by module of the tests directory (test files, conftest.py files and
support modules, the others, named from the tests directory: `fixtures.frozen`), module-level names and attribute
names apart. An import changes, of the names it binds, those that are new, gone or now bound from elsewhere; another
top-level statement other than a function that is new, edited or removed changes the names it binds (an assignment's
targets, a class's name); neither changes its module. A function, test, helper or fixture, methods included, is
changed when its own AST changed or is new, or when it loads a changed name of its module: names it, takes it as a
parameter (a fixture) or reads a changed attribute name, annotations aside. A changed or removed module function's
name is then a changed name; a changed method makes its class's name one and its own name a changed attribute name.
A statement that loads a changed name changes the names it binds. Across modules a name imported from a support
module (`from fixtures.coordinator import lab, seed`) is changed when it is changed there, and an attribute read off a
support module imported whole (`import fixtures.coordinator as C`, `from fixtures import coordinator`) when it is a
changed name of that module; the support modules are settled together to a fixed point. A test is changed by these
rules: `test changed` when its own AST changed, which keeps a test whose body changed only by a module qualifier (a
patch that may now land on the wrong module), `uses changed name` when it loads one. Every test of a file is changed
when the file is new, a star import of it brings a changed name or changed, or an autouse fixture of it changed, and
every test under a conftest.py's directory when that conftest.py changed or is new. A name reached otherwise, through
a fixture of another file or built at run time, is not seen.

With `--base-cov BASE_COV.json`, removed tests are a third set: the tests (node ids, parameters included) BASE's map
has and HEAD's lacks, and the units of BASE they ran, each resolved to HEAD's as `run --units` resolves a list (below);
without it they are not looked at, and stdout says so with the count of test functions BASE's test files have and
HEAD's lack. UNITS.json lists each unit with its file, kind, name, lines and digest, `code` (`new` or `edited`), the
changed `tests` that run it and the `removed` tests that ran it, and the changed tests with why. Stdout gives the units
of each set per file, per reason a test is changed the count of tests and of units, and the ten test files whose
changed tests run the most units.

`run --units UNITS.json` plans only the mutants on a line of a listed unit. In the tree the run is made on, a function
entry resolves to the functions of its qualified name in its file, or, when that file has none, in any target file:
a function BASE has in another file is found there. A statement entry resolves to the identical top-level statements
(same digest) of its file, or of any target file; a statement BASE has no identical copy of, every changed-code
statement among them, resolves to nothing, as does a function BASE lacks. Give both runs the whole package as
`--modules`. RUN.json records the list's path; a `run` on it that names another list, or none, is refused.

## The gate

A change is gated on the code it touches: the mutants of the units `changed` lists, on BASE and on HEAD, each tree
with its own coverage map (BASE's made once per base commit), and `compare`.

```bash
# in HEAD's tree: its coverage map, then the units the change can have affected
scripts/sandbox.sh --rw /tmp/magimut .venv/bin/python -m magimut coverage --out /tmp/magimut/head-cov.json
uv run python -m magimut changed --base /path/to/base --head . --cov /tmp/magimut/head-cov.json \
    --base-cov /tmp/magimut/base-cov.json --out /tmp/magimut/units.json
# in BASE's tree, with this magimut on PYTHONPATH: the units' mutants there, each stopped at its first kill
systemd-run --user --scope -q -p MemoryMax=16G -p MemorySwapMax=0 \
    scripts/sandbox.sh --rw /tmp/magimut .venv/bin/python -m magimut run --cov /tmp/magimut/base-cov.json \
    --modules src/magi --out /tmp/magimut/base.json --first-kill --units /tmp/magimut/units.json
# in HEAD's tree: the same units, what survived in BASE left out, BASE's killer first
systemd-run --user --scope -q -p MemoryMax=16G -p MemorySwapMax=0 \
    scripts/sandbox.sh --rw /tmp/magimut .venv/bin/python -m magimut run --cov /tmp/magimut/head-cov.json \
    --modules src/magi --out /tmp/magimut/head.json --first-kill --units /tmp/magimut/units.json \
    --killed-in /tmp/magimut/base.json
# exit 1 when a mutant BASE kills survives in HEAD
uv run python -m magimut compare /tmp/magimut/base.json /tmp/magimut/head.json
```

## Report

Per file and per `--modules` directory: mutants, killed, memory, timed out, survived, errors, pending and the score,
the share of decided mutants caught: (killed + memory + timed out) / (killed + memory + timed out + survived). A
mutant's status is the strongest of its pairs: killed when a test failed on it, else memory, else timed out. Memory and
timed out count as caught in the score, as killed does, and are shown apart because neither is a test failing on the
mutant: the fork's limit or deadline ended the test, not an assertion. Each survivor reads `file:line  operator
before -> after`, with the tests that executed it. A test is a redundancy candidate when every mutant it kills is also
killed by a test outside the set being judged, and only a killed pair is a kill there: a timeout or a memory pair,
which the host's load, the fork's end or the tests before it in its fork may have caused rather than the mutant, makes
no test a witness, and a test with such a pair is never a candidate, since that pair may be the one catch of its
mutant. Each candidate is judged alone and shown with other tests that cover its kills, and one set is grown from the
candidates, slowest first, whose members can all go at once. The tests that ran against mutants and killed none
follow. Redundancy is relative to the modules mutated, and provisional while pairs are pending. The report ends with
the slowest pairs, the errors and the tests that do not pass their baseline.

Under first-kill a caught mutant has at most one killer, so the survivors are complete and exact, and the redundant
tests are not drawn: the report says so in one line, with the count of pairs not run, in place of that section. A
mutant `--killed-in` left out is in no row of the table; one line under it gives their count and BASE's path.

## Compare

`compare BASE.json HEAD.json` takes two runs made on two trees by this `magimut` (from one checkout's
`scripts/mutation` on PYTHONPATH, each run started in its tree's root) and lists the mutants BASE kills and HEAD leaves
alive. A mutant is the same in both when its function's qualified name, its operator, its line's text stripped and its
occurrence among the mutants of its run that share those three agree; file paths and line numbers may differ, so a
function moved to another file matches. Occurrences count in path, then source, order, and functions of one qualified
name in several files of one run are one function here. A mutant with no partner is unmatched: its function exists in
one tree only, or its line or its operator changed. It is counted, its function is listed when that function exists
in one tree only, and it is never a regression. BASE kills a mutant it killed, ran out of memory on or timed out on;
HEAD leaves it alive when it survived; one HEAD leaves pending, an error or left out is counted apart, not judged. A
mutant HEAD left out because it survived in BASE has a row of its own in the counts, survived in BASE, not run in
HEAD, and is not a HEAD survivor. `--modules PATH ...` keeps the files at or under those paths, in both runs. Either
run may be first-kill. The Markdown on stdout lists the regressions (function, operator, line text, HEAD's file and
line, the BASE test that caught it: killed it, ran out of memory on it or timed out on it), the functions in one tree
only and the counts: mutants, matched, unmatched and survivors of each run. Exit 1 when at least one mutant BASE kills
survives in HEAD, 0 otherwise, 2 for a RUN.json planned before the function was recorded.

Tests: `tests/test_mutation.py`.
