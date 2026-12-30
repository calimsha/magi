#!/usr/bin/env bash
# Repo checks: ruff, the unit suite, the prompt sizes, basedpyright, the scale gate, the runner pin drift guard, and
# the web client's lint and build.
# Every step runs; the script exits non-zero if any step failed and names the failed steps.
#
#   scripts/check.sh                 everything
#   scripts/check.sh --fast          skip basedpyright and the scale gate (the pre-commit hook runs this)
#   scripts/check.sh -- ARGS...      pass ARGS to pytest (e.g. `-- tests/test_state.py -k fold`)
#
# Steps:
#   ruff          uv run ruff check src tests docker scripts/bench scripts/mutation scripts/plannercheck scripts/replay scripts/skillmeasure scripts/scale_bench.py scripts/prompt_sizes.py
#   pytest        scripts/sandbox.sh .venv/bin/pytest -q  (in the sandbox: read-only filesystem, private /tmp, no
#                 network; the suite refuses to start anywhere else. xdist, one worker per core; `-- -n0 ...` runs
#                 it serially; tests/integration self-skips unless MAGI_INTEGRATION=1)
#   sizes         scripts/sandbox.sh env PYTHONPATH=src .venv/bin/python scripts/prompt_sizes.py  (what each role reads of rules/core.md
#                 and of its role file, in characters: printed, never asserted)
#   basedpyright  uv run basedpyright  (config in pyproject.toml)
#   scale         scripts/sandbox.sh env MAGI_SCALE=1 .venv/bin/pytest -q -p no:xdist tests/scale  (serially: the work
#                 the hot paths do at 1x and 4x of one synthetic ledger, counted, never timed; ADR-0034)
#   pins          scripts/sandbox.sh .venv/bin/magi runtime pins  (the runner pins of harness.yaml, or of
#                 harness.default.yaml in a checkout without one, as on CI, == Dockerfile ARG defaults; base images and
#                 compose.yaml's third-party images pinned by digest; offline; the unit suite runs on
#                 tests/fixtures/harness.yaml, so this is the one check of the live config)
#   client-lint   in src/magi/web/client: npm run lint (eslint) and npm run typecheck (vue-tsc -b)
#   client-build  in src/magi/web/client: npm run build (vite build, into dist/, which is not committed)
#
# Dev tools come from the `dev` dependency group (`uv sync` installs it; the ruff step syncs `.venv` before the
# steps in the sandbox read it). Opt-in git hook: scripts/install-hooks.sh.
# The client steps need its packages: run `npm ci` once in src/magi/web/client (and again when package-lock.json
# changes); without them the steps fail.
set -uo pipefail

cd "$(dirname "$0")/.." || exit 2

fast=0
pytest_args=()
while (($#)); do
  case "$1" in
    --fast) fast=1 ;;
    --) shift; pytest_args=("$@"); break ;;
    -h|--help) sed -n '2,30p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) echo "check.sh: unknown argument: $1 (see --help)" >&2; exit 2 ;;
  esac
  shift
done

failed=()

step() {
  local name=$1; shift
  printf '\n==> %s: %s\n' "$name" "$*"
  if ! "$@"; then
    failed+=("$name")
  fi
}

step ruff uv run ruff check src tests docker scripts/bench scripts/mutation scripts/plannercheck scripts/replay scripts/skillmeasure scripts/scale_bench.py scripts/prompt_sizes.py
step pytest scripts/sandbox.sh .venv/bin/pytest -q -o cache_dir=/tmp/pytest-cache "${pytest_args[@]}"
step sizes scripts/sandbox.sh env PYTHONPATH=src .venv/bin/python scripts/prompt_sizes.py
if ((fast)); then
  printf '\n==> basedpyright, scale: skipped (--fast)\n'
else
  step basedpyright uv run basedpyright
  step scale scripts/sandbox.sh env MAGI_SCALE=1 .venv/bin/pytest -q -p no:xdist -p no:cacheprovider tests/scale
fi
step pins scripts/sandbox.sh .venv/bin/magi runtime pins
step client-lint bash -c 'cd src/magi/web/client && npm run lint && npm run typecheck'
step client-build bash -c 'cd src/magi/web/client && npm run build'

if ((${#failed[@]})); then
  printf '\ncheck.sh: FAILED: %s\n' "${failed[*]}" >&2
  exit 1
fi
printf '\ncheck.sh: all checks passed\n'
