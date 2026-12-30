#!/usr/bin/env bash
# The integrator's checks of a scope change, in three stages, each logged in a scratch directory it prints:
#   verdicts   verdicts.py over BASE and NEW, both reading NEW's test constants, compared (lifted, newly refused, other)
#   tests      the given test files, on NEW
#   replay     run.sh on NEW against main
#
#   scripts/replay/verify.sh NEW_TREE BASE_TREE NAME TEST_FILE...
#
# Every stage runs through scripts/capped.sh and scripts/sandbox.sh, so this runs on the host, never inside an agent
# box. REPLAY_CORPUS and PY are passed to run.sh as set (its own defaults otherwise). Exit status 1 when a stage fails.
set -u
[ $# -ge 4 ] || { sed -n '2,10p' "$0" | sed 's/^# \{0,1\}//'; exit 2; }
HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
ROOT=$(cd "$HERE/../.." && pwd)
NEW=$(cd "$1" && pwd) BASE=$(cd "$2" && pwd) NAME=$3
shift 3
PY=${PY:-$ROOT/.venv/bin/python}
CAPPED="$ROOT/scripts/capped.sh"
D=$(mktemp -d /tmp/verify-scope-XXXXXX)
RD=$(mktemp -d /tmp/magi-replay-XXXXXX)
cp "$HERE/verdicts.py" "$D/"
failed=""
stage() {   # stage NAME STATUS: records a failed stage
  echo "$1 exit $2"
  [ "$2" = 0 ] || failed="$failed $1"
}

echo "== verdicts, base against new (the new tree's test constants on both)"
(cd "$BASE" && "$CAPPED" scripts/sandbox.sh --rw "$D" env PYTHONPATH="$BASE/src" "$PY" "$D/verdicts.py" dump "$BASE" "$D/base.json" "$NEW") > "$D/base.log" 2>&1
stage "base-dump" $?
(cd "$NEW" && "$CAPPED" scripts/sandbox.sh --rw "$D" env PYTHONPATH="$NEW/src" "$PY" "$D/verdicts.py" dump "$NEW" "$D/new.json" "$NEW") > "$D/new.log" 2>&1
stage "new-dump" $?
"$PY" "$D/verdicts.py" compare "$D/base.json" "$D/new.json" > "$D/$NAME-verdicts.log" 2>&1
stage "compare" $?
head -1 "$D/$NAME-verdicts.log"; grep -m8 "lifted:\|other:" "$D/$NAME-verdicts.log" | cut -c1-220

echo "== tests"
(cd "$NEW" && "$CAPPED" scripts/sandbox.sh "$PY" -m pytest -q -n 6 -p no:cacheprovider "$@") > "$D/tests.log" 2>&1
stage "tests" $?
tail -1 "$D/tests.log" | cut -c1-160

echo "== replay against main"
(cd "$NEW" && "$CAPPED" scripts/sandbox.sh --rw "$RD" env REPLAY_DIR="$RD" REPLAY_REF=main PY="$PY" \
  ${REPLAY_CORPUS:+REPLAY_CORPUS="$REPLAY_CORPUS"} scripts/replay/run.sh "$NEW") > "$D/replay-$NAME.log" 2>&1
stage "replay" $?
grep -E "changed [0-9]+|second run not needed" "$D/replay-$NAME.log" | sed 's/  (of .*//'

echo "logs: $D; replay scratch (archived worker calls, remove once classified): $RD"
[ -z "$failed" ] || { echo "FAILED:$failed"; exit 1; }
