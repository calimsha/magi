#!/usr/bin/env bash
# The scope-check replay gate (README.md here), two corpora through the real worker MCP tools over a fake pod, by the OLD
# code (a git ref) and by the NEW code, once each per pane model; where the two differ in a verdict, a text or an effect,
# or a synthetic call is not met, by OLD again, so that a difference is told from noise:
#   archive    every worker tool call of the frozen corpus (freeze.py): no verdict may change between OLD and NEW
#   synthetic  scripts/replay/synthetic.py: calls with the verdict each MUST get, met by every run
#
#   scripts/replay/run.sh [NEW_CODE_ROOT]      NEW_CODE_ROOT: a checkout (default: the one this script is in)
#
# Environment:
#   REPLAY_REF             OLD: a git ref of NEW_CODE_ROOT's repository (default HEAD)
#   REPLAY_DIR             work dir (default /tmp/magi-replay), never inside a git work tree: calls.jsonl, old/, outputs
#   REPLAY_CORPUS          the frozen corpus (default $HOME/magi-replay-corpus): one directory per archived
#                          engagement; the synthetic corpus needs none
#   REPLAY_ONLY            `archive` or `synthetic`: that corpus alone (default both; `archive` when REPLAY_CALLS is set)
#   REPLAY_PANE            pane models to replay, `line`, `rows` or both (default "line rows")
#   REPLAY_CALLS           replay this calls file (the record format of the corpus's calls.jsonl) as the archive corpus,
#                          instead of the corpus's own calls
#   PY                     python with the project's dependencies (default: the interpreter of `uv run` in this checkout)
#
# Exit status: 0 when every comparison is clean (OLD vs NEW `changed 0`, OLD vs OLD identical where OLD ran again, every
# synthetic call met), 1 when one is not, 2 when the gate could not run.
set -Eeuo pipefail
trap 'exit 2' ERR      # an unexpected failure: the gate did not run

die() { echo "replay: $*" >&2; exit 2; }

case ${1:-} in
  -h|--help) sed -n '2,22p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
  -*) die "unknown option: $1 (see --help)" ;;
esac

HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
ROOT=$(cd "$HERE/../.." && pwd)
NEW=$(cd "${1:-$ROOT}" && pwd) || die "no such code root: ${1:-}"
[[ -d $NEW/src/magi ]] || die "$NEW has no src/magi"
REF=${REPLAY_REF:-HEAD}
WORK=$(realpath -m "${REPLAY_DIR:-/tmp/magi-replay}")
PANES=${REPLAY_PANE:-line rows}
ONLY=${REPLAY_ONLY:-}
[[ -n $ONLY || -z ${REPLAY_CALLS:-} ]] || ONLY=archive
CORPUS=$(realpath -m "${REPLAY_CORPUS:-$HOME/magi-replay-corpus}")

for pane in $PANES; do
  [[ $pane == line || $pane == rows ]] || die "REPLAY_PANE names line, rows or both, not '$pane'"
done
[[ -z $ONLY || $ONLY == archive || $ONLY == synthetic ]] || die "REPLAY_ONLY names archive or synthetic, not '$ONLY'"
[[ $ONLY == synthetic && -n ${REPLAY_CALLS:-} ]] &&
  die "REPLAY_CALLS feeds the archive corpus: REPLAY_ONLY=synthetic replays none"
[[ $ONLY == synthetic || -d $CORPUS ]] ||
  die "no frozen corpus at $CORPUS (REPLAY_CORPUS names it: README.md, \"The frozen corpus\")"
old_sha=$(git -C "$NEW" rev-parse --verify --short "$REF^{commit}" 2>/dev/null) || die "REPLAY_REF $REF is no commit of $NEW"
command -v flock >/dev/null || die "flock (util-linux) is required"
if [[ -z ${PY:-} ]]; then
  command -v uv >/dev/null || die "uv is not installed: install it and run uv sync, or set PY to a python with the project's dependencies"
  PY=$(cd "$ROOT" && uv run --frozen python -c 'import sys; print(sys.executable)')
fi

# The work dir holds engagement data: private, outside any git work tree, one replay at a time.
dir=$WORK
while [[ ! -d $dir ]]; do dir=$(dirname "$dir"); done
[[ $(git -C "$dir" rev-parse --is-inside-work-tree 2>/dev/null) != true ]] ||
  die "REPLAY_DIR $WORK is inside a git work tree: calls.jsonl holds engagement data and stays out of one"
[[ ! -e $WORK || -e $WORK/.lock || -z $(ls -A "$WORK") ]] || die "$WORK is not empty and holds no replay: REPLAY_DIR names a work dir"
umask 077
mkdir -p "$WORK"
[[ -O $WORK ]] || die "$WORK is not yours"
chmod 700 "$WORK"
exec 9>"$WORK/.lock"
flock -n 9 || die "another replay is running in $WORK: set REPLAY_DIR to another work dir"
trap 'rm -rf "$WORK/tmp"' EXIT
rm -rf "$WORK/old" "$WORK/tmp" "$WORK/synthetic" "$WORK"/*-old-b.* "$WORK"/*-old-old.txt
mkdir "$WORK/old" "$WORK/tmp"
# OLD's tracked configuration, as old/harness.default.yaml: a ref without that file tracks it as harness.yaml
cfg=harness.default.yaml
git -C "$NEW" cat-file -e "$REF:$cfg" 2>/dev/null || cfg=harness.yaml
git -C "$NEW" archive "$REF" src content "$cfg" | tar -x -C "$WORK/old"
[[ $cfg == harness.default.yaml ]] || mv "$WORK/old/$cfg" "$WORK/old/harness.default.yaml"

bad=0 unusable=0

# calls_of CORPUS OUT: the calls of every engagement of CORPUS, in one file.
calls_of() {
  local files=("$1"/*/calls.jsonl)
  [[ -f ${files[0]} ]] || die "$1 holds no engagement (README.md, \"The frozen corpus\")"
  cat "${files[@]}" >"$2"
  [[ -s $2 ]] || die "$1 holds no call"
}

# replay_corpus PREFIX CALLS CORPUS RUN...: each RUN (<pane>-{old-a,old-b,new}) in parallel, seeding its own ledgers from
# CORPUS; the outputs are $WORK/PREFIX<RUN>.jsonl.
replay_corpus() {
  local prefix=$1 calls=$2 corpus=$3 run root label
  shift 3
  local pids=() crashed=0
  for run; do
    root=$WORK/old label="$REF $old_sha"
    if [[ $run == *-new ]]; then root=$NEW label="$NEW"; fi
    TMPDIR=$WORK/tmp "$PY" "$HERE/replay.py" "$root" "$WORK/$prefix$run.jsonl" --corpus "$corpus" --calls "$calls" \
      --config-from "$WORK/old" --pane "${run%%-*}" --label "$label" >"$WORK/$prefix$run.log" 2>&1 &
    pids+=($!)
  done
  echo "replaying $# runs of $(wc -l <"$calls") calls (${prefix:-archive-}corpus: $*): OLD = $REF ($old_sha), NEW = $NEW"
  for run; do
    wait "${pids[0]}" || { crashed=1; echo "replay: run $prefix$run failed:" >&2; tail -n 20 "$WORK/$prefix$run.log" >&2; }
    pids=("${pids[@]:1}")
  done
  ((crashed == 0)) || exit 2
}

compare() {   # compare LABEL OLD_RUN NEW_RUN REPORT [diff.py option...]
  local label=$1 a=$2 b=$3 report=$4
  shift 4
  "$PY" "$HERE/diff.py" "$WORK/$a.jsonl" "$WORK/$b.jsonl" --report "$WORK/$report.txt" "$@" | sed "s/^/$label  /" || bad=1
}

met() {   # met EXPECT PREFIX PANE RUN: the run gave every synthetic call its expected verdict
  "$PY" "$HERE/synthetic.py" check "$1" "$WORK/$2$3-$4.jsonl" "$3" --label "$4"
}

same() {   # same PREFIX PANE EXPECT: OLD and NEW differ in nothing, and OLD (so NEW too) met EXPECT if the corpus has one
  "$PY" "$HERE/diff.py" "$WORK/$1$2-old-a.jsonl" "$WORK/$1$2-new.jsonl" --identical || return 1
  [[ -z $3 ]] || met "$3" "$1" "$2" old-a
}

# gate_corpus PREFIX CALLS CORPUS [EXPECT]: OLD and NEW per pane model, OLD again for the pane models where they are not
# the `same`, and every comparison and check of the runs made.
gate_corpus() {
  local prefix=$1 calls=$2 corpus=$3 expect=${4:-} pane run rc title at
  local first=() again=()
  for pane in $PANES; do first+=("$pane-old-a" "$pane-new"); done
  replay_corpus "$prefix" "$calls" "$corpus" "${first[@]}"
  for pane in $PANES; do
    same "$prefix" "$pane" "$expect" >/dev/null 2>&1 || again+=("$pane-old-b")
  done
  ((${#again[@]} == 0)) || replay_corpus "$prefix" "$calls" "$corpus" "${again[@]}"
  for pane in $PANES; do
    title="${prefix/-/ }$pane" at=$prefix$pane
    if [[ -e $WORK/$at-old-b.jsonl ]]; then
      compare "$title OLD vs OLD" "$at-old-a" "$at-old-b" "$at-old-old" --identical
    else
      echo "$title OLD vs OLD  second run not needed: OLD and NEW do not differ"
    fi
    compare "$title OLD vs NEW" "$at-old-a" "$at-new" "$at-old-new"
    [[ -n $expect ]] || continue
    for run in old-a old-b new; do
      [[ -e $WORK/$at-$run.jsonl ]] || continue
      rc=0
      met "$expect" "$prefix" "$pane" "$run" || rc=$?
      ((rc == 0)) || { bad=1; ((rc < 2)) || unusable=1; }
    done
  done
}

if [[ $ONLY != synthetic ]]; then
  if [[ -n ${REPLAY_CALLS:-} ]]; then
    [[ -f $REPLAY_CALLS ]] || die "REPLAY_CALLS $REPLAY_CALLS is no file"
    CALLS=$(realpath "$REPLAY_CALLS")
  else
    CALLS=$WORK/calls.jsonl
    calls_of "$CORPUS" "$CALLS"
  fi
  gate_corpus "" "$CALLS" "$CORPUS"
fi

if [[ $ONLY != archive ]]; then
  # The synthetic engagement is written in the corpus's layout and every run seeds its own ledger from it; its
  # expectations are the verdicts the calls MUST get, so an empty or missing file is a failed gate, never a pass.
  SYN=$WORK/synthetic
  "$PY" "$HERE/synthetic.py" build "$SYN"
  [[ -s $SYN/expect.json && -d $SYN/corpus ]] || die "synthetic corpus not built in $SYN"
  calls_of "$SYN/corpus" "$SYN/calls.jsonl"
  gate_corpus "synthetic-" "$SYN/calls.jsonl" "$SYN/corpus" "$SYN/expect.json"
fi

echo "reports and outputs in $WORK"
((unusable == 0)) || { echo "replay gate: could not run (synthetic expectations unusable)" >&2; exit 2; }
if ((bad)); then
  echo "replay gate: NOT CLEAN" >&2
  exit 1
fi
echo "replay gate: clean"
