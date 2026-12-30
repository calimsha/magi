#!/usr/bin/env bash
# Runs a command that executes repository code (the unit suite, a throwaway script) where it can damage nothing.
#
#   scripts/sandbox.sh COMMAND [ARGS...]              e.g. scripts/sandbox.sh .venv/bin/pytest -q tests/test_state.py
#   scripts/sandbox.sh --rw DIR [--rw DIR...] COMMAND [ARGS...]
#                                                     DIR stays writable, for a command that must leave its output
#                                                     behind: an existing directory of yours under /tmp or /var/tmp
#                                                     that neither holds nor lies in this checkout or your home
#
# Inside, the whole filesystem is read-only, this checkout included. /tmp, /var/tmp and /run are empty and private,
# so the Docker socket and the session's agent sockets are absent; HOME is /tmp/home; there is no network beyond a
# private loopback; the checkout's engagements/ and .magi/ (the host agent's socket) are empty, whatever --rw names,
# and from a git worktree so are the main checkout's. Every process the command starts dies with it.
#
# Needs bubblewrap (`bwrap`) and unprivileged user namespaces. Without them the script fails: it never runs the
# command unconfined. Exit status 2: the sandbox was not built (a refused --rw, no command, no bwrap).
set -euo pipefail

die() { echo "sandbox.sh: $*" >&2; exit 2; }

# within A B: path A is B or lies under it
within() { [[ $1 == "$2" || $1 == "${2%/}"/* ]]; }

repo=$(cd "$(dirname "$0")/.." && pwd -P)
home=$(getent passwd "$(id -u)" | cut -d: -f6)
[[ -n $home ]] || die "the passwd entry of uid $(id -u) names no home directory"
# This checkout and, when it is a git worktree of another, the main checkout whose engagements/ and agent socket are
# the live ones.
checkouts=("$repo")
if common=$(git -C "$repo" rev-parse --path-format=absolute --git-common-dir 2>/dev/null); then
  main=$(dirname "$common")
  [[ $main == "$repo" || ! -d $main ]] || checkouts+=("$main")
fi

writable=()
while (($#)); do
  case "$1" in
    --rw)
      (($# >= 2)) || die "--rw takes a directory"
      [[ -d $2 ]] || die "--rw $2: no such directory"
      dir=$(realpath -- "$2")
      [[ $dir == /tmp/* || $dir == /var/tmp/* ]] ||
        die "--rw $2: only a directory under /tmp or /var/tmp stays writable"
      [[ -O $dir ]] || die "--rw $2: not yours"
      for root in "$home" "${checkouts[@]}"; do
        if within "$dir" "$root" || within "$root" "$dir"; then
          die "--rw $2: it holds or lies in $root"
        fi
      done
      writable+=(--bind "$dir" "$dir")
      shift 2
      ;;
    -h|--help) sed -n '2,16p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    --) shift; break ;;
    *) break ;;
  esac
done
(($#)) || die "no command (see --help)"
command -v bwrap >/dev/null || die "bubblewrap (bwrap) is not installed: refusing to run unconfined"

hidden=()
for root in "${checkouts[@]}"; do
  for dir in "$root/engagements" "$root/.magi"; do
    [[ -d $dir ]] && hidden+=(--tmpfs "$dir")
  done
done

# The writable directories go in before the masks, so nothing --rw names uncovers what the masks hide.
exec bwrap \
  --die-with-parent --new-session \
  --unshare-pid --unshare-ipc --unshare-net \
  --ro-bind / / \
  --dev /dev --proc /proc \
  --tmpfs /tmp --tmpfs /var/tmp --tmpfs /run \
  "${writable[@]}" \
  "${hidden[@]}" \
  --dir /tmp/home --setenv HOME /tmp/home \
  --unsetenv XDG_RUNTIME_DIR --unsetenv DBUS_SESSION_BUS_ADDRESS --unsetenv SSH_AUTH_SOCK \
  --chdir "$PWD" \
  -- "$@"
