#!/usr/bin/env bash
# Opt-in git pre-commit hook that runs `scripts/check.sh --fast`, every check but basedpyright and the scale gate.
#
#   scripts/install-hooks.sh            install (refuses to replace a pre-commit hook it did not write)
#   scripts/install-hooks.sh --force    replace an existing pre-commit hook
#   scripts/install-hooks.sh --remove   remove the hook this script installed
#
# Skip it for one commit with `git commit --no-verify`.
set -euo pipefail

cd "$(dirname "$0")/.."
hooks=$(git rev-parse --git-path hooks)
hook="$hooks/pre-commit"
marker="# magi: scripts/install-hooks.sh"

case "${1:-}" in
  "") force=0 ;;
  --force) force=1 ;;
  --remove)
    if [[ -f "$hook" ]] && grep -qF "$marker" "$hook"; then
      rm -f "$hook"
      echo "removed $hook"
    else
      echo "no magi pre-commit hook at $hook"
    fi
    exit 0 ;;
  *) echo "install-hooks.sh: unknown argument: $1" >&2; exit 2 ;;
esac

if [[ -e "$hook" ]] && ! grep -qF "$marker" "$hook" && ((!force)); then
  echo "install-hooks.sh: $hook exists and was not written by this script; rerun with --force to replace it" >&2
  exit 1
fi

mkdir -p "$hooks"
cat >"$hook" <<EOF
#!/usr/bin/env bash
$marker
exec "\$(git rev-parse --show-toplevel)/scripts/check.sh" --fast
EOF
chmod +x "$hook"
echo "installed $hook (runs scripts/check.sh --fast; bypass once with git commit --no-verify)"
