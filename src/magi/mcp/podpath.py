"""Whether a pod path lies under a root as the pod's shell resolves it: `UNDER`, shell functions that open a pod-side
script. No file's bytes are read through them: the confined reader (`ExecService.stream_file`) follows no link.

A path is resolved by `realpath`, every link followed, and its text compared with ROOT's, which is canonical. A link out
and back in is the file it leads to. A root of `/` holds nothing, the empty root every absolute path. A name that ends
in newlines resolves as the name without them.

- `below ROOT PATH`: 0 when the text PATH opens with ROOT and a `/`, else 1. Nothing is resolved.
- `under ROOT PATH [-m]`: sets `$r` to PATH resolved; 2 when it does not resolve, 1 when `$r` is not `below` ROOT, else
  0. Without `-m` every directory of PATH must exist, its last name need not; with `-m` nothing need.
- `at_or_under ROOT PATH [-m]`: `under`, and 0 too when `$r` is ROOT itself; 1 otherwise."""
from __future__ import annotations

UNDER = ('below() { case $2 in "$1"/*) return 0;; esac; return 1; }; '
         'under() { r=$(realpath $3 -- "$2" 2>/dev/null) || return 2; below "$1" "$r"; }; '
         'at_or_under() { under "$@" || { [ $? = 1 ] && [ "$r" = "$1" ]; }; }; ')
