#!/usr/bin/env bash
# Run a command in its own systemd scope with a hard memory ceiling (CAP, default 10G; the workstation has no swap).
# A runaway is killed by the kernel inside this scope and the terminal's unit is left alone: systemd then stops the
# whole scope, so a run that passes its ceiling ends with exit 143 and names no test. The whole suite at one worker per
# core takes CAP=15G. Needs the user's systemd session bus, so it runs on the host, never inside an agent box.
#   scripts/capped.sh COMMAND...        CAP=15G scripts/capped.sh scripts/check.sh
exec systemd-run --user --scope -q -p MemoryMax="${CAP:-10G}" -p MemorySwapMax=0 "$@"
