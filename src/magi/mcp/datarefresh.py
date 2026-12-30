"""The refresh of the pod's Exploit-DB database, ProjectDiscovery tools and nuclei templates at a run's start
(docs/provisioning.md, "Refreshed at a run's start").

- A copy is tried at most once a UTC day per pod: the attempt is stamped before it runs, however it ends.
- A stamp opens `<tried> <refreshed>`, two UTC dates, the second `-` for a copy never refreshed.
- A refresh holds a flock from before it reads the stamp to its end, since two runs can meet in one pod.
- A tool and Exploit-DB are never written in place: each new file is made beside the old one and renamed over it, so a
  step that fails before the renames leaves the copy it found. The templates are nuclei's own to write.
- Exploit-DB is refreshed by git, its database files alone: `searchsploit -u` may install a package or reset the
  checkout."""
from __future__ import annotations

import re
import shlex
import threading
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from typing import Any

from magi.exec.pipelines import PipelineError, flags_given
from magi.exec.service import POD_FAILURES
from magi.pods.provisioning import POD_MOUNT

EXPLOITDB_CHECKOUT = "/opt/tools/exploitdb"   # the Exegol image's, which the pod's ~/.searchsploit_rc names
EXPLOITDB_UPSTREAM = "https://gitlab.com/exploit-database/exploitdb.git"
EXPLOITDB_BRANCH = "main"
EXPLOITDB_FILES = ("files_exploits.csv", "files_shellcodes.csv", "exploits", "shellcodes")   # the database, no code
EXPLOITDB_TIMEOUT = 900       # seconds of the whole step: a pod's first refresh takes all that changed since its image
# ProjectDiscovery's tools of the image, by the name a job runs each by: one rule for all of them (TOOL_SH)
TOOLS = ("nuclei", "httpx", "katana", "naabu", "subfinder", "dnsx", "tlsx")
TOOL_TIMEOUT = 300            # seconds of a tool's `-up` and of each step of nuclei's templates: one release archive each
ASK_TIMEOUT = 60              # seconds a tool gets to say its version or its help
STAMPS = "/root/.magi/refreshed"   # in the pod's home (Exegol runs as root)
KILL_GRACE = 10               # seconds a timed-out step gets after SIGTERM, then SIGKILL (`timeout -k`)
COLOUR_RE = re.compile(r"\x1b\[[0-9;]*m")
STAMP_RE = re.compile(r"\d{4}-\d{2}-\d{2}")

# Exit codes of a refresh script beside the refresh's own.
SKIPPED_TODAY = 3             # tried today already
UNSTAMPED = 4                 # the attempt's stamp cannot be written
LOCK_TIMEOUT = 5              # another refresh in the pod held the lock past the timeout
NOT_PROVISIONED = 6           # the pod holds no such copy
LEFT_ALONE = 7                # a tool that is not the image's to update: nothing is tried nor stamped
NOT_TAKEN = 8                 # a tool's new release does not run, or lacks a flag the pipelines give it
TIMED_OUT = (124, 137)        # `timeout`'s, after SIGTERM and after SIGKILL

# $1 the stamp file, $2 the lock (a directory: the copy or the stamp's), $3 a step's timeout; the refresh's own
# arguments after them. Takes the lock.
_LOCK = r"""s=$1 l=$2 t=$3; shift 3
mkdir -p "${s%/*}" 2>/dev/null
[ -w "${s%/*}" ] || exit 4
exec 9<"$l" && flock -w "$t" 9 || exit 5
"""
# Under the lock, stamps the attempt unless today's is stamped. A refresh that ran to its end, and one tried today
# already, print the stamp as their last line.
_STAMP = r"""today=$(date -u +%F)
tried= ok=- rest=
[ -f "$s" ] && read -r tried ok rest < "$s"
[ "$tried" = "$today" ] && { cat "$s"; exit 3; }
printf '%s %s\n' "$today" "${ok:--}" > "$s" || exit 4
"""
_HEAD = _LOCK + _STAMP
# $1 the upstream repository, $2 the checkout. The changed files are renamed into place, the CSVs after the files their
# rows name and git's index last, so that a step stopped before it lists the same files again.
_SWAP = (r"""set -e
l=$2 n=$2/.git/magi-refresh
g() { git -c core.quotePath=false -C "$l" "$@"; }
trap 'rm -rf "$n"' EXIT
trap 'exit 1' HUP INT TERM
rm -rf "$n"
mkdir "$n"
"""
         f'g fetch -q --depth 1 "$1" {EXPLOITDB_BRANCH}\n'
         f'g diff --cached --name-only --no-renames -R --diff-filter=d FETCH_HEAD -- {" ".join(EXPLOITDB_FILES)} '
         '> "$n/.changed"\n'
         'cp "$l/.git/index" "$n/.index"\n'
         'export GIT_INDEX_FILE="$n/.index"\n'
         f'g reset -q FETCH_HEAD -- {" ".join(EXPLOITDB_FILES)}\n'
         + r"""g checkout-index --prefix="$n/" --stdin < "$n/.changed"
while IFS= read -r f; do
    case $f in */*) [ -d "$l/${f%/*}" ] || mkdir -p "$l/${f%/*}"; mv -f "$n/$f" "$l/$f";; esac
done < "$n/.changed"
while IFS= read -r f; do case $f in */*) ;; *) mv -f "$n/$f" "$l/$f";; esac; done < "$n/.changed"
mv -f "$n/.index" "$l/.git/index"
""")
# $1 (after the head's shift) the upstream repository.
EXPLOITDB_SH = (r'[ -d "$2/.git" ] || exit 6' "\n" + _HEAD
                + f'timeout -k {KILL_GRACE} "$t" sh -c {shlex.quote(_SWAP)} sh "$1" "$l" || exit\n'
                + r"""printf '%s %s\n' "$today" "$today" > "$s"
cat "$s"
""")
# An asdf shim runs what the nearest `.tool-versions` names, and some directories of the image hold another one (/tmp):
# it is asked from home, whose own is the one a job in the workspace finds.
_HOME = "cd\n"
# `ver FILE`: the version a tool says it is, nothing of a program that says none.
_VER = (f'ver() {{ timeout -k {KILL_GRACE} {ASK_TIMEOUT} "$1" -version </dev/null 2>&1 | grep -i version '
        "| grep -oE 'v?[0-9]+\\.[0-9]+\\.[0-9]+' | head -n 1; }\n")
# `-up` replaces the file it runs from in two renames, so a copy beside the tool is updated and takes its place in one.
# The stamp goes on with `<version> <the release's version> <how>` (`_tool_said`), how `open` until the update ends.
TOOL_SH = (_HOME + 'command -v "$5" >/dev/null 2>&1 || exit 6\n' + _VER + _LOCK + r"""m=$1 c=$2
script() { [ "$(head -c 2 "$1" 2>/dev/null | tr -d '\0')" = '#!' ]; }
p=$(command -v "$c") f=$(readlink -f "$(command -v "$c")")
script "$f" && grep -q '^# asdf-plugin:' "$f" && f=$(readlink -f "$(asdf which "$c")")
b=$(ver "$f")
case $p:$f in "$m"/*|*:"$m"/*) echo "- - ${b:--} - own"; exit 7;; esac
{ [ -z "$b" ] || script "$f"; } && { echo "- - ${b:--} - other $p"; exit 7; }
""" + _STAMP + r"""shift 2
stamp() { printf '%s %s %s\n' "$today" "${ok:--}" "$1" > "$s"; }
end() { stamp "$1"; cat "$s"; exit "$2"; }
n=${f%/*}/.magi-refresh
trap 'rm -rf "$n"' EXIT
trap 'exit 1' HUP INT TERM
stamp "$b $b open"
{ rm -rf "$n" && mkdir "$n" && cp -p "$f" "$n/$c"; } || end "$b $b 1" 1
up=0
"""
           + f'timeout -k {KILL_GRACE} "$t" "$n/$c" -up </dev/null >"$n/.said" 2>&1 || up=$?\n'
           + r"""[ "$up" -eq 0 ] || { tr '\r' '\n' < "$n/.said" | grep . | tail -n 1 >&2; end "$b $b $up" "$up"; }
cmp -s "$n/$c" "$f" && { ok=$today; end "$b $b 0" 0; }
a=$(ver "$n/$c")
[ -n "$a" ] || { """
           + f'timeout -k {KILL_GRACE} {ASK_TIMEOUT} "$n/$c" -version </dev/null 2>&1 | tail -n 1 >&2; end "$b $b dead" 8; }}\n'
           + f'timeout -k {KILL_GRACE} {ASK_TIMEOUT} "$n/$c" -h </dev/null 2>&1 '
           + r"""| sed -n 's/^[[:space:]]*\(-[^[:space:],]*\(, -[^[:space:],]*\)*\).*/\1/p' | tr -s ', ' '\n' > "$n/.flags"
gone=
for x; do grep -Fxq -e "$x" "$n/.flags" || gone="$gone $x"; done
[ -z "$gone" ] || end "$b $a flags$gone" 8
mv -f "$n/$c" "$f" || end "$b $b 1" 1
ok=$today
end "$b $a 0" 0
""")
# Its stamp: `<tried> <refreshed> <nuclei's version> <templates not loaded>` (`?` for a count whose check timed out: the
# engine parses every template as a scan would, and one written for a newer engine fails there). Exits as `nuclei -ut` did.
TEMPLATES_SH = (_HOME + "command -v nuclei >/dev/null 2>&1 || exit 6\n" + _HEAD + _VER
                + f'ut=0; timeout -k {KILL_GRACE} "$t" nuclei -ut -silent </dev/null || ut=$?\n'
                + '[ "$ut" -eq 0 ] && ok=$today\n'
                + f'v=$(timeout -k {KILL_GRACE} "$t" nuclei -validate -duc -nc </dev/null 2>&1); vr=$?\n'
                + r"""case $vr in 124|137) n='?';; *) n=$(printf '%s\n' "$v" | grep -oE 'Error occurred (loading|parsing) template [^ :]+' | sort -u | wc -l | tr -d ' ');; esac
a=$(ver nuclei)
printf '%s %s %s %s\n' "$today" "${ok:--}" "${a:--}" "$n" > "$s"
cat "$s"
exit "$ut"
""")


# What the run's log says of a tool by the last fields of its stamp: `{was}` its version when the refresh started, `{new}`
# the release's, `{rest}` what follows. Any other word there is the exit code of a failed update.
_HOW = {"0": "{was} → {new}", "open": "{was}, its update did not end",
        "dead": "{was} kept: the release it downloaded does not run",
        "flags": "{was} kept: {new} has no {rest}, which the pipelines give it",
        "own": "{was}, a My-Resources install", "other": "{rest} is no binary of ProjectDiscovery's"}


def _tool_said(stamp: str) -> list[str]:
    """The tool's version, before and after where it moved, and why it did not (TOOL_SH)."""
    parts = stamp.split()
    if len(parts) < 5:
        return []
    was, new, how, rest = parts[2], parts[3], parts[4], " ".join(parts[5:])
    if how == "0" and was == new:
        return [was]
    return [_HOW.get(how, "{was} (update exit {how})").format(was=was, new=new, how=how, rest=rest)]


def _templates_said(stamp: str) -> list[str]:
    """The templates nuclei could not load (TEMPLATES_SH); nothing of a refresh that has not ended."""
    parts = stamp.split()
    if len(parts) != 4 or parts[3] == "0":
        return []
    if parts[3] == "?":
        return ["the load check timed out"]
    said = (f"{parts[3]} templates did not load with nuclei {parts[2]}: an engine older than its templates skips them "
            "(`nuclei -validate` in the pod names them)")
    return [said]


@dataclass(frozen=True)
class Copy:
    """What a refresh renews. `lock`: the pod directory its flock is held on; `timeout`: seconds of a step; `said`: what
    the run's log says of a stamp beside its dates."""
    name: str
    stamp: str
    lock: str
    timeout: int
    script: str
    args: tuple[str, ...] = ()
    said: Callable[[str], list[str]] = field(default=lambda _stamp: [])

    def argv(self) -> list[str]:
        return [self.stamp, self.lock, str(self.timeout), *self.args]


EXPLOITDB = Copy("Exploit-DB", f"{STAMPS}/exploitdb", EXPLOITDB_CHECKOUT, EXPLOITDB_TIMEOUT, EXPLOITDB_SH,
                 (EXPLOITDB_UPSTREAM,))
TEMPLATES = Copy("nuclei templates", f"{STAMPS}/nuclei", STAMPS, TOOL_TIMEOUT, TEMPLATES_SH, (), _templates_said)


def copies() -> tuple[Copy, ...]:
    """Every copy a run's start refreshes, nuclei's templates after its engine. PipelineError when the pipelines, which
    say what flags a tool must keep, do not load."""
    return (EXPLOITDB, *(Copy(t, f"{STAMPS}/tools/{t}", STAMPS, TOOL_TIMEOUT, TOOL_SH,
                              (POD_MOUNT, t, *flags_given(t)), _tool_said) for t in TOOLS), TEMPLATES)


def refreshed(stamp: str) -> str | None:
    """The refreshed date a stamp's text holds (`<tried> <refreshed> …`), None when it holds none."""
    parts = stamp.split()
    return parts[1] if len(parts) >= 2 and STAMP_RE.fullmatch(parts[1]) else None


def _tail(err: str) -> str:
    """The end of what a refresh wrote to stderr, in brackets, without its colours; empty when it wrote nothing."""
    text = " ".join(COLOUR_RE.sub("", err).split())[-300:]
    return f" ({text})" if text else ""


def refresh_copy(ex: Any, copy: Copy, say: Callable[[str], None]) -> int | None:
    """Refresh `copy` in the pod `ex` reaches and `say` how it went; the script's exit code, None when the pod could not
    be asked. The script has the interactive shell's environment: Exegol's PATH is its .zshrc's."""
    try:
        code, out, err = ex.sh(ex.shell_env_prelude() + copy.script, args=copy.argv())
    except POD_FAILURES as e:
        say(f"  data refresh: {copy.name} not refreshed, the pod could not be asked ({type(e).__name__}: "
            f"{str(e)[:200]}); the copy is kept")
        return None
    last = out.strip().rsplit("\n", 1)[-1] if out.strip() else ""
    day = refreshed(last)
    if code == 0:
        head = f"{copy.name} refreshed {day}"
    elif code == SKIPPED_TODAY:
        since = f"not refreshed since {day}" if day else "never refreshed"
        head = f"{copy.name} " + (f"already refreshed today ({day})" if last.split()[0] == day
                                  else f"already tried today, {since}")
    elif code == NOT_PROVISIONED:
        head = f"{copy.name} skipped, the pod holds none"
    elif code == UNSTAMPED:
        head = f"{copy.name} skipped, its stamp ({copy.stamp}) cannot be written"
    elif code == LOCK_TIMEOUT:
        head = f"{copy.name} skipped, another refresh in the pod held {copy.lock} past {copy.timeout}s"
    elif code == LEFT_ALONE:
        head = f"{copy.name} left alone"
    elif code == NOT_TAKEN:
        head = f"{copy.name} not refreshed{_tail(err)}"
    else:
        how = f"timed out after {copy.timeout}s" if code in TIMED_OUT else f"failed (exit {code})"
        head = f"{copy.name} {how}, the copy is kept{_tail(err)}"
    say("  data refresh: " + "; ".join([head, *copy.said(last)]))
    return code


def refresh(ex: Any, say: Callable[[str], None], of: Iterable[Copy] | None = None) -> list[int | None]:
    """`refresh_copy` of each of `of` (None: every copy); their exit codes, none when the pipelines do not load."""
    try:
        of = copies() if of is None else of
    except PipelineError as e:
        say(f"  data refresh: nothing refreshed, the pipelines do not load ({e})")
        return []
    return [refresh_copy(ex, c, say) for c in of]


def start(ex: Any, say: Callable[[str], None]) -> threading.Thread:
    """`refresh` of every copy on a daemon thread, started at once: the run goes on, and a process that ends leaves
    the thread (the pod side's `timeout` ends its git or its tool)."""
    t = threading.Thread(target=refresh, args=(ex, say), name="data-refresh", daemon=True)
    t.start()
    return t
