"""The exec service: the only way into a pod for a worker (docs/architecture/pods.md, "Jobs and sessions").

- A worker's command is a job, a process of its own that runs on when the call that waits for it returns. It takes the
  command from its environment: `<id>.sh` only records it, and the harness reads nothing from there.
- A pod file is any worker's to rewrite, so what a job left is bound as its end is seen: each wait that sees it records
  the sha256 of the output, and the first one that of each evidence file modified since the job's start (`_ended`).
- What another worker owns is refused to a call that would change it, and open to one that reads (`_check_owner`).
- The file calls read and write with no link followed. A search, a listing and a working directory act on their real
  path, which must lie in the workspace (`_confine`).
- `on_record` gets the calls that start, change or end something, and `job_wait` (`_record`)."""
from __future__ import annotations

import base64
import contextlib
import datetime
import hashlib
import ipaddress
import logging
import posixpath
import re
import secrets
import shlex
import signal
import socket
import time
from collections.abc import Callable, Collection, Generator, Iterable, Iterator, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Final, Literal, NamedTuple, Self, cast

from docker.errors import APIError, DockerException, NotFound

import docker
from magi.addresses import address, address_key, hostname, network, special_network, unicast
from magi.callstop import CALL_STOPPED
from magi.engagement import browsers
from magi.engagement.models import PROVIDED_EVIDENCE_DIR, ScanPolicy
from magi.exec import gateway as GW
from magi.exec.dockerapi import DOCKER_FAILURES, EnvClient, MalformedReply, absent, by_name
from magi.exec.extract.signals import Process
from magi.redaction import redact_command
from magi.state.internal_names import JOB_ID
from magi.state.runs import EVIDENCE_WRITE, SUMMARY_MAX
from magi.state.supports import Job, Look

log = logging.getLogger(__name__)

JOBS_DIR = "/workspace/jobs"
SESSION_LOG_DIR = "/workspace/transcripts"
SESSION_PREFIX = "magi-"         # worker session `<name>`'s tmux session is `magi-<name>`
MAX_CAPTURE = 64 * 1024          # bytes returned per stream to the caller
# job_start: the bytes of a command a job takes; its shell reads the command from one environment value, which the
# kernel bounds (MAX_ARG_STRLEN, 128 KiB) with the shell-environment prelude in it
MAX_JOB_COMMAND = 100_000
EVIDENCE_WRITES = 50                # the evidence files one job's end is recorded as having written, at most
EVIDENCE_LISTED = 2000              # the evidence files `evidence_files` lists, at most
# how long before its job's start an evidence file may be dated and still count as the job's (`_ended`): a quick command
# writes within the timestamp tick it starts in, which reads as earlier than the clock
EVIDENCE_TICK_NS = 1_000_000_000
# job_start: the line the start script prints, the pod clock's instant just after the job's script was written; its
# seconds are bounded, so no answer is a number too long to read
_STARTED = re.compile(r"^started (\d{1,12})\.(\d{9})$", re.MULTILINE)
# `created_ns`: the instant an inspect gives for a container's creation, RFC 3339 in UTC with up to nine digits
_CREATED = re.compile(r"(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(?:\.(\d{1,9}))?Z")
# how far off the harness's own clock the pod's instant of a job's start may lie: a pod on another Docker host may run a
# little apart, while a `date` a worker put earlier on the pod's PATH can answer any value
START_SKEW_NS = 2_000_000_000
_UNCLOCKED = ("the pod's clock {why} when job {jid} started, so the harness holds no start for it: nothing such a job "
              "writes is taken as its own (an evidence file it writes is only claimed; cite its output instead, kind "
              "exec_marker)")
SETTLE_STEP_S = 0.1             # session_line: seconds between pane captures
SETTLE_TRIES = 20               # session_line: captures before a pane that keeps changing is an error
LINE_HISTORY_ROWS = 4           # session_line: history rows read above the visible pane
# job ids are `YYYYmmdd-HHMMSS-<hex6>` (job_start below): anything else in a job_* path is refused,
# because the id is interpolated into a shell script
JOB_ID_RE = re.compile(JOB_ID)
LOCK_FILE = "/tmp/.magi-{name}.lock"   # pod_lock: the pod-side lock file of each lock name
BEHIND_S = 30.0                         # seconds an inspect that showed the pod behind its gateway holds
LOCK_WAIT_S = 120                       # pod_lock: seconds to wait for the lock before an error
# `sh`: a Python program run in the pod, its text the first positional and its arguments the rest; exit 127 when the
# pod has no python3
PY_RUN = 'command -v python3 >/dev/null 2>&1 || exit 127; c=$1; shift; exec python3 -c "$c" "$@"'
OWNERS_LOCK = ".owners.lock"            # take_over/_reap: the lock file in JOBS_DIR both hold for their whole run
OWNERS_WAIT_S = 30                      # take_over/_reap: seconds to wait for that lock before an ExecError
# The shell test of a take-over, a reap or a look at a worker's pod work: the owner marker read into `$o` names one of
# the script's positionals.
_OWNED_BY_ARGS = 'm=; for w in "$@"; do [ "$o" = "$w" ] && m=1; done; [ -n "$m" ]'
# The shell function `rp [OPTION]... -- PATH` sets $p to the real path, every byte of the name kept: a command
# substitution alone cuts every trailing newline, so a name that ends in one would read as its sibling's.
_RP_SH = 'rp() { p=$(realpath "$@" 2>/dev/null && echo x) && p=${p%x} && p=${p%?}; }\n'
# The waits on a pattern (`job_wait`'s `until`, `session_wait`): the pod's `grep -E` searches what they read, each look
# held to what is left of the wait and to `MATCH_TIMEOUT_S` (`_probe`), and a match is cut to `MATCHED_MAX` bytes.
MATCH_TIMEOUT_S = 10
MATCHED_MAX = 600
LINE_MAX = 1 << 20      # the bytes past which a line a job is still writing is searched as it stands (`_SPAN_SH`)
# /proc/net/tcp's states of a connection a listener took and has not closed yet (`listener_wait`); TIME_WAIT and CLOSE
# are gone, LISTEN (0A) is the listener itself
_TCP_OPEN = {"01": "established", "03": "opening", "04": "closing", "05": "closing", "08": "closing", "09": "closing",
             "0B": "closing"}
_TCP_LISTEN = "0A"
# What listens on a port a wait watches (`tcp_peers`): `pod`, a socket a process of the pod holds, now or at an earlier
# look; `other`, only sockets of another network namespace, as a host-network pod sees the host's; or nothing.
Listened = Literal["pod", "other", "none"]
Address = ipaddress.IPv4Address | ipaddress.IPv6Address


def _status_sh(jid: str) -> str:
    """The pod script that prints job `jid`'s exit code, else RUNNING while a process of its session lives, ENDED once
    none does, or MISSING. The marker is read a second time, since the shell writes it just before it exits."""
    x = f"{JOBS_DIR}/{jid}.exit"
    return (f"if test -s {x}; then cat {x}; "
            f"elif test -f {JOBS_DIR}/{jid}.pid; then if {_session_lives(jid)}; then echo RUNNING; "
            f"elif test -s {x}; then cat {x}; else echo ENDED; fi; else echo MISSING; fi")


def job_file(jid: str, ext: str) -> str:
    """The pod path of a job's file (`out`, `err`, `exit`, `pid`, `owner`, `label`, `sh`). ExecRefused for a job id of
    no job's shape."""
    return f"{JOBS_DIR}/{_jid(jid)}.{ext}"


# the pod script that prints what an owner marker holds (`$1`), nothing when there is none (`_owner_marker`)
_OWNER_READ = 'cat -- "$1" 2>/dev/null || true'
# what a reap's result puts before `job <id>` of a job it signalled and left alive (`ExecService._reap`)
REAP_LEFT: Final = "left "


def reaped(items: Iterable[str]) -> tuple[list[str], list[str]]:
    """(what a reap ended, the `job <id>` of each job it left alive) of the items its result lists (`REAP_LEFT`)."""
    ended: list[str] = []
    left: list[str] = []
    for item in items:
        (left if item.startswith(REAP_LEFT) else ended).append(item.removeprefix(REAP_LEFT))
    return ended, left


# the exit status of a pod script that found no pid file for its job (`_job_gate`)
_NO_JOB = 66


def _no_job(jid: str) -> NoJob:
    """What a call on a job the pod holds no file of raises."""
    return NoJob(f"no job {jid}")


_PS_COLS = "-ww -o pid=,sid=,stat=,args="     # the columns of every `ps` listing a liveness reading scans (`_ps_scan`)
_PS_ALL = f"_ps=$(ps -e {_PS_COLS} 2>/dev/null)"  # pod shell words: `$_ps`, the listing of every process, for many jobs


def _ps_one(jid: str) -> str:
    """Pod shell words that set `$pid` to what job `jid`'s pid file holds and `$_ps` to one `ps` listing of the shell
    running them and of the session `$pid` names (none for a pid that is no number)."""
    return (f"pid=$(cat {JOBS_DIR}/{jid}.pid 2>/dev/null); _ps=; case \"$pid\" in ''|*[!0-9]*) ;; *) "
            f"_ps=$(ps {_PS_COLS} -p $$ -s \"$pid\" 2>/dev/null) ;; esac")


def _ps_scan(jid: str) -> str:
    """Pod shell words that read the listing `$_ps` for job `jid` (a shell word) whose pid file held `$pid`. They set
    `_me` (`ps` answered), `_v` (a process of the session lives), `_ld` (its leader lives), `_r` (the pid is reused)."""
    return ("_n='\n'; _me=; _v=; _r=; _ld=; case \"$pid\" in ''|*[!0-9]*) ;; *) "
            "case \" $_ps\" in *[!0-9]\"$$\"[!0-9]*) ;; *) _ps= ;; esac; "
            "case \" $_ps\" in *[!0-9]\"$pid\"[!0-9]*) _t=$_ps ;; *) _t=; case \"$_ps\" in ?*) _me=1 ;; esac ;; esac; "
            "while [ -n \"$_t\" ]; do _l=${_t%%\"$_n\"*}; case $_t in *\"$_n\"*) _t=${_t#*\"$_n\"} ;; *) _t= ;; esac; "
            "_l=${_l#\"${_l%%[! ]*}\"}; _p=${_l%% *}; _l=${_l#\"$_p\"}; _l=${_l#\"${_l%%[! ]*}\"}; "
            "_d=${_l%% *}; _l=${_l#\"$_d\"}; _l=${_l#\"${_l%%[! ]*}\"}; _s=${_l%% *}; _a=${_l#\"$_s\"}; "
            "[ \"$_p\" = \"$$\" ] && _me=1; case $_s in Z*) continue ;; esac; [ \"$_d\" = \"$pid\" ] && _v=1; "
            # the job's own leader names the job's pid file on its command line (`job_start`): another process does not
            "if [ \"$_p\" = \"$pid\" ]; then case $_a in *\"/" + jid + ".pid\"*) _ld=1 ;; *[!\\ ]*) _r=1 ;; esac; fi; "
            "done ;; esac")


# The one reading of a job's liveness, over what `_ps_scan` set. It fails closed: a pid that is no number, or a `ps` that
# did not answer, reads as alive, since the pid file is a pod file any job can write (KL-2).
_LIVES = '{ [ -z "$_me" ] || { [ -n "$_v" ] && [ -z "$_r" ]; }; }'
_LEADER = '[ -n "$_ld" ]'       # the job's own session leader lives, so `$pid` is the job's to signal


def _session_lives(jid: str) -> str:
    """The pod shell test `_LIVES` of job `jid` (a shell word) on its own `ps` listing (`_ps_one`); sets `$pid`."""
    return f"{{ {_ps_one(jid)}; {_ps_scan(jid)}; {_LIVES}; }}"


def _job_gate(jid: str) -> str:
    """The first line of a pod script that reads or acts on job `jid` alone: exit status `_NO_JOB` unless the job has
    its pid file, which `job_start` makes before it returns."""
    return f"test -f {JOBS_DIR}/{jid}.pid || exit {_NO_JOB}\n"


def _job_status(word: str, jid: str) -> tuple[str, int | None]:
    """(status, exit code) of what `_status_sh` printed: running, or done with its code (None when the exit file holds
    no number, or the job ended with none written). NoJob for a job the pod holds no file of (`_no_job`)."""
    s = word.strip()
    if s == "RUNNING":
        return "running", None
    if s == "MISSING":
        raise _no_job(jid)
    try:
        return "done", int(s)
    except ValueError:
        return "done", None


def _probe(script: str) -> str:
    """The pod script of one look of a wait on a pattern: `script` held by the pod's `timeout` to the seconds of the
    first positional (exit status 124 past them); exit status 6 when the pod has no `timeout`."""
    return f'command -v timeout >/dev/null 2>&1 || exit 6\nexec timeout "$1" sh -c {shlex.quote(script)} sh "$@"'


def _probe_bound(deadline: float) -> float | None:
    """The seconds a look of a wait on a pattern may take from now, None once nothing is left until `deadline` (a
    `time.monotonic()` instant). Never under a millisecond: `timeout` reads 0 as no bound."""
    left = deadline - time.monotonic()
    return None if left <= 0 else min(MATCH_TIMEOUT_S, max(left, 0.001))


def _match_sh(*reads: str) -> str:
    """The shell lines that print `matched` and the first line that matches pattern $2 in what the first of the
    pipelines `reads` to hold one prints, else nothing. Exit status 4: grep refused the pattern."""
    search = " || ".join(f'm=$({read} | grep -a -m1 -E -e "$2")' for read in reads)
    return (f"{search}; c=$?\n"
            "[ $c -gt 1 ] && exit 4\n"
            f"[ $c -eq 0 ] && printf 'matched\\n%s' \"$m\" | head -c {MATCHED_MAX}\ntrue")


# `r FILE FROM TO`: the bytes [FROM, TO) of FILE. `w FILE FROM TO END`: how many of them a look searches, those up to the
# last newline, or all when END is set (the job has ended) or the line they end in has run past `LINE_MAX` bytes.
_SPAN_SH = ('r() { [ "$3" -gt "$2" ] && tail -c +$(($2 + 1)) "$1" 2>/dev/null | head -c $(($3 - $2)); }\n'
            'w() { n=$(($3 - $2)); [ $n -gt 0 ] || { echo 0; return; }\n'
            '  if [ -n "$4" ] || [ $(( $(r "$1" $(($3 - 1)) "$3" | wc -l) )) -eq 1 ]; then echo $n; return; fi\n'
            f'  p=$(( $(r "$1" "$2" "$3" | tail -c {LINE_MAX + 1} | tail -n 1 | wc -c) ))\n'
            f'  [ $p -gt {LINE_MAX} ] && echo $n || echo $((n - p)); }}\n')


def _job_scan(jid: str) -> str:
    """The pod script of one look at job `jid` for a wait on a pattern: its status, where the next look starts in stdout
    and stderr, then the match. Positionals: the bound, the pattern, where this look starts in stdout and stderr."""
    j = f"{JOBS_DIR}/{jid}"
    return _probe(_SPAN_SH
                  + f"s=$({{ {_status_sh(jid)}; }} | head -n 1)\n"
                  f"a=$(wc -c < {j}.out 2>/dev/null) || a=0\nb=$(wc -c < {j}.err 2>/dev/null) || b=0\n"
                  '[ "$s" = RUNNING ] && f= || f=1\n'
                  # a stream now shorter than where this look was to start is searched from its beginning
                  '[ "$a" -ge "$3" ] && o=$3 || o=0\n[ "$b" -ge "$4" ] && e=$4 || e=0\n'
                  f'x=$(( o + $(w {j}.out $o $a "$f") )); y=$(( e + $(w {j}.err $e $b "$f") ))\n'
                  "printf '%s\\n%s %s\\n' \"$s\" $x $y\n"
                  + _match_sh(f"r {j}.out $o $x", f"r {j}.err $e $y"))


def _pane_scan(target: str) -> str:
    """The pod script of one look at the visible pane of `target`, wrapped rows joined and trailing blanks dropped; exit
    status 3 when it cannot be read. Positionals: the bound, the pattern."""
    return _probe(f"p=$(tmux capture-pane -p -J -t {shlex.quote(target)}) || exit 3\n"
                  + _match_sh("printf '%s\\n' \"$p\" | sed 's/[[:space:]]*$//'"))


def _match_failure(code: int, err: str, pattern: str, what: str) -> ExecError:
    """What a wait whose look (`_probe`) exited `code` raises: ExecRefused where the pattern or the pod's `timeout` does
    not allow the search, ExecError when the pod could not be read."""
    if code == 4:
        return ExecRefused(f"pattern {pattern!r} is no extended regular expression the pod's grep reads: "
                           f"{err.strip()[-200:]}")
    if code == 124:
        return ExecRefused(f"pattern {pattern!r} took over {MATCH_TIMEOUT_S}s to search: use a simpler one")
    if code in (6, 125):
        return ExecRefused("the pod has no `timeout` that holds a search to the wait's time, so a wait on it takes no "
                           "pattern: wait for the job's end, or read its output or the screen as it stands")
    return ExecError(f"{what} failed: {err.strip()[-300:] or _exit_status(code)}")


def _listen_sh(port: int) -> str:
    """The pod script of one look at TCP port `port`: a line per socket, its two addresses, its state, 1 when a process
    of the pod holds it. One that changed while the holders were listed is left out, never told as held by nobody."""
    return ("t=$(cat /proc/net/tcp /proc/net/tcp6 2>/dev/null)\n"
            "o=\" $(ls -l /proc/[0-9]*/fd/ 2>/dev/null | sed -n 's/.*socket:\\[\\([0-9]*\\)\\]$/\\1/p' | tr '\\n' ' ')\"\n"
            "u=$(cat /proc/net/tcp /proc/net/tcp6 2>/dev/null)\n"
            "printf '%s\\n--\\n%s\\n' \"$u\" \"$t\" | "
            f"awk -v p=:{port:04X} -v o=\"$o\" '$1 == \"--\" {{ t = 1; next }} "
            "$1 == \"sl\" || substr($2, length($2) - 4) != p { next } { k = $2 \" \" $3 \" \" $4 \" \" $10 } "
            "!t { u[k] = 1; next } k in u { print $2, $3, $4, (index(o, \" \" $10 \" \") ? 1 : 0) }'")


# What `look` runs, its parts apart by a line `--`: the owner marker and the pid of each job; every process with its
# session; the processes that hold a tunnel interface; the routes; the TCP sockets.
LOOK_SH = (f"cd {JOBS_DIR} 2>/dev/null && grep -s '' -- *.pid *.owner; echo --\n"
           # a job's own leader names its pid file in the first words of its command line (`job_start`)
           "ps -e -o pid=,sid=,stat=,args= | cut -c1-160; echo --\n"
           "grep -rs '^iff:' /proc/[0-9]*/fdinfo; echo --\n"
           "ip -o route 2>/dev/null; ip -6 -o route 2>/dev/null; echo --\n"
           "ss -Htanp")
_HOLDS = re.compile(r"^/proc/(\d+)/fdinfo/\d+:iff:\s*(\S+)$")
_SOCKET_PID = re.compile(r"\bpid=(\d+)")


def _sessions_of(jobs: str, processes: str) -> tuple[dict[str, str], dict[str, str]]:
    """({process: the live job whose session it is in}, {live job: its owner}), of the first two parts of a look."""
    files = {name: value.strip() for name, _, value in (ln.partition(":") for ln in jobs.splitlines())}
    rows = [ln.split(None, 3) for ln in processes.splitlines()]
    alive = {r[0]: r[1] for r in rows if len(r) > 2 and not r[2].startswith("Z")}
    args = {r[0]: r[3] if len(r) > 3 else "" for r in rows if len(r) > 2}
    led: dict[str, str] = {}
    for name in sorted(files):                       # of two jobs that name one session the newer is the one that lives
        jid, _, ext = name.rpartition(".")
        if ext != "pid" or not JOB_ID_RE.fullmatch(jid) or (sid := files[name]) not in alive.values():
            continue
        if sid not in alive or not args[sid].strip("[]") or f"/{jid}.pid" in args[sid]:    # else the pid was given again
            led[sid] = jid
    return ({pid: led[sid] for pid, sid in alive.items() if sid in led},
            {jid: files.get(f"{jid}.owner", "") for jid in led.values()})


def _socket_end(text: str) -> tuple[Address | None, int]:
    """(address, port) of a socket's end as `ss` writes it, (None, port) for every address."""
    addr, _, port = text.rpartition(":")
    return address(addr.strip("[]")), int(port) if port.isdigit() else 0


def parse_look(out: str) -> Look:
    """What `LOOK_SH` printed. ExecError when it holds no process: the pod did not tell."""
    parts = re.split(r"^--\n", out, flags=re.MULTILINE)
    if len(parts) != 5 or not parts[1].strip():
        raise ExecError("the look at the pod's jobs, routes and sockets did not answer")
    job_of, owners = _sessions_of(*parts[:2])
    held: dict[str, str] = {}                        # interface -> the job that holds it
    for m in filter(None, map(_HOLDS.match, parts[2].splitlines())):
        if (jid := job_of.get(m[1])) is not None:
            held[m[2]] = jid
    nets: dict[str, dict[str, bool]] = {jid: {} for jid in owners}
    for line in parts[3].splitlines():
        for net, dev in parse_routes(line):
            if dev in held and not special_network(str(net)):
                nets[held[dev]][str(net)] = "linkdown" not in line.split()
    listening: set[int] = set()
    ports: dict[str, set[int]] = {jid: set() for jid in owners}
    opened: list[tuple[set[str], int, str]] = []
    for w in (line.split() for line in parts[4].splitlines()):
        if len(w) < 6 or not (pids := _SOCKET_PID.findall(" ".join(w[5:]))):      # another namespace's has no process
            continue
        (at, port), (peer, _) = _socket_end(w[3]), _socket_end(w[4])
        jobs = {job_of[pid] for pid in pids if pid in job_of}
        if w[0] == "LISTEN":
            listening.add(port)
            for jid in jobs:
                ports[jid].add(port)
        elif w[0] == "ESTAB" and peer is not None and peer != at and not peer.is_loopback:
            opened.append((jobs, port, str(peer)))
    return Look({jid: Job(owner, nets[jid], tuple(sorted(ports[jid])),
                          tuple(sorted({peer for jobs, port, peer in opened if jid in jobs and port in ports[jid]})))
                 for jid, owner in owners.items()}, frozenset(listening))


def _address(hexaddr: str) -> tuple[Address, int]:
    """(address, port) of an endpoint as /proc/net/tcp and tcp6 write it: 32-bit words of a little-endian host, the port
    in hex. An IPv4-mapped address is given as its IPv4 address; ValueError for anything else."""
    addr, _, port = hexaddr.partition(":")
    if len(addr) not in (8, 32):
        raise ValueError(f"no /proc/net/tcp address: {hexaddr!r}")
    ip = ipaddress.ip_address(b"".join(bytes.fromhex(addr[i:i + 8])[::-1] for i in range(0, len(addr), 8)))
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    return ip, int(port, 16)


def _endpoint(hexaddr: str) -> str:
    """`addr:port` of an endpoint as /proc/net/tcp and tcp6 write it (`_address`)."""
    ip, port = _address(hexaddr)
    return f"{ip}:{port}" if ip.version == 4 else f"[{ip}]:{port}"


def _covers(listening: Collection[Address], at: Address) -> bool:
    """Whether a socket listening on one of the addresses `listening` takes connections to address `at`: one of them is
    `at`, or one listens on every address."""
    return at in listening or any(ip.is_unspecified for ip in listening)


def tcp_peers(out: str, listened: Collection[Address] = ()) -> tuple[list[str], Listened, set[Address]]:
    """What a look of `listener_wait` printed, as (the peer of each open connection the pod's listener took; what
    listens; the addresses it listens on). `listened`: those of earlier looks, as nc closes its listener on accept."""
    rows = [row for row in (line.split() for line in out.splitlines()) if len(row) == 4]
    held: set[Address] = set()
    foreign = False
    for local, _remote, state, own in rows:
        if state == _TCP_LISTEN and own != "1":
            foreign = True
        elif state == _TCP_LISTEN:
            with contextlib.suppress(ValueError):
                held.add(_address(local)[0])
    # with no listener of the pod's, a connection on the port is an outbound one's or another namespace's
    if not held and not listened:
        return [], "other" if foreign else "none", held
    peers = []
    for local, remote, state, own in rows:
        if state in _TCP_OPEN:
            with contextlib.suppress(ValueError):
                at = _address(local)[0]
                if _covers(held, at) or (own == "1" and _covers(listened, at)):
                    peers.append(f"{_endpoint(remote)} ({_TCP_OPEN[state]})")
    return peers, "pod", held


def _jid(jid: str) -> str:
    if not JOB_ID_RE.fullmatch(jid):
        raise ExecRefused(f"bad job id {jid!r}")
    return jid


def _exit_status(code: int) -> str:
    """An exec's exit status as text: `exit N`, naming the signal of a 128+N status (`exit 143 (SIGTERM)`)."""
    try:
        return f"exit {code} ({signal.Signals(code - 128).name})" if code > 128 else f"exit {code}"
    except ValueError:
        return f"exit {code}"


def _start_instant(out: str, before: int, after: int) -> tuple[int | None, str]:
    """(the instant a job's start script printed, in ns since the epoch, "") when it lies within `START_SKEW_NS` of the
    harness's clock around the call (`before`, `after`); else (None, what the pod's clock did instead)."""
    m = _STARTED.search(out)
    if m is None:
        return None, "gave no instant"
    ns = int(m.group(1)) * 1_000_000_000 + int(m.group(2))
    if before - START_SKEW_NS <= ns <= after + START_SKEW_NS:
        return ns, ""
    return None, f"read {(ns - (before if ns < before else after)) / 1e9:+.1f}s off the harness's clock"


def find_time(ns: int) -> str:
    """Instant `ns` (nanoseconds since the epoch) as `find -newermt` takes it: `@<seconds>.<nanoseconds>`."""
    seconds, rest = divmod(ns, 1_000_000_000)
    return f"@{seconds}.{rest:09d}"


def _owned_items(out: str) -> list[tuple[str, str]]:
    """(`job <id>` | `session <name>`, its owner) of each line a take-over, a reap or a look at a worker's pod work
    printed: the item, a tab, its owner."""
    items: list[tuple[str, str]] = []
    for ln in out.splitlines():
        item, sep, who = ln.partition("\t")
        if sep and item.startswith(("job ", "session ")):
            items.append((item.strip(), who.strip()))
    return items


class ExecError(Exception):
    pass


class PathAbsent(ExecError):
    """The pod holds nothing at the path a call names: its own word (`dockerapi.absent`), never a failure to look."""


class NoJob(ExecError):
    """The pod holds no file of the job a call names (`_no_job`): the pod's own word that it has no such job, never a
    pod that could not be asked."""


POD_FAILURES = (ExecError, *DOCKER_FAILURES)   # what a pod call raises when the pod cannot be read, written or reached


def files_given(pod: Callable[[], ExecService], paths: Sequence[str], *, limit: int) -> list[bytes | None]:
    """The bytes of each workspace file of `paths` (`ExecService.read_each`), None for one the pod does not give, which
    is every one while `pod` cannot be asked."""
    try:
        return [x if isinstance(x, bytes) else None for x in pod().read_each(paths, limit=limit)]
    except POD_FAILURES:
        return [None for _ in paths]


# The confined reader's program in the pod (`_read_frames`). Each step of a path is opened from the one before it with
# O_NOFOLLOW: no link is followed and no name is resolved twice, so none can be swapped between a check and the read.
STREAM_PROGRAM = r"""
import os, stat, sys
root, cap, lo, hi, n = sys.argv[1], int(sys.argv[2]), int(sys.argv[3]), int(sys.argv[4]), int(sys.argv[5])
held = set()
for e in sys.argv[6:6 + n]:
    try:
        s = os.stat(e)
    except OSError:
        continue
    held.add((s.st_dev, s.st_ino))
def put(b):
    view = memoryview(b)
    while view:
        view = view[os.write(1, view):]
def end(code, sent=0, depth=0, lines=0, why=""):
    put(b"E%d %d %d %d %s\n" % (code, sent, depth, lines, why.replace("\n", " ").encode("utf-8", "replace")))
def past(data, k):
    i = -1
    for _ in range(k):
        i = data.index(b"\n", i + 1)
    return i + 1
def send(sent, data):
    put(b"D%d\n" % len(data))
    put(data)
    sent[0] += len(data)
def whole(fd, sent):
    while sent[0] <= cap:
        chunk = os.read(fd, min(1 << 20, cap + 1 - sent[0]))
        if not chunk:
            break
        send(sent, chunk)
    return 0
def sliced(fd, sent):
    newlines, size, tail = 0, 0, b"\n"
    while sent[0] <= cap:
        chunk = os.read(fd, 1 << 20)
        if not chunk:
            break
        line, count = newlines + 1, chunk.count(b"\n")
        if line <= hi and line + count >= lo:
            start = 0 if lo <= line else past(chunk, lo - line)
            stop = len(chunk) if hi >= line + count else past(chunk, hi - line + 1)
            piece = chunk[start:stop][:cap + 1 - sent[0]]
            if piece:
                send(sent, piece)
        newlines, size, tail = newlines + count, size + len(chunk), chunk[-1:]
    return newlines + (size > 0 and tail != b"\n")
DIRS = os.O_RDONLY | os.O_NOFOLLOW | os.O_DIRECTORY | os.O_CLOEXEC
FILE = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
def read(top, rel):
    parts = rel.split("/")
    if not rel or rel.startswith("/") or any(p in ("", ".", "..") for p in parts):
        return end(3)
    fd = top
    try:
        for depth, name in enumerate(parts):
            last = depth == len(parts) - 1
            try:
                nxt = os.open(name, FILE if last else DIRS, dir_fd=fd)
            except OSError as e:
                try:
                    st = os.stat(name, dir_fd=fd, follow_symlinks=False)
                except FileNotFoundError:
                    return end(6, 0, depth)
                except OSError:
                    return end(8, 0, depth, 0, e.strerror or "error")
                if stat.S_ISLNK(st.st_mode):
                    return end(4, 0, depth)
                if not last and not stat.S_ISDIR(st.st_mode):
                    return end(6, 0, depth)
                return end(8, 0, depth, 0, e.strerror or "error")
            if fd != top:
                os.close(fd)
            fd = nxt
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            return end(5, 0, depth)
        if (st.st_dev, st.st_ino) in held:
            return end(7, 0, depth)
        sent = [0]
        try:
            lines = sliced(fd, sent) if lo else whole(fd, sent)
        except OSError as e:
            return end(8, sent[0], depth, 0, e.strerror or "error")
        end(0, sent[0], depth, lines)
    finally:
        if fd != top:
            os.close(fd)
top = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
for rel in sys.argv[6 + n:]:
    read(top, rel)
"""
# Its frames, for each path in order: `D<n>` and n bytes, cap + 1 bytes at most in all, then the end,
# `E<code> <bytes sent> <depth> <lines> <why>` (`_ReadEnd`; `_unread` says what each code means).
READ_CHUNK = 1 << 20                           # the most bytes one data frame of `STREAM_PROGRAM` carries
_FRAME_HEAD = 512                              # the longest frame line `STREAM_PROGRAM` sends, its newline included
READ_FILE_CAP = 256 * 1024 * 1024              # the most bytes of one page `read_file` takes from the pod


class _ReadEnd(NamedTuple):
    """The end frame of one path `STREAM_PROGRAM` read: its code, the index of the component its walk stopped at, the
    file's line count when a slice of it was read and, for code 8, the file system's reason."""
    code: int
    depth: int
    lines: int
    why: str


# The program of `put_file` in the pod. It walks the path as `STREAM_PROGRAM` does, writes a temporary file in the final
# directory and renames it over the target, which stays its old file or becomes the whole new one.
WRITE_PROGRAM = r"""
import errno, os, secrets, signal, stat, sys
root, rel, make, size = sys.argv[1], sys.argv[2], sys.argv[3] == "1", int(sys.argv[4])
def refuse(code, why):
    sys.stderr.write(why + "\n")
    sys.stderr.flush()
    try:
        while os.read(0, 1 << 20):
            pass
    except OSError:
        pass
    sys.exit(code)
for sig in (signal.SIGTERM, signal.SIGHUP, signal.SIGINT):
    signal.signal(sig, lambda *_: sys.exit(1))
parts = rel.split("/")
if not rel or rel.startswith("/") or any(p in ("", ".", "..") for p in parts):
    refuse(3, "not a relative path of plain names")
dirs = os.O_RDONLY | os.O_NOFOLLOW | os.O_DIRECTORY | os.O_CLOEXEC
fd = -1
try:
    fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    for name in parts[:-1]:
        try:
            nxt = os.open(name, dirs, dir_fd=fd)
        except FileNotFoundError:
            if not make:
                raise
            try:
                os.mkdir(name, 0o777, dir_fd=fd)
            except FileExistsError:
                pass
            nxt = os.open(name, dirs, dir_fd=fd)
        os.close(fd)
        fd = nxt
except OSError as e:
    refuse(4 if e.errno in (errno.ENOENT, errno.ELOOP, errno.ENOTDIR) else 8, (e.strerror or "error") + " (a directory on the way)")
name, tmp, f, made = parts[-1], ".magi-write-" + secrets.token_hex(8), -1, False
def target():
    try:
        st = os.stat(name, dir_fd=fd, follow_symlinks=False)
    except FileNotFoundError:
        return
    if not stat.S_ISREG(st.st_mode):
        refuse(5, "is not a regular file")
try:
    target()
    f = os.open(tmp, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600, dir_fd=fd)
    made = True
    got = 0
    while got <= size:
        chunk = os.read(0, min(1 << 20, size + 1 - got))
        if not chunk:
            break
        view = memoryview(chunk)
        while view:
            view = view[os.write(f, view):]
        got += len(chunk)
    if got > size:
        refuse(6, "stdin carries more than the %d bytes announced" % size)
    if got < size:
        refuse(7, "stdin ended after %d of the %d bytes announced" % (got, size))
    os.fchmod(f, 0o644)
    os.fsync(f)
    os.close(f)
    f = -1
    target()
    os.rename(tmp, name, src_dir_fd=fd, dst_dir_fd=fd)
    made = False
except OSError as e:
    refuse(8, e.strerror or "error")
finally:
    if f >= 0:
        os.close(f)
    if made:
        try:
            os.unlink(tmp, dir_fd=fd)
        except OSError:
            pass
"""
# Its exit codes that are refusals; 7 (stdin cut short) and 8 (the file system) are failures. It reads stdin to the end
# before it refuses, so the sender of a large body is never left blocked.
WRITE_REFUSALS = {3: "not a relative path of plain names", 4: "a directory on its way cannot be opened or made without "
                  "following a link: a link, a missing name or a file that is no directory", 5: "is not a regular file",
                  6: "carries more bytes than announced"}
WRITE_CAP = 256 * 1024 * 1024                  # the most bytes `put_file` writes in one file


class ExecRefused(ExecError):
    """A policy refusal (ownership, workspace confinement, malformed id), not a failure of the pod."""


class Withheld(ExecRefused):
    """The confined reader: the file is the file of a path the caller withholds (its `exclude`, by device and inode),
    and nothing of it was read."""


class Linked(ExecRefused):
    """The confined reader: a symbolic link stands at the file or on its way, at pod path `at`; nothing was read."""

    def __init__(self, message: str, at: str) -> None:
        super().__init__(message)
        self.at = at


class NotRegular(ExecRefused):
    """The confined reader: the path names a directory, a FIFO, a device or any other file that is no regular file."""


class OverCap(ExecRefused):
    """The confined reader: the file holds more than the cap its caller gave; `seen` bytes had arrived when the read
    stopped (cap + 1 at most)."""

    def __init__(self, message: str, seen: int) -> None:
        super().__init__(message)
        self.seen = seen


class NoFile(ExecError):
    """The confined reader: nothing is at the path, the walk stopping at pod path `at` (a missing name, or a file that
    is no directory on its way)."""

    def __init__(self, message: str, at: str) -> None:
        super().__init__(message)
        self.at = at


class PartialLine(ExecError):
    """`session_line`: the pane may show only part of the line at the cursor, the rest on a row the read cannot join to
    it (tmux joins only the rows it marks as wrapped, and zsh marks none of the rows it wraps)."""


class CallStopped(Exception):
    """A tool call stopped before its next pod call or ledger write: its task was cancelled or its session ended
    (`stop_point`). Not an ExecError, so nothing that handles a pod failure catches it."""


def stop_point() -> None:
    """Raise CallStopped when the tool call the running thread serves has been stopped (`callstop.CALL_STOPPED`)."""
    stopped = CALL_STOPPED.get()
    if stopped is not None and stopped():
        raise CallStopped("stopped: this call was cancelled or its worker session ended; nothing more of it runs")


@dataclass
class ExecResult:
    job_id: str
    status: str                      # done | running
    exit_code: int | None
    stdout: str
    stderr: str
    duration_s: float
    truncated: bool = False
    # the result's line about the job ("": none): that the harness holds no start for it (`START_SKEW_NS`; said at the
    # first wait of the first such job a service started), then the `on_job_end` callback's line about the ended job
    note: str = ""
    age_s: float | None = None       # a running job's seconds since it started (`job_clock`)
    idle_s: float | None = None      # a running job's seconds since its output last grew
    matched: str | None = None       # the first line of the job's output that matched the wait's `until` (`job_wait`)

    def text(self) -> str:
        s = self.stdout
        if self.stderr.strip():
            s += ("\n" if s and not s.endswith("\n") else "") + "[stderr]\n" + self.stderr
        return s


class FileSlice(str):
    """A file's text slice. `total_lines` is the file's real line count, not the end of the slice: the pager
    names it so a worker can tell a complete file from a truncated one."""

    total_lines: int

    def __new__(cls, text: str, total_lines: int) -> Self:
        self = super().__new__(cls, text)
        self.total_lines = total_lines
        return self


@dataclass(frozen=True)
class Clip:
    """Head-and-tail truncation of an output over `budget` units: its first `head` units and its last `tail`, with a
    marker between them saying how many were left out (`join`)."""
    budget: int
    head: int

    @property
    def tail(self) -> int:
        return self.budget - self.head

    def join(self, first: str, last: str, total: int, unit: str, hint: str) -> str:
        """`first` and `last`, the ends kept of an output of `total` units, with the marker between them: how many
        were left out, and `hint`, how to get at them."""
        return f"{first}\n…[{total - self.budget} of {total} {unit} omitted — {hint}]…\n{last}"

    def text(self, text: str, hint: str) -> str:
        """`text` held to the budget in characters; whole when it fits."""
        if self.budget <= 0 or len(text) <= self.budget:
            return text
        return self.join(text[:self.head], text[len(text) - self.tail:], len(text), "chars", hint)


CAPTURE = Clip(MAX_CAPTURE, MAX_CAPTURE // 2)    # a job's output stream past MAX_CAPTURE: its first and last halves


@dataclass
class Record:
    ts: float
    worker_id: str
    tool: str
    summary: str
    path: str
    exit_code: int | None
    duration_ms: int
    extra: dict = field(default_factory=dict)


_ENV_CACHE: dict[str, tuple[float, str]] = {}          # container id -> (probed at, export prelude)
_SHOWN: dict[str, dict[str, str]] = {}                 # container id -> what `browsers.home_files` its home holds
# opens the script of every start: the nameservers the pod has now, into the file its tools read them from (`home_files`),
# whole at once. The loopback where there is none, as the C library has it: given an empty file they ask public ones
RESOLVERS_SH = ("{ cat /etc/resolv.conf 2> /dev/null | awk '/^nameserver[ \\t]/ && NF > 1 {print $2; n = 1} "
                f"END {{if (!n) print \"127.0.0.1\"}}' > {browsers.RESOLVERS_FILE}.$$ && "
                f"mv -f {browsers.RESOLVERS_FILE}.$$ {browsers.RESOLVERS_FILE}; }} || exit 1\n")
# `show_browser`: argv are paths under the home and the text of each. A reader sees the old file or the whole new one
HOME_FILES_SH = (RESOLVERS_SH + 'while [ $# -gt 0 ]; do f=${HOME:?}/$1; mkdir -p "${f%/*}" && printf %s "$2" > "$f.$$" && '
                 'mv -f "$f.$$" "$f" || exit 1; shift 2; done')
ENV_SKIP = {"_", "SHLVL", "PWD", "OLDPWD", "TERM", "COLUMNS", "LINES", "LS_COLORS", "PS1", "PROMPT", "RPROMPT",
            "ZSH_EXECUTION_STRING", "TTY", "ZSH_EVAL_CONTEXT"}
_ENV_SENTINEL = "__MAGI_ENV__"
TMUX_MIN = (3, 0)      # session_open/session_send: `send-keys -H` (each byte a hex key) is tmux 3.0's
# `tmux -V`: a release (`tmux 3.2a`), a development build (`tmux next-3.4`) or a build from git (`tmux master`)
_TMUX_VERSION = re.compile(r"tmux (?:master|next-\d+\.\d+[a-z]?|(\d+)\.(\d+)[a-z]?)")


def tmux_refusal(output: str) -> str | None:
    """Why a pod whose `tmux -V` printed `output` cannot hold a worker session, or None when its tmux is `TMUX_MIN` or
    newer (a `next-` or `master` build counts as newer). Output that names no tmux version is refused."""
    shown = output.strip()
    m = _TMUX_VERSION.fullmatch(shown)
    if m is not None and (m.group(1) is None or (int(m.group(1)), int(m.group(2))) >= TMUX_MIN):
        return None
    what = "an older tmux" if m is not None else "no tmux version"
    return (f"sessions need tmux {TMUX_MIN[0]}.{TMUX_MIN[1]} or newer (send-keys -H): the pod's `tmux -V` printed "
            f"{shown[-200:]!r}, {what}")



def env_prelude_from(output: str) -> str:
    """`export` lines from a NUL-separated `env -0` dump that follows the sentinel (shell start-up noise before it
    is ignored)."""
    if _ENV_SENTINEL in output:
        output = output.split(_ENV_SENTINEL, 1)[1]
    lines = []
    for item in output.split("\0"):
        k, sep, v = item.partition("=")
        if sep and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", k) and k not in ENV_SKIP:
            lines.append(f"export {k}={shlex.quote(v)}")
    return "\n".join(lines) + ("\n" if lines else "")


# behind a gateway: what names the pod's system bundle, which holds the gateway's CA, to the clients that read one of their own
_TRUST = " ".join(f"{name}=/etc/ssl/certs/ca-certificates.crt" for name in ("REQUESTS_CA_BUNDLE", "SSL_CERT_FILE", "NODE_EXTRA_CA_CERTS"))
_GW_SENTINEL = "__MAGI_GW__"
# The pod's interface addresses (iproute2; `hostname -I` without it), then its default gateways.
SELF_PROBE = (f"ip -o addr show 2>/dev/null || hostname -I 2>/dev/null; echo {_GW_SENTINEL}; "
              "ip route show default 2>/dev/null; ip -6 route show default 2>/dev/null")
_INET = re.compile(r"\binet6?\s+([0-9A-Fa-f:.]+)")       # the local address; a `peer` address after it is the far end
_VIA = re.compile(r"\bvia\s+(?:inet6?\s+)?([0-9A-Fa-f:.]+)")
# A name `getent` may look up: DNS-ish characters, never an option.
_LOOKUP_NAME = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,252}")
# `getent ahosts` for every name given as an argument, 256 at once, each bounded by `timeout` when the pod has it;
# every output line is prefixed with its name, and a name whose lookup was cut short ends with the line `<name> cut`.
RESOLVE_SCRIPT = ('t=; command -v timeout >/dev/null 2>&1 && t="timeout 5"; n=0; for h in "$@"; do ('
                  'o=$($t getent ahosts "$h"); s=$?; printf "%s\\n" "$o" | while IFS= read -r l; do printf "%s %s\\n" "$h" "$l"; '
                  'done; case $s in 124|137|143) printf "%s cut\\n" "$h";; esac) & n=$((n + 1)); [ $((n % 256)) -ne 0 ] || wait; done; wait')


def parse_self_addresses(output: str) -> set[str]:
    """The pod's own addresses from `SELF_PROBE` output: unicast (`magi.addresses.unicast`: no loopback, link-local,
    unspecified, multicast or reserved address), and never one of its default gateways."""
    addrs, _, routes = output.partition(_GW_SENTINEL)
    found = _INET.findall(addrs) if "inet" in addrs else addrs.split()
    out: set[str] = set()
    for raw in found:
        if (a := address(raw)) is not None and unicast(a):
            out.add(str(a))
    gateways: set[str] = set()
    for raw in _VIA.findall(routes):
        if (a := address(raw)) is not None:
            gateways.add(str(a))
    return out - gateways


ROUTES_PROBE = "ip route show 2>/dev/null; ip -6 route show 2>/dev/null"
_NO_ROUTE = frozenset({"unreachable", "blackhole", "prohibit", "throw"})


class Route(NamedTuple):
    """One route of the pod: the network it leads to and the link it leaves by."""
    net: ipaddress.IPv4Network | ipaddress.IPv6Network
    dev: str


def parse_routes(output: str) -> list[Route]:
    """The routes `ROUTES_PROBE` printed, the default ones and those that lead nowhere left out."""
    lines = [line.split() for line in output.splitlines()]
    return [Route(net, w[w.index("dev") + 1]) for w in lines if "dev" in w[:-1] and w[0] not in _NO_ROUTE
            and (net := network(w[0])) is not None]


def parse_resolved(output: str, names: list[str]) -> dict[str, tuple[set[str], str]]:
    """{name: (addresses, canonical name)} from `RESOLVE_SCRIPT` output; the canonical name is "" when it is the name
    itself, and a name that did not resolve maps to (set(), ""). A name whose lookup was cut short is left out."""
    res: dict[str, tuple[set[str], str]] = {n: (set(), "") for n in names}
    for line in output.splitlines():
        parts = line.split()
        if len(parts) < 2 or parts[0] not in res:
            continue
        if parts[1] == "cut":
            del res[parts[0]]
            continue
        if (addr := address_key(parts[1])) is None:
            continue
        ips, canon = res[parts[0]]
        ips.add(addr)
        if not canon and len(parts) >= 4:                    # getent prints the canonical name on the first line
            res[parts[0]] = (ips, hostname(parts[3]))
    return {n: (ips, "" if c == hostname(n) else c) for n, (ips, c) in res.items()}


def _wrap_marks(joined: list[str], rows: list[str]) -> list[bool]:
    """Whether tmux marks each of `rows` as wrapped onto the next, read off `joined`, the same rows captured joined. A
    row with no cell written carries no mark. ExecError when `joined` is no such split of `rows`."""
    text, pos, marks = "".join(j + "\n" for j in joined), 0, []
    for k, row in enumerate(rows):
        if not text.startswith(row, pos):
            raise ExecError("session_line: unreadable capture")
        pos += len(row)
        empty = next((j for j, r in enumerate(rows[k + 1:]) if r), len(rows) - k - 1)
        end = pos
        while end < len(text) and text[end] == "\n":
            end += 1
        marked = k + 1 < len(rows) and end - pos == empty
        if not marked:
            if end - pos != empty + 1:
                raise ExecError("session_line: unreadable capture")
            pos += 1
        marks.append(marked)
    if pos != len(text):
        raise ExecError("session_line: unreadable capture")
    return marks


def _fills(row: str, width: int) -> bool:
    """Whether `row` may reach the pane's last column: its width counting every character outside ASCII two columns,
    the most tmux gives one."""
    return len(row) + sum(not ch.isascii() for ch in row) >= width


def _cursor_line(out: str, history: int) -> str:
    """The line at the cursor in a `session_line` snapshot `out`: the pane height asked for; the cursor row, width,
    height and history size; the rows from `history` above the pane, joined at tmux's marks; then each on its own."""
    lines = out.split("\n")
    try:
        height = int(lines[0])
        y, width, h, hist = (int(v) for v in lines[1].split())
    except (IndexError, ValueError):
        raise ExecError("session_line: unreadable capture") from None
    if h != height:
        raise ExecError("session_line: the pane changed between captures")
    n = history + height
    if len(lines) < n + 4 or lines[-1]:
        raise ExecError("session_line: unreadable capture")
    # a row asked for above the oldest history row repeats the oldest: only the rows there are count
    kept = min(hist, history)
    rows = lines[-1 - n:-1][history - kept:]
    marks = _wrap_marks(lines[2:-1 - n], rows)
    first = last = kept + y
    if not 0 <= first < len(rows):
        raise ExecError("session_line: unreadable capture")
    while first and marks[first - 1]:
        first -= 1
    while marks[last]:
        last += 1
    # a shell may wrap a row without the mark (zsh never sets it): a row reaching the last column may run on
    top, end = first, last
    while top and _fills(rows[top - 1], width):
        top -= 1
    while end + 1 < len(rows) and _fills(rows[end], width):
        end += 1
    if any(r.strip(" ") for r in rows[top:first]):
        raise PartialLine("session_line: a row above the line at the cursor reaches the pane's last column with no wrap "
                          "mark, so the line may begin there")
    if top == 0 and hist > kept:
        raise PartialLine("session_line: the rows the line at the cursor may begin on run above the history rows read")
    if end + 1 == len(rows) and _fills(rows[end], width):
        raise PartialLine("session_line: the line at the cursor reaches the end of the pane's last row, so it may go on "
                          "below it")
    return "".join(rows[first:end + 1]).rstrip()


class ExecService:
    def __init__(self, container_name: str, *, client: docker.DockerClient | None = None,
                 workspace: str = "/workspace", soft_limit: float = 45.0, poll: float = 0.5,
                 on_record: Callable[[Record], None] | None = None, redact_secrets: bool = False,
                 started_of: Callable[[str], int | None] | None = None,
                 scan: Callable[[], ScanPolicy] | None = None, gateway: Path | None = None, enforce: str = ""):
        self._docker = EnvClient(client)
        self.container_name = container_name
        self.workspace = workspace.rstrip("/") or "/"
        self.soft_limit = soft_limit
        self.poll = poll
        self.on_record = on_record
        # the pod path of a job (`JOBS_DIR/<id>`) → the instant the index holds for its start (`extra["started"]` of
        # its job_start record, nanoseconds), None when it holds none
        self.started_of = started_of
        self.scan = scan                              # the scan policy in force: the browser's name and the headers (`show_browser`)
        self.gateway = gateway                        # the engagement directory of a pod behind a gateway (`exec/gateway.py`)
        self.enforce = enforce                        # the slug where `pod.gateway` is `enforce`, else "": no command runs in a pod not behind it
        self._behind_until = 0.0                      # the monotonic time up to which the pod's last inspect holds (`require_behind`)
        self.redact_secrets = redact_secrets         # secret-gated engagement: record summaries carry no credential values
        self._c: Any = None                           # the container, looked up by name on first use
        self._tmux_ok: set[str | None] = set()       # ids of the containers whose tmux `_require_tmux` passed
        # (job id, exit code) of a job `job_wait` saw ended → the line its result carries ("": none)
        self.on_job_end: Callable[[str, int | None], str] | None = None
        self._bound: set[str] = set()                 # jobs whose evidence writes this service recorded (once per job)
        # job_start: the line a job's first wait carries when the harness holds no start for it, kept only for the first
        # such job of this service (`_unclocked_said`): it is said once
        self._start_notes: dict[str, str] = {}
        self._unclocked_said = False

    @property
    def client(self) -> docker.DockerClient:
        """The pod's Docker client: the one given, else made on first use (`EnvClient`)."""
        return self._docker()

    def close(self) -> None:
        """Close the Docker client this service made (a given one is its giver's)."""
        self._docker.close()

    @property
    def container(self):
        if self._c is None:
            self._c = by_name(self.client, self.container_name)
        return self._c

    def inspected(self) -> dict[str, Any]:
        """The inspect of the pod's container as it is now. ExecError as any pod call."""
        return self._on_container(lambda _c: by_name(self.client, self.container_name).attrs)

    def require_behind(self) -> None:
        """ExecRefused where the gateway is to enforce and an inspect at most `BEHIND_S` old does not show it as the
        pod's only way out. Asked before a job's command or a session's line is handed to the pod."""
        if not self.enforce or time.monotonic() < self._behind_until:
            return
        if not GW.behind(self.inspected(), self.enforce):
            raise ExecRefused("the pod is not behind its gateway: `magi pod up`")
        self._behind_until = time.monotonic() + BEHIND_S

    def created_ns(self) -> int | None:
        """The instant the pod's container was created, in nanoseconds since the epoch, by its inspect and never by the
        pod's word; a stop and start keeps it. None when it cannot be read."""
        try:
            text = by_name(self.client, self.container_name).attrs["Created"]
        except (DockerException, OSError, KeyError, TypeError):
            return None
        m = _CREATED.fullmatch(text) if isinstance(text, str) else None
        if m is None:
            return None
        try:
            day = datetime.datetime.fromisoformat(m.group(1)).replace(tzinfo=datetime.UTC)
        except ValueError:
            return None
        return int(day.timestamp()) * 10**9 + int((m.group(2) or "").ljust(9, "0"))

    def _on_container[T](self, fn: Callable[[Any], T]) -> T:
        """`fn(container)`, unless the tool call was stopped (`stop_point`). An error of the Docker API reaches the
        caller as ExecError, a transport failure as it is (`POD_FAILURES` holds both)."""
        stop_point()
        try:
            return fn(self.container)
        except NotFound:
            self._c = None                                   # looked up afresh by the next call
            raise ExecError(f"pod container {self.container_name} not found — `magi pod up` first") from None
        except APIError as e:
            raise ExecError(f"pod container {self.container_name}: {e.explanation or e}") from None
        except MalformedReply as e:
            raise ExecError(f"pod container {self.container_name}: malformed reply from Docker: {e}") from None

    # ---------------------------------------------------------------- low level

    def _raw(self, cmd: list[str] | str, *, stdin: bytes | None = None, user: str | None = None) -> tuple[int, str, str]:
        """Immediate exec (used for the short wrapper commands). Not for long-running work."""
        if stdin is not None:
            def with_stdin(c) -> tuple[int, bytes]:
                with c.exec_attach(cmd, user=user or "") as ex:
                    out = ex.communicate(stdin)
                code = ex.exit_code()
                if code is None:                          # the stream ended, so the exec must have
                    raise MalformedReply("an exec inspect holds no ExitCode after its output ended")
                return code, out
            code, out = self._on_container(with_stdin)
            # multiplexed stream: strip 8-byte headers
            stdout, stderr = _demux(out)
            return code, stdout.decode(errors="replace"), stderr.decode(errors="replace")
        res = self._on_container(lambda c: c.exec_run(cmd, demux=True, user=user or ""))
        if res.exit_code is None:
            raise ExecError(f"no exit code from exec {cmd!r}")
        o, e = cast(tuple[bytes | None, bytes | None], res.output)    # demux=True: (stdout, stderr)
        return res.exit_code, (o or b"").decode(errors="replace"), (e or b"").decode(errors="replace")

    def sh(self, script: str, *, args: Iterable[str] = (), stdin: bytes | None = None) -> tuple[int, str, str]:
        """(exit code, stdout, stderr) of shell script `script` run at once in the pod — `args` its positionals,
        reaching it as arguments, never as shell text; `stdin` fed to it. For short commands, not long-running work."""
        args = list(args)
        return self._raw(["sh", "-c", script, *(["sh", *args] if args else [])], stdin=stdin)

    @contextlib.contextmanager
    def pod_lock(self, name: str, *, wait: float = LOCK_WAIT_S) -> Iterator[None]:
        """Hold the pod-side lock `name` for the block. An exec holds it while its stdin stays open, so a holder whose
        process dies drops it. ExecError when it is not had within `wait` seconds. Not re-entrant."""
        path = shlex.quote(LOCK_FILE.format(name=_safe(name)))
        cmd = ["sh", "-c", f"exec flock -w {wait:g} {path} sh -c 'echo locked; exec cat >/dev/null'"]
        held = self._on_container(lambda c: c.exec_attach(cmd, timeout=wait + 30))
        raw = held.raw
        try:
            got = b""
            while b"locked" not in got:
                try:
                    chunk = raw.recv(4096)
                except OSError as e:
                    raise ExecError(f"pod lock {name}: {e}") from None
                if not chunk:
                    out, err = _demux(got)
                    why = (err or out).decode(errors="replace").strip()[-200:] or "the holder exited"
                    raise ExecError(f"pod lock {name}: not acquired within {wait:g}s ({why})")
                got += chunk
            yield
        finally:
            try:
                raw.settimeout(10)
                raw.shutdown(socket.SHUT_WR)             # the holder's stdin ends: it exits and the lock is released
                while raw.recv(4096):                    # once it has
                    pass
            except OSError:
                pass
            held.close()

    def shell_env_prelude(self) -> str:
        """The container's interactive-shell environment as `export` lines: Exegol builds its PATH in .zshrc, so a bare
        `sh -c` sees a fraction of the tools. Kept an hour per container; a probe the pod could not be asked is not."""
        try:
            key = str(self._on_container(lambda c: c.id))
        except ExecError:
            return ""
        hit = _ENV_CACHE.get(key)
        if hit and time.time() - hit[0] < 3600:
            return hit[1]
        try:
            code, out, _err = self._raw(["zsh", "-ic", f"printf '\\0{_ENV_SENTINEL}\\0'; env -0"])
        except POD_FAILURES as e:
            log.warning("pod %s: its shell environment could not be read (%s: %s): this job runs without it, the next "
                        "one asks again", self.container_name, type(e).__name__, e)
            return ""
        prelude = env_prelude_from(out) if code == 0 else ""
        _ENV_CACHE[key] = (time.time(), prelude)
        return prelude

    def show_browser(self) -> str:
        """The shell assignment of `UA` to the browser's name in force, once the files of the pod's home hold it and the
        headers; "" for a service given none. ExecError when they cannot be written: nothing is sent without them."""
        if self.scan is None:
            return ""
        scan, key = self.scan(), str(self._on_container(lambda c: c.id))
        files = browsers.home_files(name := scan.user_agent or "", scan.headers)
        if _SHOWN.get(key) != files:
            code, _out, err = self.sh(HOME_FILES_SH, args=[x for file in files.items() for x in file])
            if code != 0:
                raise ExecError("the browser's name and headers (roe.scan.user_agent, roe.scan.headers) could not be written in the "
                                f"pod's home: {err.strip()[-200:] or _exit_status(code)}")
            _SHOWN[key] = files
        return f"UA={shlex.quote(name)}"

    def _environment(self) -> str:
        """The shell assignments a job and a session start under: `show_browser`'s and, behind a gateway, `_TRUST`."""
        return " ".join(filter(None, (self.show_browser(), _TRUST if self.gateway else "")))

    def _gateway_says(self, key: str) -> list[Any]:
        """List `key` of the state of the pod's gateway; empty for a pod behind none and a gateway that is down."""
        said = GW.state(self.gateway) if self.gateway else None
        return (said or {}).get(key) or []

    def own_addresses(self) -> set[str]:
        """The pod's own interface addresses, its default gateways excluded, and those of the gateway it stands behind,
        which the network knows it by. A pod that cannot be asked raises (`POD_FAILURES`)."""
        _code, out, _err = self.sh(SELF_PROBE)
        return parse_self_addresses(out) | {str(a) for x in self._gateway_says("addresses")
                                            if (a := address(x)) is not None and unicast(a)}

    def self_addresses(self) -> set[str]:
        """`own_addresses`; empty when the pod cannot be asked (`POD_FAILURES`), which is logged with its cause."""
        try:
            return self.own_addresses()
        except POD_FAILURES as e:
            log.warning("pod %s: its own addresses could not be read (%s: %s): none of them is an implicit destination",
                        self.container_name, type(e).__name__, e)
            return set()

    def routes(self) -> list[Route] | None:
        """The pod's routes but its default ones and those of the gateway it stands behind, whose links are named apart
        from the pod's; None when the pod cannot be asked, which is logged with its cause."""
        try:
            _code, out, _err = self.sh(ROUTES_PROBE)
        except POD_FAILURES as e:
            log.warning("pod %s: its routes could not be read (%s: %s): nothing is taken into the scope by them",
                        self.container_name, type(e).__name__, e)
            return None
        return parse_routes(out) + [Route(net, f"the gateway's {dev}") for text, dev in self._gateway_says("routes")
                                    if (net := network(text)) is not None]

    def resolve_many(self, names: list[str]) -> dict[str, tuple[set[str], str]]:
        """`lookup` that logs a failure and does not raise: a name the answer lacks was not read. One that is not
        DNS-shaped maps to (set(), ""), as a name that resolves to nothing does."""
        answer: dict[str, tuple[set[str], str]] = {n: (set(), "") for n in names if not _LOOKUP_NAME.fullmatch(n)}
        try:
            return answer | self.lookup(names)
        except POD_FAILURES as e:
            log.warning("pod %s: the lookup of %d name(s) could not be read (%s: %s): none of them is resolved",
                        self.container_name, len(set(names) - answer.keys()), type(e).__name__, e)
            return answer

    def lookup(self, names: list[str]) -> dict[str, tuple[set[str], str]]:
        """{name: (addresses, canonical name)} as the pod's resolver sees them, (set(), "") for one that does not
        resolve. One that is not DNS-shaped or was cut short is left out. A lookup that cannot run raises."""
        valid = sorted({n for n in names if _LOOKUP_NAME.fullmatch(n)})
        if not valid:
            return {}
        code, out, err = self.sh(RESOLVE_SCRIPT, args=valid)
        if code != 0:
            raise ExecError(f"name lookup exited {code}: {err.strip()[-200:]}")
        return parse_resolved(out, valid)

    def _record(self, tool: str, summary: str, path: str, exit_code: int | None, t0: float, worker_id: str, **extra) -> None:
        """One call for `on_record`, a `job_start` with the whole command the job runs. On a secret-gated engagement
        neither the summary nor the command carries a credential value."""
        if self.on_record:
            if self.redact_secrets:
                summary = redact_command(summary)
            if tool == "job_start":
                extra["command"] = summary
            self.on_record(Record(time.time(), worker_id, tool, summary[:SUMMARY_MAX], path, exit_code,
                                  int((time.time() - t0) * 1000), extra))

    # ---------------------------------------------------------------- jobs

    def job_start(self, cmd: str, *, cwd: str | None = None, worker_id: str = "operator", label: str = "") -> str:
        """Start `cmd` as a detached job in `cwd` (default: the workspace) owned by `worker_id`; its job id. ExecRefused
        for a command over `MAX_JOB_COMMAND` bytes and in a pod not behind its gateway, before the pod sees anything."""
        if len(cmd.encode()) > MAX_JOB_COMMAND:
            raise ExecRefused("command too long for a job: write it to a file and run that")
        self.require_behind()
        cwd = self._confine(cwd or self.workspace)
        jid = time.strftime("%Y%m%d-%H%M%S") + "-" + secrets.token_hex(3)
        own = f"export {env}\n" if (env := self._environment()) else ""
        b64 = base64.b64encode((self.shell_env_prelude() + own + cmd).encode()).decode()   # the job sees the tool PATH
        # <id>.sh is never run or read by the harness, so rewriting it changes nothing. The pod's clock is read once it is
        # written and before anything of the job runs: that instant is the job's start (`_start_instant`).
        script = (
            f"{RESOLVERS_SH}mkdir -p {JOBS_DIR} || exit 1\n"
            f"MAGI_JOB=$(echo {b64} | base64 -d) || exit 1\n"
            f"printf '%s' \"$MAGI_JOB\" > {JOBS_DIR}/{jid}.sh || exit 1\n"
            "printf 'started %s\\n' \"$(date +%s.%N)\"\n"
            f"printf '%s\\n' {shlex.quote(' '.join((label or cmd).split())[:120])} > {JOBS_DIR}/{jid}.label\n"
            f"printf '%s\\n' {shlex.quote(worker_id)} > {JOBS_DIR}/{jid}.owner\n"
            f"cd {shlex.quote(cwd)} || exit 1\n"
            "export MAGI_JOB\n"
            # under setsid the job's shell leads the session and the process group its pid file names
            f"setsid sh -c 'echo $$ > {JOBS_DIR}/{jid}.pid; job=$MAGI_JOB; unset MAGI_JOB; "
            "if command -v bash >/dev/null 2>&1; then bash -c -- \"$job\"; else sh -c -- \"$job\"; fi; "
            f"echo $? > {JOBS_DIR}/{jid}.exit' "
            f"> {JOBS_DIR}/{jid}.out 2> {JOBS_DIR}/{jid}.err < /dev/null &\n"
            f"for i in 1 2 3 4 5 6 7 8 9 10; do test -s {JOBS_DIR}/{jid}.pid && break; sleep 0.1; done\n"
            f"test -s {JOBS_DIR}/{jid}.pid"
        )
        before = time.time_ns()
        code, out, err = self.sh(script)
        after = time.time_ns()
        if code != 0:
            raise ExecError(f"could not start job: {err.strip()[-300:] or _exit_status(code)}")
        started, why = _start_instant(out, before, after)
        if started is None and not self._unclocked_said:
            self._unclocked_said = True
            self._start_notes[jid] = _UNCLOCKED.format(why=why, jid=jid)
        self._record("job_start", cmd, f"{JOBS_DIR}/{jid}", None, time.time(), worker_id,
                     **({} if started is None else {"started": started}), **({} if cwd == self.workspace else {"cwd": cwd}))
        return jid

    def job_status(self, jid: str) -> tuple[str, int | None]:
        _jid(jid)
        _code, out, _ = self.sh(_status_sh(jid))
        return _job_status(out, jid)

    def _job_state(self, jid: str, until: str | None, scanned: list[int],
                   deadline: float) -> tuple[str, int | None, str | None]:
        """(job `jid`'s status and exit code; the first line of its output that matches `until`, else None), in one pod
        call. `scanned`: where the next look starts in stdout and in stderr, moved on here."""
        bound = None if until is None else _probe_bound(deadline)
        if until is None or bound is None:
            return *self.job_status(jid), None
        _jid(jid)
        code, out, err = self.sh(_job_scan(jid), args=[f"{bound:.3f}", until, *map(str, scanned)])
        word, sizes, found = (out.split("\n", 2) + ["", ""])[:3]
        if code == 124 and bound < MATCH_TIMEOUT_S:              # the wait ran out while the look searched
            status, exit_code = _job_status(word, jid) if "\n" in out else self.job_status(jid)
            return status, exit_code, None
        if code != 0:
            raise _match_failure(code, err, until, "job_wait")
        if len(sizes.split()) == 2 and all(n.isdigit() for n in sizes.split()):
            scanned[:] = [int(n) for n in sizes.split()]
        return *_job_status(word, jid), found.removeprefix("matched\n") if found.startswith("matched\n") else None

    def _capture(self, jid: str) -> tuple[str, str, bool]:
        """A job's stdout and stderr as `CAPTURE` holds them (the ends of a stream past its budget, cut on the pod),
        and whether either was cut."""
        _jid(jid)
        truncated = False
        parts = []
        cut = f"__MAGI_CUT_{secrets.token_hex(8)}__"   # per call: job output cannot spoof the cut
        for ext in ("out", "err"):
            path = f"{JOBS_DIR}/{jid}.{ext}"
            _code, out, _ = self.sh(f"f={path}; n=$(wc -c < $f 2>/dev/null || echo 0); echo $n; "
                                    f"if [ $n -gt {CAPTURE.budget} ]; then head -c {CAPTURE.head} $f; echo {cut}; "
                                    f"tail -c {CAPTURE.tail} $f; else cat $f; fi")
            n, _, body = out.partition("\n")
            if n.strip().isdigit() and int(n) > CAPTURE.budget:
                truncated = True
                first, _, last = body.partition(cut + "\n")
                body = CAPTURE.join(first, last, int(n), "bytes", f"the full output is in {path}")
            parts.append(body)
        return parts[0], parts[1], truncated

    def _evidence_root(self) -> str:
        """The shell words that set `$b` to the workspace's own `evidence/` directory by its real path, and fail when
        there is none or it is a symbolic link."""
        return f'w=$(realpath -- {shlex.quote(self.workspace)}) && b="$w/evidence" && [ -d "$b" ] && [ ! -L "$b" ]'

    def _ended(self, jid: str) -> tuple[str | None, list[tuple[str, str]]]:
        """What ended job `jid` left: `<sha256 of .out> <sha256 of .err>` (`-` for one not read, None for neither), and
        (path, sha256) of each evidence file modified since its start, none when the index holds no start for it."""
        _jid(jid)
        # the start as the index holds it, never the date of a file, which the job could set
        started = self.started_of(f"{JOBS_DIR}/{jid}") if self.started_of is not None else None
        script = f"cd {JOBS_DIR} && sha256sum {jid}.out {jid}.err 2>/dev/null"
        if started is not None:
            script += (
                f"; {self._evidence_root()}"
                f" && find \"$b\" -type f -newermt {find_time(started - EVIDENCE_TICK_NS)} 2>/dev/null | "
                f"head -n {EVIDENCE_WRITES} | while IFS= read -r f; do sha256sum -- \"$f\"; done 2>/dev/null")
        _code, out, _ = self.sh(script)
        lines = re.findall(r"^([0-9a-f]{64}) [ *](.+)$", out, re.MULTILINE)
        shas = {name: sha for sha, name in lines if not name.startswith("/")}
        parts = [shas.get(f"{jid}.{ext}", "-") for ext in ("out", "err")]
        return (None if parts == ["-", "-"] else " ".join(parts)), [(name, sha) for sha, name in lines if name.startswith("/")]

    def evidence_files(self) -> list[str]:
        """The regular files under the workspace's own `evidence/` directory by canonical path, at most
        `EVIDENCE_LISTED` of them: no symbolic link, and nothing under one."""
        _code, out, _ = self.sh(f"{self._evidence_root()} && find \"$b\" -type f 2>/dev/null | head -n {EVIDENCE_LISTED}")
        return [line for line in out.splitlines() if line.startswith("/")]

    def evidence_bytes(self, path: str, *, max_bytes: int, exclude: Iterable[str] = ()) -> bytes | None:
        """The bytes of evidence file `path` where it may leave the pod, else None: a regular file below `evidence/`, no
        link on its way, no provided credential, not the file of one of `exclude`, `max_bytes` at most."""
        rel = posixpath.relpath(self._at(path), self.workspace)
        if not rel.startswith("evidence/") or rel.startswith(PROVIDED_EVIDENCE_DIR + "/"):
            return None
        try:
            return self.read_bytes(path, limit=max_bytes, exclude=exclude)
        except ExecError:
            return None

    def evidence_holds(self, path: str) -> bool:
        """Whether `path` is a non-empty regular file of the pod's evidence directory, no link on its way and no
        provided credential. False too for a read that failed."""
        rel = posixpath.relpath(self._at(path), self.workspace)
        if not rel.startswith("evidence/") or rel.startswith(PROVIDED_EVIDENCE_DIR + "/"):
            return False
        try:
            return bool(self.read_bytes(path, limit=0))
        except OverCap:
            return True                      # a byte past the cap of none: the file holds something
        except ExecError:
            return False

    def job_wait(self, jid: str, max_seconds: float | None = None, *, worker_id: str = "operator",
                 until: str | None = None) -> ExecResult:
        """Job `jid` once it has ended or `max_seconds` (default: the soft limit) have passed. `until`: a `grep -E`
        pattern that also ends the wait once a line the job printed matches it (the result's `matched`)."""
        t0 = time.time()
        limit = self.soft_limit if max_seconds is None else max_seconds
        deadline, scanned = time.monotonic() + limit, [0, 0]
        status, code, matched = self._job_state(jid, until, scanned, deadline)
        while status == "running" and matched is None and time.monotonic() < deadline:
            time.sleep(self.poll)
            status, code, matched = self._job_state(jid, until, scanned, deadline)
        out, err, trunc = self._capture(jid)
        # a recorded wait that sees the job ended records its output as read then: what a proof citing it is held to
        first = status == "done" and self.on_record is not None and jid not in self._bound
        digest, wrote = self._ended(jid) if status == "done" and self.on_record is not None else (None, [])
        res = ExecResult(jid, status, code, out, err, time.time() - t0, trunc, matched=matched)
        if status == "running" and (clock := self.job_clock(jid)) is not None:
            res.age_s, res.idle_s = clock
        self._record("job_wait", jid, f"{JOBS_DIR}/{jid}", code, t0, worker_id, status=status, digest=digest)
        if first:                 # a later wait of the same job binds nothing: what changed since is not its doing
            self._bound.add(jid)
            for path, sha in wrote:
                self._record(EVIDENCE_WRITE, jid, path, None, t0, worker_id, digest=sha)
        if status == "done" and self.on_job_end is not None:
            res.note = self.on_job_end(jid, code)
        refused = self._refused(jid) if status == "done" else ""
        res.note = "\n".join(n for n in (self._start_notes.pop(jid, ""), res.note, refused) if n)
        return res

    def _refused(self, jid: str) -> str:
        """What the gateway says of the time ended job `jid` ran (`gateway.Span.line`), by the dates of its pid and exit
        files; "" for nothing, and where the gateway is to refuse nothing."""
        if self.gateway is None or not GW.refuses(self.gateway, self.enforce):
            return ""
        _code, out, _ = self.sh(f"cd {JOBS_DIR} && LC_ALL=C stat -c %.3Y {jid}.pid {jid}.exit")
        try:
            began, ended = map(float, out.split())
        except ValueError:                               # the job removed them
            return ""
        return GW.during(self.gateway, began, ended, enforce=True).line

    def job_clock(self, jid: str, dirs: Sequence[str] = ()) -> tuple[float, float] | None:
        """(seconds since job `jid` started, seconds since its output or a file under `dirs` last changed) on the pod's
        clock; None when the pod cannot say."""
        _jid(jid)
        code, out, _ = self.sh(_job_gate(jid) + f"cd {JOBS_DIR} 2>/dev/null && echo $(date +%s) $(stat -c %Y {jid}.pid) "
                               f"$({{ stat -c %Y {jid}.out {jid}.err; "
                               "[ $# = 0 ] || find \"$@\" -type f -exec stat -c %Y {} +; } 2>/dev/null | sort -n | tail -1)",
                               args=dirs)
        if code == _NO_JOB:
            raise _no_job(jid)
        parts = out.split()
        if len(parts) != 3 or not all(p.isdigit() for p in parts):
            return None
        now, started, wrote = map(int, parts)
        return float(max(now - started, 0)), float(max(now - max(wrote, started), 0))

    def job_tail(self, jid: str, lines: int = 50) -> str:
        """The last `lines` lines of job `jid`'s output, its stderr after them when it has any. ExecError for a job the
        pod holds no file of (`_no_job`)."""
        _jid(jid)
        code, out, _ = self.sh(_job_gate(jid) + f"tail -n {int(lines)} {JOBS_DIR}/{jid}.out; "
                               f"test -s {JOBS_DIR}/{jid}.err && echo '[stderr]' && tail -n {int(lines)} {JOBS_DIR}/{jid}.err; true")
        if code == _NO_JOB:
            raise _no_job(jid)
        return out

    def job_kill(self, jid: str, *, worker_id: str = "operator") -> bool:
        """TERM then KILL the job's process group; True when nothing of its session is left. A process of the session in
        a group of its own outlives it: the job then reads running, with no exit marker and no exit code recorded."""
        _jid(jid)
        self._check_job_owner(jid, worker_id)
        code, out, _ = self.sh(
            _job_gate(jid) + f"{_ps_one(jid)}; {_ps_scan(jid)}\n"
            "case \"$pid\" in ''|*[!0-9]*) echo alive; exit 0 ;; esac\n"
            # any job can write the pid file, so the group is signalled only while the job's own leader lives; by pkill,
            # since dash's kill builtin does not accept `-- -pgid`
            f"if {_LEADER}; then\n"
            f"pkill -TERM -g $pid 2>/dev/null; sleep 0.5; pkill -KILL -g $pid 2>/dev/null; sleep 0.2\n"
            "fi\n"
            f"if {_session_lives(jid)}; then echo alive; "
            f"else test -f {JOBS_DIR}/{jid}.exit || echo 137 > {JOBS_DIR}/{jid}.exit; echo dead; fi")
        if code == _NO_JOB:
            raise _no_job(jid)
        gone = out.strip().endswith("dead")
        self._record("job_kill", jid, f"{JOBS_DIR}/{jid}", 137 if gone else None, time.time(), worker_id)
        return gone

    def job_list(self) -> list[dict]:
        """Every job the pod holds a pid file of: its id, its status and exit code as `job_status` reads them
        (`_status_sh` and `_job_status`) and its label."""
        # one record per line: id TAB status word TAB label (the label flattened to one line — a command's own newlines
        # and pipes must not break the listing)
        _code, out, _ = self.sh(f"cd {JOBS_DIR} 2>/dev/null && for p in *.pid; do j=${{p%.pid}}; "
                                f"s=$({_status_sh('$j')}); "
                                f"l=$(head -c 120 $j.label 2>/dev/null | tr '\\n\\t' '  '); "
                                f"printf '%s\\t%s\\t%s\\n' \"$j\" \"$s\" \"$l\"; done; true")
        jobs = []
        for line in out.splitlines():
            parts = line.split("\t", 2)
            if len(parts) < 2 or not parts[0] or parts[0] == "*":
                continue
            try:
                status, code = _job_status(parts[1], parts[0])
            except ExecError:                       # the job went between the glob and its status: not listed
                continue
            jobs.append({"job_id": parts[0], "status": status, "exit_code": code,
                         "label": parts[2] if len(parts) > 2 else ""})
        return jobs

    def job_processes(self, jids: Collection[str]) -> dict[str, list[Process]]:
        """The processes of each of jobs `jids` the pod holds a pid file of, by job, at one look: those in the process
        group or the session its shell leads. ExecError when the pod's process table cannot be read."""
        if not jids:
            return {}
        code, out, err = self.sh(
            f"cd {JOBS_DIR} 2>/dev/null || exit 0\n"
            'for j in "$@"; do p=$(cat "$j.pid" 2>/dev/null) && printf \'job %s %s\\n\' "$j" "$p"; done\n'
            "echo --\nps -ww -e -o pid=,ppid=,pgid=,sid=,args= || exit 3\necho --\nps -e -o pid=,comm= || exit 3",
            args=[_jid(j) for j in jids])
        if code != 0:
            raise ExecError(f"the pod's processes could not be read: {err.strip()[-200:] or _exit_status(code)}")
        head, _, rest = ("\n" + out).partition("\n--\n")
        table, _, names = rest.partition("\n--\n")
        leaders = {int(p): j for _, j, p in (ln.split() for ln in head.splitlines() if ln.count(" ") == 2)
                   if p.isdigit()}
        if not leaders:
            return {}
        if not table.strip():
            raise ExecError("the pod's processes could not be read: ps listed none")
        named = {f[0]: f[1] for f in (ln.split(None, 1) for ln in names.splitlines()) if len(f) == 2}
        found: dict[str, list[Process]] = {}
        for ln in table.splitlines():
            fields = ln.split(None, 4)
            if len(fields) < 4 or not all(f.isdigit() for f in fields[:4]):
                continue
            pid, ppid, pgid, sid = map(int, fields[:4])
            if (job := leaders.get(pgid) or leaders.get(sid)) is not None:
                found.setdefault(job, []).append(Process(pid, ppid, pgid, sid, named.get(fields[0], ""),
                                                         fields[4] if len(fields) > 4 else ""))
        return found

    def run(self, cmd: str, *, cwd: str | None = None, timeout: float | None = None, worker_id: str = "operator") -> ExecResult:
        """Start a job and wait up to the soft limit (or `timeout`). Returns running+tail if it is still going."""
        jid = self.job_start(cmd, cwd=cwd, worker_id=worker_id)
        return self.job_wait(jid, timeout, worker_id=worker_id)

    # ---------------------------------------------------------------- sessions (tmux)

    @staticmethod
    def session_name(name: str) -> str:
        """The name of the tmux session of worker session `name` (`new-session -s`). A name is 1-40 letters, digits,
        `-` or `_` (ExecRefused otherwise), so one pane has exactly one name."""
        return SESSION_PREFIX + _safe(name)

    @staticmethod
    def session_target(name: str) -> str:
        """The tmux target of session `name`'s pane, that session alone (`_exact`): a call reaches the session whose
        owner marker `_check_owner` read, or none."""
        return _exact(ExecService.session_name(name))

    def _require_tmux(self) -> None:
        """ExecRefused unless the pod's tmux can hold a worker session (`tmux_refusal`). `tmux -V` is read once per
        container id: a pod recreated under the same name is read afresh, and a refused one again on every call."""
        if getattr(self._c, "id", None) in self._tmux_ok:
            return
        code, out, err = self.sh("tmux -V")
        if (why := tmux_refusal(out if code == 0 else out + err)) is not None:
            raise ExecRefused(why)
        self._tmux_ok.add(getattr(self._c, "id", None))         # the container the probe ran on

    def session_open(self, name: str, *, cwd: str | None = None, worker_id: str = "operator") -> tuple[str, bool]:
        """(its name, whether it is new: one that is there is reused) of a tmux session running the pod's zsh, or bash.
        Never a caller's string: tmux runs that argument as a shell command, so it would be an injection."""
        s = self.session_target(name)
        self.require_behind()
        self._require_tmux()
        cwd = self._confine(cwd or self.workspace)
        log = f"{SESSION_LOG_DIR}/session-{_safe(name)}.log"
        # so zsh reads a typed `#` as a comment, as bash does and as the line checks read it
        shell = "zsh -o interactivecomments" if self.sh("command -v zsh >/dev/null")[0] == 0 else "bash"
        if env := self._environment():
            shell = f"env {env} {shell}"
        self._check_owner(f"{SESSION_LOG_DIR}/{_safe(name)}.owner", f"session {name!r}", worker_id)
        code, out, err = self.sh(f"{RESOLVERS_SH}mkdir -p {SESSION_LOG_DIR} && tmux has-session -t {s} 2>/dev/null || "
                                f"(tmux new-session -d -s {self.session_name(name)} -c {shlex.quote(cwd)} -x 200 -y 50 "
                                f"{shell} && echo new && tmux pipe-pane -o -t {s} 'cat >> {log}'; "
                                f"printf '%s\\n' {shlex.quote(worker_id)} > {SESSION_LOG_DIR}/{_safe(name)}.owner)")
        if code != 0:
            raise ExecError(f"session_open failed: {err.strip()[-300:]}")
        self._record("session_open", name, log, 0, time.time(), worker_id)
        return self.session_name(name), out.strip() == "new"

    def session_send(self, name: str, text: str, *, enter: bool = True, worker_id: str = "operator") -> None:
        """`text` typed into session `name`'s pane byte for byte, then an Enter when `enter`. Each byte is a hex key, so
        no text is read as a tmux flag (a leading `-`) or as its command separator (a trailing `;`)."""
        s = self.session_target(name)
        self.require_behind()
        self._require_tmux()
        self._check_owner(f"{SESSION_LOG_DIR}/{_safe(name)}.owner", f"session {name!r}", worker_id)
        if not text and not enter:
            return
        self.show_browser()
        then = f" && tmux send-keys -t {s} Enter" if enter else ""
        code, _, err = self.sh(f"{RESOLVERS_SH}tmux send-keys -t {s} -H \"$@\"{then}", args=[f"{b:02x}" for b in text.encode()])
        if code != 0:
            raise ExecError(f"session_send failed: {err.strip()[-300:]}")
        self._record("session_send", text, f"{SESSION_LOG_DIR}/session-{_safe(name)}.log", 0, time.time(), worker_id)

    def session_line(self, name: str) -> str:
        """The line holding the cursor in a session's pane, its wrapped rows joined, read once two snapshots agree: the
        application has then drawn the keys it was sent. PartialLine when that may be only part of the line."""
        s = self.session_target(name)
        k = LINE_HISTORY_ROWS
        # one tmux call per snapshot, so its parts agree: cursor row, width, height and history size, the rows joined
        # at the wrap marks, then each row on its own (-J keeps every cell written, trailing blanks included)
        snap = (f"set -- display-message -p -t {s} '#{{cursor_y}} #{{pane_width}} #{{pane_height}} #{{history_size}}' "
                f"\\; capture-pane -p -J -t {s} -S -{k}; r=-{k}; while [ $r -lt $h ]; do "
                f"set -- \"$@\" \\; capture-pane -p -J -t {s} -S $r -E $r; r=$((r+1)); done")
        code, out, err = self.sh(
            f"h=$(tmux display-message -p -t {s} '#{{pane_height}}'); case $h in ''|*[!0-9]*) tmux has-session -t {s}; "
            f"exit 3;; esac; {snap}; prev=; i=0; while [ $i -lt {SETTLE_TRIES} ]; do sleep {SETTLE_STEP_S}; "
            "cur=$(tmux \"$@\" && printf x) || exit 3; "
            "if [ \"$cur\" = \"$prev\" ]; then printf '%s\\n%s' \"$h\" \"${cur%x}\"; exit 0; fi; "
            "prev=$cur; i=$((i+1)); done; exit 4")
        if code == 4:
            raise ExecError(f"session_line: the pane of session {name!r} kept changing")
        if code != 0:
            raise ExecError(f"session_line failed: {err.strip()[-300:]}")
        return _cursor_line(out, k)

    def session_command(self, name: str) -> str:
        """The command in the foreground of a session's pane on the pod (`pane_current_command`: the shell, or a client
        or program it runs). ExecError when the pane cannot be read."""
        code, out, err = self.sh(f"tmux display-message -p -t {self.session_target(name)} '#{{pane_current_command}}'")
        if code != 0 or not out.strip():                # a missing target prints nothing and still exits 0
            raise ExecError(f"session_command failed: {(err.strip() or 'no such pane')[-300:]}")
        return out.strip()

    def session_shell(self, name: str) -> str:
        """The shell that a session's pane was opened with, while it waits at its prompt: it has the terminal and edits the
        line itself. "" while a program it started has the terminal, or a loop of its own reads what is typed. ExecError when
        the pane cannot be read."""
        code, out, err = self.sh(f"set -- $(tmux display-message -p -t {self.session_target(name)} '#{{pane_pid}} #{{pane_tty}}')"
                                 ' && [ $# = 2 ] && cat "/proc/$1/stat" && stty -a -F "$2"')
        # proc_pid_stat(5): its name, its process group and the group that has its terminal
        held = re.match(r"\d+ \((.*)\) \S -?\d+ (\d+) -?\d+ -?\d+ (-?\d+) ", out)
        if code != 0 or held is None:
            raise ExecError(f"session_shell failed: {(err.strip() or 'no such pane')[-300:]}")
        return held[1] if held[2] == held[3] and "-icanon" in out.split() else ""

    @classmethod
    def pane_path_script(cls, name: str) -> str:
        """The pod script that prints the directory of session `name`'s pane (`pane_current_path`)."""
        return f"tmux display-message -p -t {cls.session_target(name)} '#{{pane_current_path}}'"

    def session_path(self, name: str) -> str:
        """The directory of a session's pane on the pod (`pane_current_path`: where its shell, or the program in
        front, stands). ExecError when the pane cannot be read."""
        code, out, err = self.sh(self.pane_path_script(name))
        path = out.rstrip("\n")
        if code != 0 or not path.startswith("/"):        # a missing target prints nothing and still exits 0
            raise ExecError(f"session_path failed: {(err.strip() or 'no such pane')[-300:]}")
        return path

    def session_read(self, name: str, lines: int = 100) -> str:
        code, out, err = self.sh(f"tmux capture-pane -p -t {self.session_target(name)} -S -{int(lines)}")
        if code != 0:
            raise ExecError(f"session_read failed: {err.strip()[-300:]}")
        return out.rstrip("\n")

    def session_wait(self, name: str, pattern: str, max_seconds: float) -> tuple[str | None, float]:
        """(the first line on session `name`'s visible screen that matches `pattern` (`grep -E`), None when none did
        within `max_seconds`; the seconds waited)."""
        script, t0 = _pane_scan(self.session_target(name)), time.monotonic()
        deadline = t0 + max_seconds
        while (bound := _probe_bound(deadline)) is not None:
            code, out, err = self.sh(script, args=[f"{bound:.3f}", pattern])
            if code == 124 and bound < MATCH_TIMEOUT_S:          # the wait ran out while the look searched
                break
            if code != 0:
                raise _match_failure(code, err, pattern, "session_wait")
            if out.startswith("matched\n"):
                return out.removeprefix("matched\n"), time.monotonic() - t0
            time.sleep(min(self.poll, max(0.0, deadline - time.monotonic())))
        return None, time.monotonic() - t0

    def listener_wait(self, port: int, max_seconds: float) -> tuple[list[str], Listened, float]:
        """(the peers of the open TCP connections the pod's listener on `port` took; what listened there; the seconds
        waited), at the first look that finds one. One that opens and closes between two looks is not seen."""
        if not 0 < port < 65536:
            raise ExecRefused(f"{port} is no TCP port")
        script, t0 = _listen_sh(port), time.monotonic()
        listened: set[Address] = set()
        while True:
            _code, out, _ = self.sh(script)
            peers, who, held = tcp_peers(out, listened)
            listened |= held
            took = time.monotonic() - t0
            # `other` ends the wait: whose connections those are cannot be told
            if who == "other" or peers or took >= max_seconds:
                return peers, who, took
            time.sleep(min(self.poll, max_seconds - took))

    def look(self) -> Look:
        """What the pod's live jobs carry and every port it listens on, by one command. ExecError when it did not
        tell."""
        code, out, err = self.sh(LOOK_SH)
        if code != 0:
            raise ExecError(f"look at the pod failed: {err.strip()[-300:] or _exit_status(code)}")
        return parse_look(out)

    def session_close(self, name: str, *, worker_id: str = "operator") -> None:
        self._check_owner(f"{SESSION_LOG_DIR}/{_safe(name)}.owner", f"session {name!r}", worker_id)
        self.sh(f"tmux kill-session -t {self.session_target(name)}")
        self._record("session_close", name, f"{SESSION_LOG_DIR}/session-{_safe(name)}.log", 0, time.time(), worker_id)

    # ---------------------------------------------------------------- reaping and take-over (by pod-side owner markers)

    def reap_owner(self, *worker_ids: str) -> list[str]:
        """End every live job and tmux session the given workers own (`_reap`), each recorded under its owner's id. What
        a take-over gave another worker before is that worker's and stays up."""
        if not worker_ids:
            return []
        return self._reap(_OWNED_BY_ARGS, args=worker_ids)

    def reap_workers(self) -> list[str]:
        """`reap_owner` for every worker at once: anything with an owner marker other than `operator`. Each thing ended
        is recorded under `operator`, which tells this reap from a worker's own."""
        return self._reap('[ -n "$o" ] && [ "$o" != operator ]', by="operator")

    def reap_unkept(self, keep: Iterable[str], jobs: Iterable[str]) -> list[str]:
        """`reap_owner` for every worker but those of `keep` at once, the jobs `jobs` names left whoever owns them. The
        operator's work and work under no marker are left too."""
        return self._reap(f'[ -n "$o" ] && [ "$o" != operator ] && ! {{ {_OWNED_BY_ARGS}; }}', args=list(keep),
                          spare=jobs)

    def reap_jobs(self, *jids: str) -> list[str]:
        """End the live jobs `jids` whoever owns them, but the operator's, and no tmux session."""
        return self._reap('[ "$o" != operator ]', only=jids) if jids else []

    def work_of(self, *worker_ids: str) -> list[tuple[str, str]]:
        """(`job <id>` | `session <name>`, its owner) for each live job and tmux session one of `worker_ids` owns, by
        one look that changes nothing. A job lives while a process of its session does, exit marker written or not."""
        if not worker_ids:
            return []
        code, out, err = self.sh(
            f'if cd {JOBS_DIR} 2>/dev/null; then {_PS_ALL}; for f in *.owner; do [ -f "$f" ] || continue; j=${{f%.owner}}; '
            f'o=$(cat "$f"); {_OWNED_BY_ARGS} || continue; [ -f "$j.pid" ] || continue; pid=$(cat "$j.pid" 2>/dev/null); '
            f"{_ps_scan('$j')}; {_LIVES} && printf 'job %s\\t%s\\n' \"$j\" \"$o\"; done; fi\n"
            f'if cd {SESSION_LOG_DIR} 2>/dev/null; then for f in *.owner; do [ -f "$f" ] || continue; s=${{f%.owner}}; '
            f'o=$(cat "$f"); {_OWNED_BY_ARGS} || continue; '
            f"tmux has-session -t \"{_exact(SESSION_PREFIX + '$s')}\" 2>/dev/null && printf 'session %s\\t%s\\n' \"$s\" \"$o\"; done; fi\n"
            "true", args=worker_ids)
        if code != 0:
            raise ExecError(f"pod work read failed: {err.strip()[-300:] or _exit_status(code)}")
        return _owned_items(out)

    def take_over(self, predecessors: Iterable[str], worker_id: str, *,
                  jobs: Iterable[str] | None = None) -> list[tuple[str, str]]:
        """Give `worker_id` the unfinished jobs and the sessions of `predecessors`, or with `jobs` those jobs alone,
        finished or not. (item, previous owner) for each job and live session moved. The operator's work never moves."""
        froms = [w for w in dict.fromkeys(predecessors) if w and w != worker_id]
        if worker_id == "operator" or "operator" in froms:
            raise ExecRefused("the operator's pod work is never handed over, and the operator takes over none")
        named = None if jobs is None else [f"{_jid(j)}.owner" for j in dict.fromkeys(jobs)]
        if not froms or named == []:
            return []
        t0 = time.time()
        out = self._owners_sh("take-over", (
            'to=$1; only=$2; shift 2\n'
            f'if cd {JOBS_DIR} 2>/dev/null; then for f in ${{only:-*.owner}}; do [ -f "$f" ] || continue; j=${{f%.owner}}; '
            f'[ -z "$only" ] && [ -f "$j.exit" ] && continue; o=$(cat "$f"); {_OWNED_BY_ARGS} || continue; '
            'printf \'%s\\n\' "$to" > "$f.new" && mv -f "$f.new" "$f" && printf \'job %s\\t%s\\n\' "$j" "$o"; done; fi\n'
            f'[ -n "$only" ] || if cd {SESSION_LOG_DIR} 2>/dev/null; then for f in *.owner; do [ -f "$f" ] || continue; '
            f's=${{f%.owner}}; o=$(cat "$f"); {_OWNED_BY_ARGS} || continue; '
            'printf \'%s\\n\' "$to" > "$f.new" && mv -f "$f.new" "$f" || continue; '
            f'tmux has-session -t "{_exact(SESSION_PREFIX + "$s")}" 2>/dev/null 9>&- && printf \'session %s\\t%s\\n\' "$s" "$o"; done; fi\n'
            'true'), [worker_id, " ".join(named or ()), *froms])
        moved = _owned_items(out)
        if moved:
            self._record("take_over", "; ".join(f"{item} from {who}" for item, who in moved), JOBS_DIR, None, t0,
                         worker_id)
        return moved

    def _reap(self, match: str, *, args: Sequence[str] = (), by: str | None = None,
              spare: Iterable[str] = (), only: Iterable[str] = ()) -> list[str]:
        """End every live job and tmux session whose owner marker (`$o`) passes the shell test `match`, but the jobs
        `spare`, or with `only` those jobs alone: `job <id>` or `session <name>` for each ended, then `REAP_LEFT` +
        `job <id>` for each left alive."""
        t0 = time.time()
        left_sh = f"printf '{REAP_LEFT}job %s\\t%s\\n' \"$j\" \"$o\""
        spared = "|".join(_jid(j) for j in dict.fromkeys(spare))
        skip = f"case \"$j\" in {spared}) continue ;; esac; " if spared else ""
        named = " ".join(f"{_jid(j)}.owner" for j in dict.fromkeys(only))
        panes = "" if named else (
            f"if cd {SESSION_LOG_DIR} 2>/dev/null; then for f in *.owner; do [ -f \"$f\" ] || continue; o=$(cat \"$f\"); "
            f"{match} || continue; s=${{f%.owner}}; tmux kill-session -t \"{_exact(SESSION_PREFIX + '$s')}\" 2>/dev/null 9>&- && "
            "printf 'session %s\\t%s\\n' \"$s\" \"$o\"; done; fi\n")
        out = self._owners_sh("reap", (
            "js=''\n"
            f"if cd {JOBS_DIR} 2>/dev/null; then {_PS_ALL}; for f in {named or '*.owner'}; do [ -f \"$f\" ] || continue; j=${{f%.owner}}; "
            f"o=$(cat \"$f\"); {match} || continue; {skip}[ -f \"$j.pid\" ] || continue; pid=$(cat \"$j.pid\" 2>/dev/null); "
            f"{_ps_scan('$j')}; {_LIVES} || continue; "
            f"case \"$pid\" in ''|*[!0-9]*) {left_sh}; continue ;; esac; "
            "pkill -TERM -g \"$pid\" 2>/dev/null; pkill -TERM -s \"$pid\" 2>/dev/null; js=\"$js $j:$pid\"; done; fi\n"
            "[ -n \"$js\" ] && sleep 0.5\n"
            "for e in $js; do pkill -KILL -g \"${e#*:}\" 2>/dev/null; pkill -KILL -s \"${e#*:}\" 2>/dev/null; done\n"
            f"[ -n \"$js\" ] && sleep 0.2 && {_PS_ALL}\n"
            f"for e in $js; do j=${{e%%:*}}; pid=${{e#*:}}; o=$(cat {JOBS_DIR}/$j.owner); "
            f"{_ps_scan('$j')}; if {_LIVES}; then {left_sh}; continue; fi; "
            f"test -f {JOBS_DIR}/$j.exit || echo 137 > {JOBS_DIR}/$j.exit; printf 'job %s\\t%s\\n' \"$j\" \"$o\"; done\n"
            f"{panes}true"), args)
        ended: list[str] = []
        for item, owner in _owned_items(out):
            ended.append(item)
            kind, _, name = item.partition(" ")
            at = f"{JOBS_DIR}/{name}" if kind == "job" else f"{SESSION_LOG_DIR}/session-{name}.log"
            self._record("reap", item, at, 137 if kind == "job" else None, t0, by or owner)
        return ended + [ln.partition("\t")[0] for ln in out.splitlines() if ln.startswith(REAP_LEFT + "job ")]

    def _owners_sh(self, what: str, script: str, args: Sequence[str]) -> str:
        """The output of `script` run holding the pod's owners lock, so that no take-over and no reap interleave. The
        lock is fd 9 of the script's shell: a command that may outlive the script runs with `9>&-`."""
        code, out, err = self.sh(f"mkdir -p {JOBS_DIR} && exec 9>{JOBS_DIR}/{OWNERS_LOCK} || exit 1\n"
                                 "command -v flock >/dev/null 2>&1 || exit 76\n"
                                 f"flock -w {OWNERS_WAIT_S} 9 || exit 75\n" + script, args=args)
        if code != 0:
            why = {75: f"the pod's owners lock was not had within {OWNERS_WAIT_S}s",
                   76: "the pod has no flock, so nothing keeps a take-over and a reap apart: refused"}.get(code)
            raise ExecError(f"{what} failed: {why or err.strip()[-300:] or _exit_status(code)}")
        return out

    def _check_owner(self, owner_file: str, what: str, worker_id: str) -> None:
        """Refuse a call that changes something another worker owns; what has no marker is anyone's. Reading stays open
        to every worker: a reviewer reads a handler's jobs. The marker is a pod file, so it outlasts the coordinator."""
        if worker_id == "operator":
            return
        owner = self._owner_marker(owner_file)
        if owner and owner != worker_id:
            raise ExecRefused(f"{what} is owned by {owner!r}, not {worker_id!r}")

    def _owner_marker(self, owner_file: str) -> str:
        """What the owner marker `owner_file` holds, "" when it is absent or empty."""
        _code, out, _ = self.sh(_OWNER_READ, args=[owner_file])
        return out.strip()

    def job_owner(self, jid: str) -> str:
        """The worker job `jid`'s owner marker names, "" when the job has none (the pod holds no file of it, or it is
        unowned: every worker's). Pod errors propagate."""
        return self._owner_marker(job_file(jid, "owner"))

    def _check_job_owner(self, jid: str, worker_id: str) -> None:
        """Refuse (`_check_owner`) a worker's action on job `jid` that another worker owns."""
        self._check_owner(job_file(jid, "owner"), f"job {jid}", worker_id)

    # ---------------------------------------------------------------- files (confined to the workspace)

    def _at(self, path: str) -> str:
        """Workspace path `path` as an absolute pod path, `.` and `..` folded as written, nothing resolved."""
        return posixpath.normpath(posixpath.join(self.workspace, path))

    def _confine(self, path: str) -> str:
        """The real path in the pod of workspace path `path`, for the operation to act on: it then follows no link that
        was not checked. ExecRefused outside the workspace, as written or resolved, and for a name that is not UTF-8."""
        p = self._at(path)
        if p != self.workspace and not p.startswith(self.workspace + "/"):
            raise ExecRefused(f"path {path!r} is outside {self.workspace}")
        code, out, err = self.sh(f"realpath -m {shlex.quote(p)}")
        real = out.removesuffix("\n")
        if code != 0 or not real.startswith("/"):            # an unresolved path is never taken as confined
            raise ExecError(f"path {path!r} could not be resolved in the pod (realpath exited {code}: {err.strip()[:120]})")
        if real != self.workspace and not real.startswith(self.workspace + "/"):
            raise ExecRefused(f"path {path!r} resolves outside {self.workspace}")
        if "\ufffd" in real:
            raise ExecRefused(f"path {path!r} resolves to a name that is not UTF-8, which no later call could name")
        return real

    def read_file(self, path: str, *, offset: int = 1, limit: int = 200, exclude: Iterable[str] = ()) -> FileSlice:
        """Lines [offset, offset+limit) of workspace file `path` and the file's line count. No link is followed, the
        files of `exclude` are withheld (`Withheld`), and only the page leaves the pod."""
        first = max(1, int(offset))
        last = first + max(1, int(limit)) - 1
        rel = self._rel(path)
        kept: list[bytes] = []
        seen = total = 0
        for item in self._read_frames([rel], READ_FILE_CAP, exclude, (first, last)):
            if isinstance(item, bytes):
                kept.append(item)
                seen += len(item)
            elif (failure := self._unread(path, rel, item)) is not None:
                raise failure
            else:
                total = item.lines
        if seen > READ_FILE_CAP:
            raise ExecRefused(f"{path}: these lines are more than {READ_FILE_CAP >> 20} MiB, not read: ask for fewer "
                              "(limit) or page it with exec (sed -n, grep)")
        return FileSlice(b"".join(kept).decode(errors="replace"), total)

    def put_file(self, path: str, data: bytes, *, parents: bool = True) -> str:
        """Write `data` as the regular workspace file `path`, its directories made when `parents`. No link is followed,
        and a reader sees the old file or the whole new one. Nothing is recorded: `write_file` records."""
        rel = posixpath.relpath(self._at(path), self.workspace)
        if rel == "." or rel == ".." or rel.startswith("../"):
            raise ExecRefused(f"path {path!r} is outside {self.workspace}")
        if len(data) > WRITE_CAP:
            raise ExecRefused(f"{path}: {len(data)} bytes are more than the {WRITE_CAP} a file may hold")
        stop_point()
        # as the exec tools run, never with the Docker daemon's authority over the file system
        code, _out, err = self._raw(["python3", "-c", WRITE_PROGRAM, self.workspace, rel, "1" if parents else "0",
                                     str(len(data))], stdin=data)
        if code in WRITE_REFUSALS:
            raise ExecRefused(f"{path}: {WRITE_REFUSALS[code]}")
        if code == 127:
            raise ExecError(f"{path}: the pod has no python3 to write it with")
        if code != 0:
            raise ExecError(f"write failed: {path}: {err.strip()[-200:] or f'exit {code}'}")
        return self._at(path)

    def write_file(self, path: str, content: str | bytes, *, worker_id: str = "operator") -> str:
        """Write `content` (text as UTF-8) to workspace file `path` (`put_file`) and record it with the sha256 of the
        bytes written; the pod path."""
        data = content if isinstance(content, bytes) else content.encode()
        p = self.put_file(path, data)
        self._record("write_file", path, p, 0, time.time(), worker_id, bytes=len(data),
                     digest=hashlib.sha256(data).hexdigest())
        return p

    def _rel(self, path: str) -> str:
        """Workspace path `path` relative to the workspace (`_at`: `.` and `..` folded as written), as the confined
        reader takes it. ExecRefused for a path outside the workspace, NotRegular for the workspace itself."""
        rel = posixpath.relpath(self._at(path), self.workspace)
        if rel == ".." or rel.startswith("../"):
            raise ExecRefused(f"path {path!r} is outside {self.workspace}")
        if rel == ".":
            raise NotRegular(f"{path}: is not a regular file")
        return rel

    def _read_frames(self, rels: Sequence[str], limit: int, exclude: Iterable[str],
                     lines: tuple[int, int] = (0, 0)) -> Iterator[bytes | _ReadEnd]:
        """The confined reader's one pod call: of each of `rels` in order its bytes, `limit` + 1 at most, or those of
        its `lines` (first, last), then its `_ReadEnd`. ExecError when the pod sends what `STREAM_PROGRAM` does not."""
        stop_point()
        held = [self._at(e) for e in exclude]
        frames, exit_code = self._exec_stream(["python3", "-c", STREAM_PROGRAM, self.workspace, str(limit),
                                               str(lines[0]), str(lines[1]), str(len(held)), *held, *rels])
        buf, pos, need, got, ended, note = bytearray(), 0, 0, 0, 0, b""
        try:
            for out, err in frames:
                if err:
                    note = (note + err)[-400:]
                if not out:
                    continue
                del buf[:pos]
                buf += out
                pos = 0
                while pos < len(buf):
                    if need:
                        take = min(need, len(buf) - pos)
                        yield bytes(buf[pos:pos + take])
                        pos, need = pos + take, need - take
                        continue
                    nl = buf.find(b"\n", pos, pos + _FRAME_HEAD)
                    if nl < 0:
                        if len(buf) - pos >= _FRAME_HEAD:
                            raise ExecError("the pod's reader sent a frame it does not send")
                        break
                    head, pos = bytes(buf[pos:nl]), nl + 1
                    if (m := re.fullmatch(rb"D(\d{1,7})", head)) is not None:
                        need = int(m[1])
                        got += need
                        if not 0 < need <= READ_CHUNK or got > limit + 1:
                            raise ExecError(f"the pod's reader sent more than the {limit} + 1 bytes it reads")
                    elif (m := re.fullmatch(rb"E(\d) (\d+) (\d+) (\d+) (.*)", head)) is not None and ended < len(rels):
                        if int(m[2]) != got:
                            raise ExecError(f"{rels[ended]}: the pod's read is cut short ({got} bytes arrived)")
                        yield _ReadEnd(int(m[1]), int(m[3]), int(m[4]), m[5].decode(errors="replace"))
                        got, ended = 0, ended + 1
                    else:
                        raise ExecError("the pod's reader sent a frame it does not send")
        finally:
            if (close := getattr(frames, "close", None)) is not None:
                close()
        code = exit_code()
        if code == 127:
            raise ExecError("the pod has no python3 to read files with")
        if code != 0 or ended != len(rels) or need or pos < len(buf):
            why = note.decode(errors="replace").strip()[-160:]
            raise ExecError(f"the pod's stream ended before its program did (exit {code}{f': {why}' if why else ''})")

    def _unread(self, path: str, rel: str, end: _ReadEnd) -> ExecError | None:
        """Why the confined reader gave nothing of `path` (`rel` as it read it), by its `end`; None when it read it."""
        at = posixpath.join(self.workspace, *rel.split("/")[:end.depth + 1])
        return {0: None,
                3: ExecRefused(f"{path}: not a relative path of plain names"),
                4: Linked(f"{path}: cannot be read without following a link (a symbolic link at {at})", at),
                5: NotRegular(f"{path}: is not a regular file"),
                6: NoFile(f"{path}: no such file (nothing at {at})", at),
                7: Withheld(f"{path}: withheld"),
                8: ExecError(f"cannot read {path}: {end.why or 'error'}"),
                }.get(end.code, ExecError(f"{path}: the pod's reader ended with code {end.code}"))

    def stream_file(self, path: str, *, limit: int, exclude: Iterable[str] = ()) -> Generator[bytes]:
        """The bytes of the regular workspace file `path` as they arrive, `limit` + 1 at most: a caller that sees more
        than `limit` knows the file is larger. No link is followed (`Linked`); the files of `exclude` are withheld."""
        rel = self._rel(path)
        for item in self._read_frames([rel], limit, exclude):
            if isinstance(item, bytes):
                yield item
            elif (failure := self._unread(path, rel, item)) is not None:
                raise failure

    def read_bytes(self, path: str, *, limit: int, exclude: Iterable[str] = ()) -> bytes:
        """The bytes of the regular workspace file `path`, exactly as the file holds them (`stream_file`, which raises
        as it does); `OverCap` when it holds more than `limit`."""
        data = b"".join(self.stream_file(path, limit=limit, exclude=exclude))
        if len(data) > limit:
            raise OverCap(f"{path}: larger than {limit} bytes, not read", len(data))
        return data

    def read_each(self, paths: Sequence[str], *, limit: int) -> list[bytes | ExecError]:
        """The bytes of each workspace file of `paths`, in order, read in one pod call, or the error `read_bytes` would
        raise for it. ExecError when the pod call itself fails."""
        out: list[bytes | ExecError] = []
        asked: list[tuple[int, str]] = []
        for path in paths:
            try:
                asked.append((len(out), self._rel(path)))
                out.append(b"")
            except ExecRefused as e:
                out.append(e)
        if not asked:
            return out
        parts: list[bytes] = []
        k = 0
        for item in self._read_frames([rel for _i, rel in asked], limit, ()):
            if isinstance(item, bytes):
                parts.append(item)
                continue
            (i, rel), data, parts, k = asked[k], b"".join(parts), [], k + 1
            failure = self._unread(paths[i], rel, item)
            out[i] = (failure if failure is not None else data if len(data) <= limit
                      else OverCap(f"{paths[i]}: larger than {limit} bytes, not read", len(data)))
        return out

    def _exec_stream(self, cmd: list[str]) -> tuple[Iterator[tuple[bytes | None, bytes | None]], Callable[[], int | None]]:
        """`cmd` started in the pod as `sh` is, and its output read as a stream of (stdout, stderr) frames, with the
        function that gives its exit code once the frames have ended (None while the exec has not)."""
        stream = self._on_container(lambda c: c.exec_stream(cmd))
        return stream.frames, stream.exit_code

    def edit_file(self, path: str, old: str, new: str, *, worker_id: str = "operator",
                  check: Callable[[str], object] | None = None) -> str:
        """Replace the one occurrence of `old` in workspace file `path` with `new`, refused unless there is exactly one.
        `check` sees the edited text before it is written: raising refuses the edit."""
        p = self._at(path)
        try:
            out = self.read_bytes(p, limit=WRITE_CAP).decode()
        except UnicodeDecodeError:
            raise ExecError(f"edit: {path} is not UTF-8 text, which edit_file does not rewrite") from None
        if (n := out.count(old)) != 1:
            raise ExecError(f"edit: old text must match exactly once (matches: {n})")
        text = out.replace(old, new)
        if check is not None:
            check(text)
        self.write_file(p, text, worker_id=worker_id)
        return p

    def grep(self, pattern: str, path: str, *, max_lines: int = 200) -> str:
        p = self._confine(path)
        _code, out, _ = self.sh(f"grep -rnI -E -- {shlex.quote(pattern)} {shlex.quote(p)} 2>/dev/null | head -n {int(max_lines)}; true")
        return out

    def list_dir(self, path: str = "") -> str:
        p = self._confine(path or self.workspace)
        code, out, err = self.sh(f"ls -la --time-style=long-iso {shlex.quote(p)}")
        if code != 0:
            kind = PathAbsent if absent(p, lambda d: self.sh('ls -A "$1"', args=[d])[:2]) else ExecError
            raise kind(f"cannot list {path}: {err.strip()[-200:]}")
        return out

    def digests(self, paths: Sequence[str]) -> list[str | None]:
        """The sha256 of each workspace file of `paths` as the pod holds it now; None for a path that is no regular file
        or resolves outside the workspace. ExecError when the pod's answer is not whole."""
        files = [self._at(p) for p in paths]
        sentinel = f"__MAGI_DIGESTS_{secrets.token_hex(8)}__"   # per call: the last line of a whole answer
        _code, out, err = self.sh(
            _RP_SH + 'rp -- "$1" || exit 1; w=$p; shift; for f in "$@"; do if rp -m -- "$f"; then r=$p; else r=; fi; '
            'case "$r" in "$w"/*) if [ -f "$r" ]; then sha256sum < "$r"; else echo -; fi;; *) echo -;; esac; done; '
            f"echo {sentinel}", args=[self.workspace, *files])
        lines = out.splitlines()
        if len(lines) != len(files) + 1 or lines[-1] != sentinel:
            raise ExecError(f"cannot hash {', '.join(paths)}: {err.strip()[-200:] or 'the answer is not whole'}")
        return [m.group(1) if (m := re.match(r"([0-9a-f]{64})\b", line)) else None for line in lines[:-1]]


def _exact(session: str) -> str:
    """The tmux target of the pane of the session named exactly `session`. A bare name also reaches a session it is a
    prefix of; `=` takes the very name, and `:` makes it a pane's target, as a pane command reads `=name` as a pane."""
    return f"={session}:"


def _safe(name: str) -> str:
    """`name` as its tmux pane and pod files carry it. A session name is 1-40 letters, digits, `-` or `_`, so one pane
    has exactly one name: any other name is refused, never mapped onto the pane of another."""
    if not (0 < len(name) <= 40 and all(ch.isalnum() or ch in "-_" for ch in name)):
        raise ExecRefused(f"session name {name!r}: a session name is 1-40 letters, digits, '-' or '_'")
    return name


def _demux(raw: bytes) -> tuple[bytes, bytes]:
    out, err, i = b"", b"", 0
    while i + 8 <= len(raw):
        kind, size = raw[i], int.from_bytes(raw[i + 4:i + 8], "big")
        chunk = raw[i + 8:i + 8 + size]
        if kind == 2:
            err += chunk
        else:
            out += chunk
        i += 8 + size
    return out, err
