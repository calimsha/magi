"""Auto-ingest: what a worker's ended job left in the pod is recorded as observations without a tool call
(docs/architecture/worker-tools.md, "Auto-ingest").

- Only a job whose owner marker names the session's worker is read, by one call at a time (`_Jobs`).
- A job's command and start are those the index holds (`state.runs.Runs`), never the pod's copy.
- Nothing done after a job's end fails the call that saw it end: a failure is told in the job's journal entry. Only a
  cancellation or the session's `CallStopped` passes.
- A job is done with once what it left is recorded. A call that was stopped or failed leaves it to the session's next wait,
  a failure `READS` times at most; what it recorded before that merges with what the next one does.
- `ingest_file` shares `prepared` and `Held`. The auto path alone drops a host that is not the handler's row's own
  (`_out_of_row`), and records each event by itself, so a refused one costs no other."""
from __future__ import annotations

import base64
import binascii
import hashlib
import logging
import posixpath
import re
import threading
from collections import Counter
from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass, field
from functools import cached_property, partial
from typing import Any

from pydantic import ValidationError

from magi.addresses import host_matches, hostname
from magi.config import schema
from magi.engagement import endpoints as EP
from magi.exec import gateway as GW
from magi.exec import pipelines as PL
from magi.exec import service as S
from magi.exec.extract.assembly import found
from magi.exec.extract.shell import command_start
from magi.exec.extract.tables import Reader
from magi.exec.extract.walk import walk
from magi.exec.service import POD_FAILURES, CallStopped, ExecError
from magi.ingest import artifacts as AK
from magi.ingest import ingest
from magi.ingest.names import name_key
from magi.ingest.nuclei import placed
from magi.ingest.nxc import ANONYMOUS, NXC_QUERY, unread
from magi.redaction import looks_like_secret, redact_secret_text
from magi.state import Refused
from magi.state import access as AC
from magi.state import artifacts as SA
from magi.state import inventory as IV
from magi.state import models as M
from magi.state import pipeline_runs as RN
from magi.state import rows as RW
from magi.state import scanned as SC
from magi.state import triggers as TG
from magi.state.directory import same_domain
from magi.state.fold import TOUCHES
from magi.state.fold.directory import directory_news, shares_news
from magi.state.fold.map import fact_row
from magi.state.frozen import thaw
from magi.state.queries import latest_facts, map_host
from magi.state.store import strings

from . import accountguard, credguard, run_left
from . import artifacts as MA
from .recording import journal, of_run, ran, recorded_each

log = logging.getLogger(__name__)

MAX_FILES = 50                                # files read under recon/ per ended job, the latest first
MAX_BYTES = 16 * 1024 * 1024                  # a larger file is not read
HEAD_BYTES = 8192                             # the first bytes `sniff` reads of a file
READS = 3                                     # failed ingests of a job before a session gives the job up
ZIP_MAGIC = b"PK\x03\x04"
_STDOUT, _NXC_DBS = "stdout", "nxc databases"   # how the line and the journal name a job's output and what NXC_QUERY printed
_NXC = frozenset({"nxc", "netexec"})
NAME_LISTS = frozenset({"subfinder", "amass"})   # the programs whose hostname lists are read, each its own format
# the programs whose shares carry the identity a run used (`run_identity`), each with its domain option
_RUNS_AS = {"smbmap": ("-d",), "enum4linux-ng": ("-w",), "enum4linux-ng.py": ("-w",)}
_USER_OPTS = ("-u", "--username", "--user")
_NAMED = 5                                    # subjects a journal entry names per reason it dropped something
_LEFT_OUT = "secret-looking text"             # why a piece of an observation was cut (`cut`)
_TOLD = frozenset({"refused domain", _LEFT_OUT})     # the reasons whose subjects the call's line names too, as the journal does

# $1 the job's stdout file, $2 its exit marker, $3 the recon dir, $4 head bytes, $5 files at most, $6 its start, "" unknown.
# A file a live process holds open for writing is left out; where /proc cannot be read, the time window alone decides.
_SURVEY = r"""o=$1; x=$2; r=$3; n=$4; k=$5; s=$6; T=$(printf '\t')
row() { printf '%s\t%s\t%s\t%s\n' "$1" "$(printf %s "$2" | base64 | tr -d '\n')" "$(wc -c < "$2" | tr -d ' ')" \
  "$(head -c "$n" -- "$2" | base64 | tr -d '\n')"; }
[ -f "$o" ] && row out "$o"
{ [ -n "$s" ] && [ -d "$r" ] && [ ! -L "$r" ]; } || exit 0
set --; [ -f "$x" ] && set -- ! -newer "$x"
C=$(find "$r" -type f -newermt "$s" "$@" -exec sh -c 'for f do printf "%s\t%s\n" "$(stat -c "%Y %d:%i" -- "$f")" \
  "$(printf %s "$f" | base64 | tr -d "\n")"; done' sh {} + 2>/dev/null)
[ -n "$C" ] || exit 0
W=" $(grep -rHs '^flags:' /proc/[0-9]*/fdinfo |
  sed -n 's#^\(/proc/[0-9]*\)/fdinfo/\([0-9]*\):flags:.*[1256]$#\1/fd/\2#p' | xargs -r stat -L -c %d:%i -- 2>/dev/null |
  tr '\n' ' ') "
printf '%s\n' "$C" | sort -rn | while IFS=" $T" read -r t i p; do case $W in *" $i "*) ;; *) printf '%s\n' "$p";; esac
  done | head -n "$k" | while IFS= read -r p; do f=$(printf %s "$p" | base64 -d); [ -f "$f" ] || continue
    [ -f "$x" ] && [ "$f" -nt "$x" ] || row file "$f"; done
true"""
# An LDIF record start, after the comments and `version:` line ldapsearch -L prints first.
_LDIF = re.compile(r"(?:(?:#[^\n]*|version:[^\n]*)?\r?\n)*dn::?", re.IGNORECASE)


def install(ctx) -> None:
    """Have the session's exec service call `job_ended` for each job it sees end, where its role ingests."""
    if ctx.role in schema.roles("ingests"):
        jobs = _Jobs()
        ctx.exec.on_job_end = lambda jid, code: job_ended(ctx, jid, jobs, code)


@dataclass
class _Jobs:
    """A session's ended jobs, under one lock since its `job_wait` calls may overlap: those it is done with (`done`),
    those a call is handling now (`claimed`) and the failed ingests of each (`failures`)."""
    done: set[str] = field(default_factory=set)
    claimed: set[str] = field(default_factory=set)
    failures: Counter[str] = field(default_factory=Counter)
    lock: threading.Lock = field(default_factory=threading.Lock)

    def claim(self, jid: str) -> bool:
        """Whether this call takes job `jid`: the session is not done with it and no other call holds it."""
        with self.lock:
            if jid in self.done or jid in self.claimed:
                return False
            self.claimed.add(jid)
            return True

    def failed(self, jid: str) -> bool:
        """Count a failed ingest of claimed job `jid` and release the claim; whether the session gives the job up."""
        with self.lock:
            self.failures[jid] += 1
            self.claimed.discard(jid)
            if given_up := self.failures[jid] >= READS:
                self.done.add(jid)
            return given_up

    def release(self, jid: str) -> None:
        with self.lock:
            self.claimed.discard(jid)

    def settle(self, jid: str) -> None:
        with self.lock:
            self.claimed.discard(jid)
            self.done.add(jid)


def job_ended(ctx, jid: str, jobs: _Jobs, code: int | None) -> str:
    """Ingest what job `jid` left and say what was recorded; "" for nothing recognised or a job not this call's to read.
    Raises only `CallStopped` or a cancellation."""
    if (rate := ctx.rate) is not None:
        rate.release(jid)                   # a pipeline's rate share ends with its job
    if not S.JOB_ID_RE.fullmatch(jid) or not jobs.claim(jid):
        return ""
    run = _Run(ctx, jid)
    try:
        owner = _owner(ctx, jid)
        if owner == ctx.worker_id:
            run.read()
            run.record()
            run.ended(code)
        elif owner:
            jobs.settle(jid)
            return ""
        else:
            run.failure = "its owner marker is absent or unreadable: not read"
        jobs.settle(jid)
    except CallStopped:
        jobs.release(jid)
        raise
    except _MarkerUnread as e:
        if not jobs.failed(jid):
            return ""                       # whose job it is is not known yet
        run.failure = f"the pod could not be read: {e}"
    except Exception as e:                  # nothing after the job's end fails the worker's call
        jobs.failed(jid)
        if not isinstance(e, ExecError):
            log.exception("auto-ingest of job %s for %s", jid, ctx.actor)
        run.failure = f"the pod could not be read: {e}" if isinstance(e, ExecError) else run.redacted(f"failed: {e!r}")[:300]
    except BaseException:                   # a cancelled call: the job is left to its next wait
        jobs.release(jid)
        raise
    run.journal()
    return "\n".join(x for x in (run.line(), run.note) if x)


class _MarkerUnread(Exception):
    """The pod read of a job's owner marker failed (`_owner`)."""


def _owner(ctx, jid: str) -> str:
    """The worker job `jid`'s owner marker names, "" when the marker is absent or unreadable; `_MarkerUnread` when the
    pod could not be read or reached (`POD_FAILURES`)."""
    try:
        return ctx.exec.job_owner(jid)
    except POD_FAILURES as e:
        raise _MarkerUnread(str(e)) from None


@dataclass(frozen=True)
class _File:
    label: str            # how the line and the journal name it: `stdout`, or its path under the workspace
    path: str             # base64, as the pod printed it
    size: int
    head: bytes


@dataclass
class _Run:
    """One ended job's ingest: what was found, parsed and recorded per format, dropped per reason."""
    ctx: Any
    jid: str
    command: str = ""                                                           # as the index holds it whole
    found: list[tuple[str, str, str]] = field(default_factory=list)             # (label, format, content)
    copied: list[tuple[str, str, Any, str]] = field(default_factory=list)       # (label, artifact kind, Stored, pod path)
    kept: dict[str, str] = field(default_factory=dict)                          # pod path copied -> its content's hash
    formats: dict[str, list[str]] = field(default_factory=dict)                 # format -> labels parsed
    recorded: dict[str, list[dict]] = field(default_factory=dict)               # format -> events recorded
    dropped: Counter[str] = field(default_factory=Counter)                      # why -> count
    named: dict[str, list[str]] = field(default_factory=dict)                   # why -> the first subjects
    unnamed: set[str] = field(default_factory=set)                              # whys with more subjects than named
    unparsed: list[tuple[str, str, str]] = field(default_factory=list)          # (format, label, why)
    lost: set[str] = field(default_factory=set)                                 # formats something was dropped of
    note: str = ""                                                              # what a pipeline run's end tells the scout
    unanswered: str = ""                                                        # what its run has no full answer of, and why
    failure: str = ""
    run: str = ""                                                               # the pipeline whose run the job is
    own: frozenset[str] = frozenset()                                           # the labels of what that run left

    def read(self) -> None:
        ex, runs = self.ctx.exec, self.ctx.store.runs
        self.command = runs.command_of(self.jid) or ""
        started = runs.started_of(f"{S.JOBS_DIR}/{self.jid}")
        code, out, err = ex.sh(_SURVEY, args=[S.job_file(self.jid, "out"), S.job_file(self.jid, "exit"),
                                              posixpath.join(ex.workspace, "recon"),
                                              str(HEAD_BYTES), str(MAX_FILES),
                                              "" if started is None else S.find_time(started)])
        if code != 0:
            raise ExecError(self.redacted(err.strip())[-200:] or f"exit {code}")
        st = self.ctx.store.state
        # what lies in the directory of another started run is for that run's own job to read
        others = tuple(f"{posixpath.relpath(r.path, ex.workspace)}/" for r in RN.started(st) if r.path and r.job != self.jid)
        files = [f for f in _surveyed(out, ex.workspace) if not f.label.startswith(others)]
        if (run := RN.job(st, self.jid)) is not None:
            under = f"{posixpath.relpath(dirs[0], ex.workspace)}/" if (dirs := PL.run_dirs(run.path)) else _STDOUT
            mine = [f for f in files if f.label == _STDOUT or f.label.startswith(under)]
            self.run, self.own = run.pipeline, frozenset({_NXC_DBS, *(f.label for f in mine)})
            # the run's files oldest first: the last of them to read a port says it
            files = [*reversed(mine), *(f for f in files if f.label not in self.own)]
        digests: set[bytes] = set()
        for f in files:
            fmt = "nxc-logins" if f.label == _STDOUT and names_nxc(self.command) else (
                sniff(f.head) or names_format(self.command, f.head, cut=f.size > len(f.head)))
            if fmt is None:
                continue
            if fmt in AK.kinds():
                self._copy(f, fmt)
            else:
                self._fetch(ex, f, fmt, digests)
        if names_nxc(self.command):
            self._nxc(ex)

    def _fetch(self, ex, f: _File, fmt: str, digests: set[bytes]) -> None:
        try:
            data = MA.read_bytes(ex, _unb64(f.path).decode("utf-8", "replace"), MAX_BYTES)
        except S.OverCap:
            self._unparsed(fmt, f.label, f"larger than {MAX_BYTES >> 20} MiB: not read")
            return
        if data is None:
            self._unparsed(fmt, f.label, "could not be read whole")
            return
        if (digest := hashlib.sha256(data).digest()) in digests:
            return
        digests.add(digest)
        self.found.append((f.label, fmt, data.decode("utf-8", "replace")))

    def _copy(self, f: _File, kind: str) -> None:
        """File `f` of artifact kind `kind` copied out of the pod whole (`artifacts.copy_out`: the cap is on the bytes
        that arrive, not on the size the survey reported); a file the transfer did not keep is told as not parsed."""
        path = _unb64(f.path).decode("utf-8", "replace")
        try:
            stored = MA.copy_out(self.ctx, path, kind)
        except MA.NotCopied as e:
            self._unparsed(kind, f.label, str(e))
            return
        self.kept[path] = stored.hash
        if any(s.hash == stored.hash for _l, _k, s, _p in self.copied):
            return
        if f.label not in self.own and MA.printed(self.ctx, stored, kind):
            self.formats.setdefault(kind, []).append(f.label)
        else:
            self.copied.append((f.label, kind, stored, path))

    def _nxc(self, ex) -> None:
        code, out, err = ex.sh(S.PY_RUN, args=[NXC_QUERY])
        if code == 0:
            self.found.append((_NXC_DBS, "nxc-db", out))
            for label, why in unread(out):
                self._unparsed("nxc-db", label, why)
        else:
            self._unparsed("nxc-db", _NXC_DBS,
                           "no python3 in the pod" if code == 127 else self.redacted(err.strip())[-200:] or f"exit {code}")

    def _unparsed(self, fmt: str, label: str, why: str) -> None:
        self.unparsed.append((fmt, label, why))

    def record(self) -> None:
        """Parse what was found, keep what this session may record and the ledger lacks, apply it event by event."""
        if not self.found and not self.copied:
            return
        ctx = self.ctx
        identity = run_identity(self.command)
        served = served_by(ctx, self.command)
        hosts, held = _HostRows(ctx.store), Held(ctx.store, ctx.actor, ctx.stamp)
        pending: list[tuple[str, dict]] = []

        def keep(fmt: str, label: str, events: list[dict]) -> None:
            if label in self.own:
                events = of_run(events, self.run)
            for ev in prepared(ctx, events, served, partial(self._drop, fmt), hosts, own=True):
                if _out_of_row(ctx, ev):
                    self._drop(fmt, "out-of-row host", ev["host"])
                elif kept := held.news(ev):
                    pending.append((fmt, kept))

        for label, fmt, data in self.found:
            try:
                events = ingest(data, fmt, source=ctx.scope_item or ctx.worker_id, identity=identity,
                                proxied=GW.proxied(ctx.exec.gateway))
            except ValueError as e:                     # not that format after all, or not observations
                self._unparsed(fmt, label, str(e))
                continue
            if fmt == "nxc-logins" and not events:
                continue
            self.formats.setdefault(fmt, []).append(label)
            events = made_by(ctx, served, events)
            if fmt == "nxc-logins":
                ref = login_reference(ctx, self.command)
                events = [{**ev, "job": self.jid, "part": n, "cred": ref} for n, ev in enumerate(events)
                          if not ctx.store.projected(AC.ACCESS).seen(self.jid, n)]
            keep(fmt, label, events)
        for label, kind, stored, path in self.copied:
            rules = AK.kinds()[kind]
            try:
                events, dropped = ([], []) if MA.held(ctx, rules, stored) else MA.selection(
                    ctx, rules, stored, name=path, source=MA.source_text(self.jid, self.command),
                    served=in_scope(ctx.scope, served))
            except ValueError as e:                     # the selection is no observations
                self._unparsed(kind, label, str(e))
                continue
            self.formats.setdefault(kind, []).append(label)
            for why, subjects, n in dropped:
                self._drop(kind, why, subjects, n)
            keep(kind, label, events)
        results = recorded_each(ctx, ctx.store, [ev for _fmt, ev in pending])
        for (fmt, ev), r in zip(pending, results, strict=False):
            if isinstance(r, Refused):
                why = self.redacted(str(r).removeprefix(f"{_subject(ev)}: "))[:160]
                self._drop(fmt, f"refused {_NOUN.get(ev['kind'], 'record')}", f"{_subject(ev)}: {why}")
            else:
                self.recorded.setdefault(fmt, []).append(ev)

    def ended(self, code: int | None) -> None:
        """Record the end of the pipeline's run this job is, if it is one, with its exit `code` and what it left.
        It comes after the parse and the record, so a failure there leaves the run started."""
        st = self.ctx.store
        run = RN.job(st.state, self.jid)
        if run is None or run.status != "started":
            return
        left = run_left.read(self.ctx, run, self.kept, self.found)
        for dropped in left.dropped:
            self._drop(*dropped)
        self.unparsed += left.unparsed
        if left.described is not None:
            self.formats["described"], self.recorded["described"] = left.served, [left.described]
        said = []
        for g in left.silent:
            if g.names:
                said.append(f"{_first(g.hosts)} not asked for {', '.join(g.names)}: {g.why}")
                continue
            said.append(f"{g.why}, each by name in {left.table}" if left.table else g.why)
            said += [f"no result for {_first(g.hosts)}"] if g.hosts else []
        if part := left.in_part:
            said.append(f"{_n(len(part), 'script')} {SA.IN_PART}, cut at the crawl's byte limit: {_first(part)}")
        if said:
            self.unanswered = self.note = f"pipeline {run.pipeline} on {run.seed}: {'; '.join(said)}"
        if (refused := ran(self.ctx, run.pipeline, run.seed, "ended", subject=run.subject, account=run.account,
                           job=self.jid, code=code, table=self.kept[left.table] if left.table else None,
                           path=left.table or run.path, silent=left.silent)) is not None:
            self._drop("pipeline", "refused pipeline run",
                       f"{run.pipeline} on {run.seed}: {self.redacted(str(refused))[:160]}")
        elif code != 0:                  # a run that ended any other way does not settle what its seed owes of it
            self.note = (f"{self.note}\n" if self.note else "") + (
                         f"pipeline {run.pipeline} on {run.seed} ended with "
                         + ("no exit code" if code is None else f"exit {code}")
                         + ": it did not complete and settles nothing; `pipeline_start` runs it again where a session "
                         "may start it")

    def _drop(self, fmt: str, why: str, subject: str, n: int = 1) -> None:
        self.lost.add(fmt)
        self.dropped[why] += n
        names = self.named.setdefault(why, [])
        if len(names) < _NAMED:
            names.append(subject)
        else:
            self.unnamed.add(why)

    @cached_property
    def gated(self) -> bool:
        return self.ctx.store.secret_gated()

    def redacted(self, text: str) -> str:
        """`text` redacted whole (`redact_secret_text`) on a secret-gated engagement, as every text is before it is
        cut."""
        return redact_secret_text(text) if self.gated else text

    def _said(self, fmt: str) -> str:
        """What format `fmt`'s files recorded (`summary`), else whether something of them was dropped or all was
        held."""
        return summary(self.recorded.get(fmt, ())) or ("nothing recorded" if fmt in self.lost else "read, nothing new")

    def line(self) -> str:
        """`ingested: <format> <what it recorded>; …; dropped <count> <why>, …`, or "" when nothing was recognised;
        a why of `_TOLD` followed by its subjects."""
        parts = [f"{fmt} {self._said(fmt)}" for fmt in self.formats]
        parts += [f"{fmt} {self.redacted(label)} not parsed" for fmt, label, _why in self.unparsed]
        if self.dropped:
            parts.append("dropped " + ", ".join(_n(n, why) + (self.redacted(self._subjects(why)) if why in _TOLD else "")
                                                for why, n in self.dropped.items()))
        return "ingested: " + "; ".join(parts) if parts else ""

    def _subjects(self, why: str) -> str:
        return f" ({'; '.join(self.named[why])}{', …' if why in self.unnamed else ''})"

    def journal(self) -> None:
        """One `session` journal entry naming what was recorded, dropped (and why) and not parsed, and the failure; none
        when there is nothing of these to name."""
        parts = [f"{fmt} {', '.join(labels)}: {self._said(fmt)}"
                 for fmt, labels in self.formats.items() if fmt in self.recorded or fmt in self.lost]
        parts += [f"dropped {_n(n, why)}{self._subjects(why)}" for why, n in self.dropped.items()]
        parts += [not_parsed(fmt, label, why, gated=self.gated) for fmt, label, why in self.unparsed]
        parts += [x for x in (self.unanswered, self.failure) if x]
        if parts:
            journal(self.ctx, f"auto-ingest of job {self.jid} ({self.ctx.actor}): " + "; ".join(parts))


# the kinds whose records are kept only as far as they change their row (`Held`), with the fold's word on it
_NEWS = {"directory.upsert": directory_news, "shares.upsert": shares_news}


def _first(hosts: Sequence[str]) -> str:
    return ", ".join(hosts[:_NAMED]) + (", …" if len(hosts) > _NAMED else "")


class Held:
    """The ledger with the records kept so far folded in, for the kinds of `_NEWS`. The store's snapshot is read-only,
    so they are folded into a thawed copy of their sections."""

    def __init__(self, store, actor: str, stamp) -> None:
        self.store, self.actor, self.stamp = store, actor, stamp
        self._snap: tuple[dict, Any] | None = None

    def _copy(self) -> tuple[dict, Any]:
        if self._snap is None:
            st, mp = self.store.snapshot()
            folded = {name for kind in _NEWS for name in TOUCHES[kind]}
            self._snap = ({**st, **{name: thaw(st[name]) for name in folded if name in st}}, mp)
        return self._snap

    def news(self, ev: dict) -> dict | None:
        """`ev` less what changes nothing on its row, None when nothing of it does. One the store refuses for the actor
        is returned whole, so that the store refuses it again and the drop is told."""
        if (news := _NEWS.get(ev["kind"])) is None:
            return ev
        st, mp = self._copy()
        try:
            model = self.store.admitted(st, mp, ev, actor=self.actor, stamp=self.stamp)
        except Refused:
            return ev
        kept = news(st, model, "")
        return None if kept is None else kept.model_dump(exclude={"actor"}, exclude_none=True)


def _out_of_row(ctx, ev: dict) -> bool:
    """Whether `ev` is of a host that is neither the handler's row's own map host as the map will hold it
    (`queries.map_host`'s rule) nor an address that one holds (`rows.machine`)."""
    if ctx.role != "handler" or not ctx.scope_item or ev["kind"] not in ("map.upsert_host", "shares.upsert"):
        return False
    known = RW.host_keyed(ctx.store.map, ev["host"]) or {"host": ev["host"]}
    probe = {**known, "hostnames": sorted({*(known.get("hostnames") or ()), *(ev.get("hostnames") or ())})}
    return (map_host({"hosts": [probe]}, str(ctx.scope_item)) is None
            and not RW.rows_with_hosts(ctx.store.state, ctx.store.map, (str(ctx.scope_item),), (ev["host"],)))


# the fields of an observation that hold a target's texts, which `cut` reads
_TEXTS = {"map.upsert_host": ("tags", "os", "note", "ports", "facts", "guessed"),
          "map.upsert_component": ("tags", "language", "component_kind", "note", "entrypoints", "facts"),
          "directory.upsert": ("users", "groups", "computers", "memberships", "cas", "templates"),
          "shares.upsert": ("shares",)}
# a part of a fact's value as the parsers write it, `label text`, up to the next part (`ingest.web`)
_PART = re.compile(r"(^|, )([a-z][a-z-]*) (.+?)(?=, [a-z][a-z-]* |$)", re.DOTALL)
# a URL a text holds, its server apart from the rest, and what parts the pieces of that, as `ingest.web` encodes it
_URL = re.compile(r"(?<=://)[^\s/?#]+([/?#]\S*)")
_BETWEEN = re.compile(r"([/?#&;=]|%3D)")


def cut(ctx, events: list[dict], drop: Callable[..., None]) -> list[dict]:
    """`events` less the smallest pieces the ledger's secret gate would refuse, as they are where it gates none. How
    many each lost is told to `drop(why, subject, count)`, never the text."""
    if not ctx.store.secret_gated():
        return events
    out = []
    for ev in events:
        gate = _Cut(ctx.store)
        out.append(gate.event(ev))
        if gate.gone:
            drop(_LEFT_OUT, f"{gate.gone} of {_subject(ev)}", gate.gone)
    return out


class _Cut:
    """One observation less its pieces that read as a secret, judged as the ledger's gate judges them, beside the
    targets' names (`EventStore.past_names`); `gone` counts them."""

    def __init__(self, store) -> None:
        self.store, self.gone = store, 0

    def event(self, ev: dict) -> dict:
        ev = dict(ev)
        for k in _TEXTS.get(ev["kind"], ()):
            if isinstance(val := ev.get(k), str):
                ev[k] = self._text(val) or None
            elif isinstance(val, dict):
                ev[k] = {name: kept for name, v in val.items() if (kept := self._text(v))}
            elif val:
                ev[k] = [kept for x in val if (kept := self._item(k, x)) is not None]
        return ev

    def _reads(self, x: Any) -> bool:
        return any(looks_like_secret(s) is not None and looks_like_secret(self.store.past_names(s)) is not None
                   for s in strings(x))

    def _text(self, text: str, label: str = "", left: str = "") -> str:
        """`text`, its URL cut (`_url`), or `left` in its place when it reads as a secret beside its `label` still."""
        before = self.gone
        kept = self._url(text, label)
        if not self._reads(label + kept):
            return kept
        self.gone = before + 1
        return left

    def _url(self, text: str, before: str = "", after: str = "") -> str:
        """`text` with words in place of pieces of the URL it holds, until it reads as no secret between `before` and
        `after`: first the pieces that read as one alone, then the longest."""
        if not self._reads(before + text + after) or (url := _URL.search(text)) is None:
            return text
        pieces = _BETWEEN.split(url[1])
        for n in sorted((n for n in range(0, len(pieces), 2) if pieces[n]),
                        key=lambda n: (not self._reads(pieces[n]), -len(pieces[n]))):
            pieces[n] = EP.URL_SECRET
            self.gone += 1
            kept = text[:url.start(1)] + "".join(pieces) + text[url.end(1):]
            if not self._reads(before + kept + after):
                return kept
        return text

    def _item(self, key: str, x: Any) -> Any:
        """Item `x` of the list `key` as it is, else with its own pieces cut, None when it reads as a secret still."""
        if not self._reads(x):
            return x
        before = self.gone
        kept = self._fact(x) if key == "facts" else self._port(x) if key == "ports" else x
        if self._reads(kept):
            self.gone = before + 1
            return None
        return kept

    def _port(self, x: str | dict) -> str | dict:
        if isinstance(x, str):                       # `PORT/proto:service:product:version:notes`
            port, *texts = x.split(":")
            return ":".join((port, *map(self._text, texts)))
        return {k: v for k, v in x.items() if not isinstance(v, str) or self._text(v)}

    def _fact(self, x: str | dict) -> str | dict:
        if isinstance(x, dict):
            return {**x, "what": self._url(x["what"]), "value": self._value(x["value"])}
        what, eq, rest = x.partition("=")            # as `fold.map.fact_row` parses it
        value, bar, method = rest.partition("|")
        rest = f"{eq}{self._value(value)}{bar}{method}"
        return self._url(what, after=rest) + rest

    def _value(self, value: str) -> str:
        return _PART.sub(lambda m: f"{m[1]}{m[2]} " + ";".join(self._text(t, f"{m[2]} ", EP.SECRET) for t in m[3].split(";")),
                         value)


_NOUN = {"map.upsert_host": "host", "map.upsert_component": "component", "directory.upsert": "domain",
         "shares.upsert": "share host", "inventory.upsert": "asset", "artifact.recorded": "artifact"}


def _subject(ev: dict) -> str:
    return str(ev.get("domain") or ev.get("host") or ev.get("component") or ev.get("asset") or ev["kind"])


# ---------------------------------------------------------------- shared with ingest_file

def not_parsed(fmt: str, label: str, why: str, *, gated: bool) -> str:
    """What did not parse as `fmt` (`label`: a file or a database) and why, the why cut at 300 characters; on a
    secret-gated engagement (`gated`) the label and the why are redacted whole (`redact_secret_text`) before the cut."""
    if gated:
        label, why = redact_secret_text(label), redact_secret_text(why)
    return f"{fmt} {label} not parsed: {why[:300]}"


def prepared(ctx, events: list[dict], served: Iterable[str], drop: Callable[..., None],
             hosts: _HostRows | None = None, *, own: bool = False) -> list[dict]:
    """`events` as the session records them: less what `cut` takes, what the map has and serving hosts out of scope.
    `own`: the caller drops what `_out_of_row` names, so no match moves there. `hosts`: the map as recorded so far."""
    served = list(served)
    hosts = hosts or _HostRows(ctx.store)
    creds: list[dict] | None = None

    def takes(host: str) -> bool:
        return bool(in_scope(ctx.scope, [host])) and not (own and _out_of_row(ctx, {"kind": "map.upsert_host", "host": host}))

    def identity(raw: str) -> str:
        nonlocal creds
        if raw.startswith("user:") and creds is None:
            creds = ctx.store.state.get("cred_approvals") or []
        return resolved(creds or [], raw)
    out = []
    for ev in cut(ctx, placed(events, takes), drop):
        if ev["kind"] == "map.upsert_host":
            if (fresh := hosts.fresh(ev)) is None:
                continue
            ev = fresh
        elif ev["kind"] == "directory.upsert":
            ev = {**ev, "hosts": in_scope(ctx.scope, [*(ev.get("hosts") or ()), *served])}
        elif ev["kind"] == "shares.upsert":
            ev = {**ev, "shares": [{**s, "access": [{**a, "identity": identity(str(a.get("identity") or ""))}
                                                    for a in s.get("access") or ()]}
                                   for s in ev.get("shares") or ()]}
        elif ev["kind"] == "login.seen":
            answers = {answer: {host: accounts for host, accounts in targets.items()
                                if in_scope(ctx.scope, (host,))}
                       for answer, targets in ev["answers"].items()}
            answers = {answer: targets for answer, targets in answers.items() if targets}
            if not answers:
                continue
            ev = {**ev, "answers": answers}
            if ev.get("basis") == "database":
                answers = ctx.store.projected(AC.ACCESS).new_relations(M.LoginSeen.model_validate(ev))
                if not answers:
                    continue
                ev = {**ev, "answers": answers}
        elif ev["kind"] == "inventory.upsert":
            if IV.login_only(ctx.scope, ev["asset"]) is not None:
                drop("login-only host", IV.host(ev["asset"]))
                continue
            ev = {**ev, "scope_item": ctx.scope_item} if ctx.scope_item else ev
        out.append(ev)
    return out


@dataclass
class _Row:
    hostnames: set[str]
    os: str | None
    facts: dict[str, tuple[str, str]]          # what -> (value, method) of the latest fact of that `what`


# a map record setting any of these is never left out (`_HostRows.fresh`); no parser sets one
_OTHER_FIELDS = ("tags", "note", "scope_item", "drop_hostnames")


class _HostRows:
    """The map's host rows as the fold leaves them once the records kept so far are applied: per address its
    hostnames, os and the latest fact of each `what` (`queries.latest_facts`), read from the ledger on first use."""

    def __init__(self, store) -> None:
        self.store = store
        self._rows: dict[str, _Row] | None = None
        self._said: dict[tuple[str, str], dict[tuple[str, str], list[str]]] | None = None

    def _read(self) -> dict[str, _Row]:
        if self._rows is None:
            self._rows = {}
            for h in RW.hosts(self.store.map):
                latest = {f["what"]: (f["value"], f["method"]) for f in latest_facts(h.get("facts") or [])}
                self._rows[h["host"]] = _Row(set(h.get("hostnames") or ()), h.get("os"), latest)
        return self._rows

    def fresh(self, ev: dict) -> dict | None:
        """`ev`, a `map.upsert_host`, less the facts its row holds as the latest of their `what`; None when the rest
        changes nothing on the row. A port always counts as a change, a guessed os only where the row has none."""
        rows = self._read()
        stored = ev["host"] in rows
        row = rows.setdefault(ev["host"], _Row(set(), None, {}))
        facts = []
        for f in ev.get("facts") or ():
            key = _fact_key(f)
            if key is not None and row.facts.get(key[0]) == key[1:]:
                continue
            facts.append(f)
            if key is not None:
                row.facts[key[0]] = key[1:]
        if ev.get("run"):
            facts = self._whole(ev, facts)
        names = set(ev.get("hostnames") or ()) - row.hostnames
        row.hostnames |= names
        os_ = ev.get("os") if ev.get("os") not in (None, "", row.os) else None
        named = f"{row.os or ''} {TG.os_family(row.os) or ''}".lower()
        if os_ and all(word in named for word in os_.lower().split()):      # it says no more than the system the row names
            ev, os_ = {**ev, "os": None}, None
        guess = None if row.os else (ev.get("guessed") or {}).get("os")
        row.os = os_ or row.os
        if stored and not (facts or names or os_ or guess or ev.get("ports") or any(ev.get(k) for k in _OTHER_FIELDS)):
            return None
        return {**ev, "facts": facts}

    def _whole(self, ev: dict, news: list) -> list:
        """The facts to record of `ev`, a run's record. What a run says of a name replaces what it said before
        (`state/scanned.py`), so a name keeps all its facts or, where map and run hold them all, none."""
        if self._said is None:
            self._said = {}
            for host, facts in SC.facts(self.store.map).items():
                for f in facts:
                    self._said.setdefault((host, f["run"]), {}).setdefault((f["what"], f["method"]), []).append(f["value"])
        said, now = self._said.setdefault((ev["host"], ev["run"]), {}), {}
        keyed = [(f, _fact_key(f)) for f in ev.get("facts") or ()]
        for _f, key in keyed:
            if key is not None:
                now.setdefault((key[0], key[2]), []).append(key[1])
        owed = {(k[0], k[2]) for k in map(_fact_key, news) if k is not None} | {k for k, v in now.items() if said.get(k) != v}
        said.update(now)
        return [f for f, key in keyed if key is None or (key[0], key[2]) in owed]


def _fact_key(fact: Any) -> tuple[str, str, str] | None:
    """(what, value, method) of a map record's fact, a spec string or a `FactSpec`, as the fold records it
    (`fold.map.fact_row` of its spec); None when it does not parse (the store refuses it)."""
    try:
        row = fact_row(fact if isinstance(fact, str) else M.FactSpec.model_validate(fact).spec(), None, "medium")
    except (ValidationError, Refused):
        return None
    return row["what"], row["value"], row["method"]


def resolved(creds: list[dict], identity: str) -> str:
    """A share identity as recorded: `user:<account>` becomes the reference of the one credential of `creds` (the
    `cred_approvals` rows) that is of this account, `authenticated` where none or several are; any other stays."""
    if not identity.startswith("user:"):
        return identity
    domain, user = _account(identity[5:])
    refs = {c["cred"] for c in creds if user and c.get("username") and _is_account(c["username"], domain, user)}
    return refs.pop() if len(refs) == 1 else "authenticated"


def _is_account(name: str, domain: str | None, user: str) -> bool:
    """Whether the account name `name` is user `user` of `domain` (None: a domain unknown matches any)."""
    d, u = _account(name)
    return u.casefold() == user.casefold() and (domain is None or d is None or same_domain(domain, d))


def _account(name: str) -> tuple[str | None, str]:
    """(domain, user) of an account name: `DOMAIN\\user` or `DOMAIN/user` (at the first separator), `user@domain` (at
    the last `@`), else a bare user; a domain not named, or blank, is None (unknown)."""
    cut = next((i for i, ch in enumerate(name) if ch in "\\/"), None)
    if cut is not None:
        return name[:cut].strip() or None, name[cut + 1:].strip()
    user, at, domain = name.rpartition("@")
    return (domain.strip() or None, user.strip()) if at else (None, name.strip())


def in_scope(scope, hosts: Iterable[str]) -> list[str]:
    """`hosts` that are single hosts the scope check holds in scope (scope.in or an operator allow), each once and
    lower-cased; none without a scope check."""
    out: list[str] = []
    if scope is None:
        return out
    for raw in hosts:
        h = hostname(str(raw))
        if h and "/" not in h and h not in out and scope.holds(h):
            out.append(h)
    return out


def login_reference(ctx, command: str) -> str:
    """The one credential `command` uses by the account guard's reading, "" for none or several; no file or value is
    read."""
    if ctx.scope is None:
        return ""
    line = walk(command)
    reached = credguard.reached(line, found(line, Reader.EXEC, None, ctx.scope.tlds))
    refs = {c["cred"] for c, _targets in accountguard.used(ctx.store.state, reached)}
    return refs.pop() if len(refs) == 1 else ""


def served_by(ctx, command: str) -> list[str]:
    """The hosts `command` contacts, as the session's scope check reads it, what it only mentions left out
    (unchecked: `prepared` keeps the in-scope ones)."""
    if ctx.scope is None or not command.strip():
        return []
    ips, hosts = found(walk(command), Reader.EXEC, None, ctx.scope.tlds).reached
    return [tok for tok, _net in ips] + list(hosts)


def made_by(ctx, served: Sequence[str], events: list[dict]) -> list[dict]:
    """`events` less the logins of a tool's own database on hosts that are none of `served`, those the job's command names
    by address, range or name. Whoever runs the tool in the pod writes there, the operator too; a login the job's output
    shows is recorded from the output."""
    rows, named = {ev["host"]: ev for ev in events if ev["kind"] == "map.upsert_host"}, {hostname(s) for s in served}

    def names(host: str) -> bool:
        return any(host_matches(host, s) for s in named) or any(
            h and not named.isdisjoint(RW.called(h)) for h in (rows.get(host), RW.host_keyed(ctx.store.map, host)))

    out = []
    for ev in events:
        if ev.get("basis") == "database":
            answers = {answer: kept for answer, at in ev["answers"].items() if (kept := {h: a for h, a in at.items() if names(h)})}
            if not answers:
                continue
            ev = {**ev, "answers": answers}
        out.append(ev)
    return out


def summary(events: Iterable[dict]) -> str:
    """What `events` record, counted, a zero count left out: `2 hosts 5 ports 1 fact 3 components`."""
    evs = list(events)
    hosts = [e for e in evs if e["kind"] == "map.upsert_host"]
    parts = [_counts((sum(e["kind"] == "artifact.recorded" for e in evs), "artifact")),
             _counts((len({e["host"] for e in hosts}), "host"), (_total(hosts, "ports"), "port"),
                     (_total(hosts, "facts"), "fact")),
             _counts((len({e["component"] for e in evs if e["kind"] == "map.upsert_component"}), "component"))]
    domains: dict[str, list[dict]] = {}
    for e in evs:
        if e["kind"] == "directory.upsert":
            domains.setdefault(str(e.get("domain") or "?"), []).append(e)
    parts += [f"{d} {_counts(*((_total(ds, k), noun) for k, noun in _OBJECTS))}".strip() for d, ds in domains.items()]
    if shares := [e for e in evs if e["kind"] == "shares.upsert"]:
        parts.append(f"{_n(_total(shares, 'shares'), 'share')} on {_n(len({e['host'] for e in shares}), 'host')}")
    logins = [e for e in evs if e["kind"] == "login.seen"]
    if logins:
        accounts = {(e["realm"], a) for e in logins for targets in e["answers"].values()
                    for names in targets.values() for a in names}
        targets = {h for e in logins for hosts in e["answers"].values() for h in hosts}
        counts = Counter()
        for e in logins:
            counts.update({answer: sum(map(len, hosts.values())) for answer, hosts in e["answers"].items()})
        parts.append(f"{_n(len(accounts), 'account')} {_n(len(targets), 'host')}: "
                     + ", ".join(f"{n} {answer}" for answer, n in counts.items()))
    parts.append(_counts((sum(e["kind"] == "inventory.upsert" for e in evs), "asset"),
                         (_total([e for e in evs if e["kind"] == "endpoints.read"], "tables"), "known table")))
    return " ".join(p for p in parts if p)


_OBJECTS = (("users", "user"), ("groups", "group"), ("computers", "computer"), ("memberships", "membership"),
            ("cas", "CA"), ("templates", "template"))


def _total(events: list[dict], key: str) -> int:
    return sum(len(e.get(key) or ()) for e in events)


def _n(count: int, noun: str) -> str:
    return f"{count} {noun}" + ("" if count == 1 else "s")


def _counts(*pairs: tuple[int, str]) -> str:
    return " ".join(_n(k, noun) for k, noun in pairs if k)


# ---------------------------------------------------------------- reading the command and the files

def sniff(head: bytes) -> str | None:
    """The `magi.ingest` format or the artifact kind (`magi.ingest.artifacts`) a file's first bytes show, None for
    neither."""
    if head.startswith(ZIP_MAGIC):                    # a local file header: the name's length at 26, the name at 30
        return AK.sniff(head)
    text = head.decode("utf-8", "replace").lstrip("\ufeff \t\r\n")
    if text.startswith("<"):
        return "nmap-xml" if "<nmaprun" in text or "<!DOCTYPE nmaprun" in text else None
    if text.startswith("[") and text[1:].lstrip().startswith("{"):
        if '"template-id"' in text and '"info"' in text:
            return "nuclei-jsonl"
        return "testssl-json" if _TESTSSL.match(text) and '"severity"' in text and '"finding"' in text else None
    if text.startswith("{"):
        return _json_format(text) or AK.sniff(head)       # a JSON object that is no parsed format may be an artifact kind
    if text.split("\n", 1)[0].replace(" ", "").lower().startswith("host,share,privs"):
        return "smbmap-csv"
    if text.startswith(ANONYMOUS):
        return "nxc-anonymous"
    if text.startswith("directory: "):
        return "ldap-anonymous"
    return "ldif" if _LDIF.match(text) else AK.sniff(head)

_FEROX = re.compile(r'\{"type":"(?:configuration|response|statistics)"')
_SSH_AUDIT = re.compile(r'\{\s*"banner"\s*:\s*\{')
_TESTSSL = re.compile(r'\[\s*\{\s*"id"\s*:')


def _json_format(text: str) -> str | None:
    """The format of a file whose first bytes open a JSON object (`sniff`)."""
    if '"commandline"' in text and '"results"' in text:
        return "ffuf-json"
    if '"template-id"' in text and '"info"' in text:
        return "nuclei-jsonl"
    if '"status_code"' in text and '"input"' in text and '"failed"' in text:
        return "httpx-json"
    if _FEROX.match(text) and ('"wordlist"' in text or '"original_url"' in text):
        return "feroxbuster-json"
    if '"request":{' in text and '"endpoint"' in text:
        return "katana-jsonl"
    if '"Certificate Authorities"' in text or '"Certificate Templates"' in text:
        return "certipy-json"
    if _SSH_AUDIT.match(text) and '"compression"' in text:
        return "ssh-audit-json"
    if text.startswith('{"kind":"') and '"filename":"' in (first := text.split("\n", 1)[0]) and '"severity":"' in first:
        return "jsluice-secrets"
    if text.startswith('{"default-logins":['):
        return "nuclei-default-logins"
    if text.startswith('{"scripts_of":"'):
        return "script-requests"
    if text.startswith('{"reply":'):
        return "crawl-replies"
    if text.startswith('{"tenant-of":'):
        return "tenant-answers"
    if text.startswith('{"mail-of":'):
        return "mail-answers"
    if '"target"' in text and '"credentials"' in text:
        return "enum4linux-ng-json"
    if text.startswith('{"host":') and '"resolver":[' in text:
        return "dnsx-json"
    if text.startswith(('{"timestamp":', '{"host":')) and '"probe_status":' in text and '"port":' in text:
        return "tlsx-json"
    return "naabu-json" if text.startswith(('{"ip":', '{"host":')) and '"port":' in text else None



def names_format(command: str, head: bytes, *, cut: bool) -> str | None:
    """The program of `NAME_LISTS` that wrote a file of hostnames, one a line. A list does not say who wrote it: None
    where `command` runs neither program or both. `cut`: the last line of `head` is not whole, and is not read."""
    lines = head.decode("utf-8", "replace").removeprefix("\ufeff").split("\n")
    names = [s for line in (lines[:-1] if cut else lines) if (s := line.strip())]
    if not names or not all(name_key(s) for s in names) or len(ran := _programs(command) & NAME_LISTS) != 1:
        return None
    return next(iter(ran))


def names_nxc(command: str) -> bool:
    """Whether a simple command of `command` names nxc or netexec (as its program or a word of it: `proxychains4
    nxc`)."""
    return not _programs(command).isdisjoint(_NXC)


def _programs(command: str) -> set[str]:
    """The programs and words of program the simple commands of `command` name, by basename in lower case."""
    return {posixpath.basename(w).lower() for c in walk(command).runs() or [] for w in c.words[command_start(c.words):]}


def run_identity(command: str) -> str | None:
    """The identity a smbmap or enum4linux-ng run in `command` used: `user:<account>`, `guest`, or `anonymous` for a run
    with no user (a null session); None when `command` runs neither."""
    for words in (c.words[command_start(c.words):] for c in walk(command).runs() or []):
        at = next((i for i, w in enumerate(words) if posixpath.basename(w).lower() in _RUNS_AS), None)
        if at is None:
            continue
        args = words[at + 1:]
        user = _option(args, _USER_OPTS)
        if not user:
            return "anonymous"
        domain, name = _account(user)
        if name.casefold() == "guest":
            return "guest"
        given = _option(args, _RUNS_AS[posixpath.basename(words[at]).lower()])
        return f"user:{given}\\{user}" if given and domain is None else f"user:{user}"
    return None


def _option(args: list[str], opts: tuple[str, ...]) -> str | None:
    """The value the last of the options `opts` in `args` gives (`-u x`, `-ux`, `--user=x`); None when none does."""
    value = None
    for i, a in enumerate(args):
        name, eq, rest = a.partition("=")
        if a in opts and i + 1 < len(args):
            value = args[i + 1]
        elif eq and name in opts:
            value = rest
        elif a[:2] in opts and len(a) > 2 and not a.startswith("--"):
            value = a[2:]
    return value


def _surveyed(out: str, workspace: str) -> list[_File]:
    """The files `_SURVEY` printed, one a line: `out` or `file`, the path, the size, the head; path and head in
    base64."""
    files = []
    for line in out.splitlines():
        kind, _, rest = line.partition("\t")
        path, size, head = (rest.split("\t") + ["", "", ""])[:3]
        if kind in ("out", "file") and size.isdigit():
            shown = _unb64(path).decode("utf-8", "replace")
            label = _STDOUT if kind == "out" else posixpath.relpath(shown, workspace)
            files.append(_File(label, path, int(size), _unb64(head)))
    return files


def _unb64(text: str) -> bytes:
    try:
        return base64.b64decode(text.strip())
    except (binascii.Error, ValueError):
        return b""
