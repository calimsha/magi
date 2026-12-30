"""A finding's proof, checked by the harness (docs/architecture/worker-tools.md, "A finding's proof"): does the job's
output, the evidence file or the exchange a worker cites hold its marker? `checked` never says that the claim is true.

- A pod file is read by the confined reader, which follows no link, and searched here: the marker never reaches the pod.
- A job's output is held to the digest that the first wait to see the job ended recorded, an evidence file to the one
  that the end of the job that wrote it recorded. One with no such digest, or changed since, is only claimed.
- Content that a `write_file` of the engagement wrote is only claimed, wherever a job copied or moved it.
- Of an exchange the answer is searched. The digest is of a copy kept where neither the pod nor the gateway writes.
- A checked proof stays held to its digest (`changed`)."""
from __future__ import annotations

import contextlib
import hashlib
import posixpath
import re
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any, NamedTuple

from magi.exec import gateway as G
from magi.exec import service as S
from magi.exec import web_history as WH
from magi.exec.scope import ScopeCheck
from magi.exec.service import ExecError, ExecService
from magi.state import EventStore
from magi.state import models as M
from magi.state.findings import lead_origin
from magi.state.runs import EVIDENCE_WRITE, Runs, left_by

from .refusal import ToolRefused

_EVIDENCE = re.compile(r"(?:/workspace/)?(evidence(?:/[A-Za-z0-9._@+-]+)+)")
PROOF_MAX = 256 * 1024 * 1024   # bytes of a file a proof is checked in or held to: a larger one is not read


class _Scan(NamedTuple):
    """What the pod holds at a file a proof names. `state`: `-` nothing, `!` no regular file reached without a link, `>`
    more than PROOF_MAX bytes, `+` read, with its sha256 and whether it holds the marker."""
    state: str
    digest: str = ""
    hit: bool = False


def _scan(ex: ExecService, path: str, marker: str | None = None) -> _Scan:
    """`_Scan` of pod file `path`, streamed once into its sha256 and searched for `marker`. ExecError when the pod or
    the file could not be read."""
    digest, hit, tail, seen = hashlib.sha256(), False, b"", 0
    want = marker.encode() if marker else b""
    keep = max(0, len(want) - 1)                # the bytes of a chunk a marker split across chunks may start in
    try:
        with contextlib.closing(ex.stream_file(path, limit=PROOF_MAX)) as stream:
            for chunk in stream:
                seen += len(chunk)
                if seen > PROOF_MAX:
                    return _Scan(">")
                digest.update(chunk)
                if want and not hit:
                    hit = want in chunk or want in tail + chunk[:keep]
                    tail = (tail + chunk[-keep:])[-keep:] if keep else b""
    except S.NoFile:
        return _Scan("-")
    except S.ExecRefused:
        return _Scan("!")
    return _Scan("+", digest.hexdigest(), hit)


@dataclass(frozen=True)
class Outcome:
    state: str                      # `checked`, or `claimed` with the reason in `note`
    digest: str | None = None
    note: str | None = None         # claimed: why; checked: what an `effect` the harness could not verify lacks
    grade: str | None = None        # checked: what the proof shows (`models.ProofShows`)
    stream: str | None = None       # checked, a job's output: the file that held the marker (`models.JobStream`)

    @property
    def words(self) -> str:
        """The outcome as a tool reply reads it: `checked (effect)`, `checked (accepted — <what is missing>)`,
        `claimed — <why>`."""
        if self.state == "checked":
            return f"checked ({self.grade}{f' — {self.note}' if self.note else ''})"
        return self.state + (f" — {self.note}" if self.note else "")


def _claimed(note: str) -> Outcome:
    return Outcome("claimed", note=note[:300])


def _evidence_path(ref: str, workspace: str) -> str | None:
    """`ref` as a path under the pod's workspace `evidence/` directory, or None when it is not a plain
    evidence/<file>."""
    m = _EVIDENCE.fullmatch(ref.strip())
    if m is None or any(seg in (".", "..") for seg in m.group(1).split("/")):
        return None
    return f"{workspace}/{m.group(1)}"


_OWN_OUTPUT = "a proof is a command's output: cite the job (kind: exec_marker), or have the command write the file"


def _writer(runs: Runs, paths: set[str], sha: str) -> tuple[str | None, str]:
    """(the job that left it, "") for the evidence file at pod `paths` whose content is `sha`, or (None, why no command
    of the engagement left it). A `write_file` after the start of the last job to write it makes it the worker's."""
    rows = sorted((r for p in paths for r in runs.writes_of(p)), key=lambda r: r["id"])
    if not rows:
        return None, f"is there, but no command of this engagement wrote it ({_OWN_OUTPUT})"
    last = rows[-1]
    started = runs.first_id("job_start", f"{S.JOBS_DIR}/{last['summary']}") if last["tool"] == EVIDENCE_WRITE else None
    if started is None or any(r["tool"] == "write_file" and r["id"] > started for r in rows):
        return None, f"was written with write_file, not by a command ({_OWN_OUTPUT})"
    if last["digest"] != sha:
        return None, f"changed after job {last['summary']} wrote it"
    return left_by(rows, sha), ""


def _no_effect(proof: M.FindingProof, ex: ExecService, runs: Runs, started: int | None) -> str | None:
    """Why the harness cannot grade checked `proof` an `effect`; None when it can. `started`: the transcript id of the
    proof's command. That the control asked the same thing is the reviewer's to judge."""
    b = proof.before
    if b is None:
        return "it needs `before`: the job of the control, the same thing asked first, whose output does not hold the marker"
    if not S.JOB_ID_RE.fullmatch(b):
        return f"before {b!r} is not a job id"
    job = f"{S.JOBS_DIR}/{b}"
    if not runs.indexed("job_start", job):
        return f"no exec or job_start call of this engagement ran as job {b} (before)"
    recorded, ended = runs.digest_of(job), runs.ended_id(job)
    if recorded is None or ended is None:
        return f"job {b} ended unobserved: job_wait it"
    if started is None or ended >= started:
        return f"job {b} had not ended before the proof's command started: `before` is the control, run first"
    now = [_scan(ex, f"{job}.{ext}", proof.marker) for ext in ("out", "err")]
    if any(s.hit for s in now):
        return f"the marker is already in the output of {b}: the control shows the same, so the flaw gave nothing"
    if any(s.state == ">" for s in now):
        return f"the output of {b} is larger than {PROOF_MAX >> 20} MiB and was not read"
    if " ".join(s.digest or "-" for s in now) != recorded:
        return f"the output of {b} changed after it ended"
    return None


def _graded(proof: M.FindingProof, digest: str, stream: str | None, no_effect: Callable[[], str | None]) -> Outcome:
    """Checked `proof` with its grade: what its worker says it shows, `reached` when it says nothing. An `effect` that
    the harness cannot verify (`no_effect`: why, None when it does) is graded `accepted`, the note saying why."""
    shows = proof.shows or "reached"
    if shows != "effect":
        return Outcome("checked", digest, grade=shows, stream=stream)
    if (why := no_effect()) is None:
        return Outcome("checked", digest, grade="effect", stream=stream)
    return Outcome("checked", digest, note=f"effect not shown: {why}"[:300], grade="accepted", stream=stream)


def _held(proof: M.FindingProof, ex: ExecService, runs: Runs, recorded: str | None, sha: str, cited: str,
          stream: str | None) -> Outcome:
    """The outcome of `proof`, whose marker is in the file at `cited`, its content `sha`. `recorded`: the digests of the
    output that the first wait to see an `exec_marker`'s job ended recorded, None for an evidence file."""
    name = posixpath.basename(cited)
    if recorded is not None and sha not in recorded.split(" "):
        return _claimed(f"{name} changed after job {proof.ref} ended")
    if runs.hand_written(sha):
        return _claimed(f"{name} holds what a write_file wrote ({_OWN_OUTPUT})")
    writer = proof.ref
    if proof.kind == "evidence_file":
        writer, why = _writer(runs, {cited}, sha)
        if writer is None:
            return _claimed(f"{proof.ref} {why}")
    started = runs.first_id("job_start", f"{S.JOBS_DIR}/{writer}")
    return _graded(proof, sha, stream, lambda: _no_effect(proof, ex, runs, started))


def _answered(found: G.Exchange, marker: str) -> tuple[bool, str]:
    """Whether the answer of `found` holds `marker`, and what of it could not be searched, "" for nothing."""
    if (answer := found.answer) is None:
        return False, "no answer is kept"
    want = marker.encode()
    return want in answer.head or want in (answer.read or b""), answer.lacks


def _exchange(proof: M.FindingProof, store: EventStore, holds: Callable[[str], bool]) -> Outcome:
    """The check of an `exchange` pointer, of a host the session's scope reader `holds`."""
    try:
        found = WH.opened(store, proof.ref, holds)
    except WH.Unread as e:
        return _claimed(str(e))
    hit, lacks = _answered(found, proof.marker)
    if not hit:
        return _claimed(f"the marker is not in the answer of exchange {found.id}" + (f" ({lacks})" if lacks else ""))

    def no_effect() -> str | None:
        if proof.before is None:
            return "it needs `before`: the exchange of the control, the same thing asked first, whose answer does not hold the marker"
        try:
            control = WH.opened(store, proof.before, holds)
        except WH.Unread as e:
            return str(e)
        there, unread = _answered(control, proof.marker)
        if there:
            return f"the marker is already in the answer of {control.id}: the control shows the same, so the flaw gave nothing"
        if unread or control.answer is None:
            return f"the answer of {control.id} was not read whole: {unread}"
        if control.answer.t >= found.asked.t:
            return f"exchange {control.id} had not ended before the proof's was sent: `before` is the control, run first"
        G.hold(store.dir, control)
        return None
    return _graded(proof, G.hold(store.dir, found), None, no_effect)


def check(proof: M.FindingProof, ex: ExecService, store: EventStore, scope: ScopeCheck | None) -> Outcome:
    """The check of one proof. Of a job's `.out` and `.err` the first that holds the marker is the one held from then
    on. ExecError when the pod could not be read: nothing was learned either way."""
    if "\n" in proof.marker or "\r" in proof.marker:
        return _claimed("the marker spans lines: cite one line of the output")
    if proof.kind == "exchange":
        if scope is None:
            return _claimed("this engagement has no scope check: the history is read only for the hosts it holds in scope")
        return _exchange(proof, store, scope.reader(store).holds)
    recorded, runs = None, store.runs
    files: list[tuple[str | None, str]]        # (of a job's output the stream, the file) in the order they are read
    if proof.kind == "exec_marker":
        if not S.JOB_ID_RE.fullmatch(proof.ref):
            return _claimed(f"ref {proof.ref!r} is not a job id: cite the `[job <id>` an exec result starts with")
        job = f"{S.JOBS_DIR}/{proof.ref}"
        if not runs.indexed("job_start", job):
            return _claimed(f"no exec or job_start call of this engagement ran as job {proof.ref}")
        if (recorded := runs.digest_of(job)) is None:
            return _claimed(f"job {proof.ref} ended unobserved: job_wait it, then cite it")
        root = posixpath.basename(S.JOBS_DIR)
        files = [(s, f"{job}.{s}") for s in M.JOB_STREAMS]
    else:
        path = _evidence_path(proof.ref, ex.workspace)
        if path is None:
            return _claimed(f"ref {proof.ref!r} is not an evidence/<file> path")
        files = [(None, path)]
        root = "evidence"
    large = False
    for stream, cited in files:
        held = _scan(ex, cited, proof.marker)
        if held.hit:
            return _held(proof, ex, runs, recorded, held.digest, cited, stream)
        large = large or held.state == ">"
    return _claimed(f"the marker is not in {' or '.join(f.rsplit('/', 1)[-1] for _s, f in files)}, or it is no "
                    f"regular file inside {root}/ reached with no symbolic link"
                    + (f" (one is larger than {PROOF_MAX >> 20} MiB and was not read)" if large else ""))


def _shown_by(ident: str) -> str:
    return f'web_history(id="{ident}")'


def held_in(proof: Mapping[str, Any]) -> str | None:
    """Where the check of recorded `proof` found its marker, as a reviewer is told to read it: a pod file of the job's
    output, or the call that shows an exchange; None for an evidence file."""
    if proof.get("kind") == "exchange":
        return _shown_by(proof["ref"])
    return f"{S.JOBS_DIR}/{proof['ref']}.{proof['stream']}" if proof.get("stream") else None


def control_in(proof: Mapping[str, Any]) -> str | None:
    """Where the output of the control `proof` names (`before`) is, as a reviewer is told to read it; None for a proof
    that names none."""
    if proof.get("before") and proof.get("kind") == "exchange":
        return _shown_by(proof["before"])
    return f"{S.JOBS_DIR}/{proof['before']}.out and .err" if proof.get("before") else None


def changed(proof: Mapping[str, Any], ex: ExecService, d: Path) -> str | None:
    """What changed under recorded, checked `proof` since its check, as a `finding.proof` note says it; None when
    nothing did or the file is gone, which leaves the proof as it was. ExecError when the pod could not be read."""
    ref = str(proof["ref"])
    if proof["kind"] == "exchange":
        now = G.held_digest(d, ref)
        return None if now in (None, proof["digest"]) else f"the kept copy of exchange {ref} changed after the proof was checked"
    if proof["kind"] == "exec_marker":
        file, root, what = held_in(proof), posixpath.basename(S.JOBS_DIR), f"the .{proof['stream']} of job {ref}"
    else:
        file, root, what = _evidence_path(ref, ex.workspace), "evidence", ref.strip()
    if file is None or (now := _scan(ex, file)).state == "-" or now.digest == proof["digest"]:
        return None
    return (f"{what} changed after the proof was checked"
            + (f": it is no regular file inside {root}/ now" if now.state == "!" else ""))[:300]


def floor_covers(floor: str, severity: str | None) -> bool:
    """A finding rated `severity` needs a checked proof under `floor` (the lowest severity that does; `off`: none)."""
    return floor != "off" and severity in M.SEVERITIES[:M.SEVERITIES.index(floor) + 1]


_RECORD_AGAIN = ("Re-run the step that shows it with exec (or save its output under evidence/), then call record_finding "
                 "again with proof={kind: exec_marker, ref: <the job id of that exec>, marker: <a line the output "
                 "shows>} (or kind: evidence_file, ref: evidence/<file>; or kind: exchange, ref: <an id of web_history>).")


def _unproven(outcome: Outcome | None) -> str:
    return "it cites no proof" if outcome is None else f"its proof is only claimed ({outcome.note})"


def floor_refusal(floor: str, severity: str, outcome: Outcome | None) -> ToolRefused:
    return ToolRefused(f"a {severity} finding needs a checked proof on this engagement (proof floor: {floor}) and "
                       f"{_unproven(outcome)}. {_RECORD_AGAIN}")


def lead_refusal(lead: dict[str, Any], outcome: Outcome | None) -> ToolRefused:
    """The refusal of a record that would make `lead` a finding (`fold.findings.claimed_lead`) without a checked proof
    (`outcome`: the check of the proof it cites, None when it cites none): nothing is recorded."""
    return ToolRefused(f"this draft's flaw is lead {lead['id']} on your host, {lead_origin(lead)}: "
                       "a lead becomes a finding only with a proof "
                       f"this run checked, and {_unproven(outcome)}. {_RECORD_AGAIN}")


def look_refusal(lead: str | None, outcome: Outcome | None) -> ToolRefused:
    """The refusal of a finding of a picked host's scout, on `lead` or on what no lead names, without a checked
    proof."""
    return ToolRefused(f"a look shows what it claims: {f'lead {lead}' if lead else 'what you met'} becomes a finding only with a proof this "
                       f"run checked, and {_unproven(outcome)}. {_RECORD_AGAIN}")


def read_failure(e: ExecError) -> ToolRefused:
    return ToolRefused(f"the proof could not be checked (the pod did not answer: {str(e)[:160]}): nothing was "
                       "recorded — call record_finding again")
