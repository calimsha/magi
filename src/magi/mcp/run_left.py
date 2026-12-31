"""What the run of a pipeline left in the pod once its job ended (`read`). Of what it reads it keeps only the tables of
known endpoints itself; `mcp/autoingest.py` records and tells the rest."""
from __future__ import annotations

import posixpath
import re
from collections import Counter
from collections.abc import Callable, Iterator, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlsplit

from magi.addresses import host_of, network
from magi.engagement import artifacts as AF
from magi.engagement import endpoints as EP
from magi.exec import pipelines as PL
from magi.exec import service as S
from magi.ingest import ingest
from magi.ingest.table import KIND as TABLE
from magi.ingest.web import json_lines, value_text
from magi.redaction import redact_secret_text
from magi.state import access as AC
from magi.state import artifacts as SA
from magi.state import models as M
from magi.state import pipeline_runs as RN
from magi.state import rank as RK
from magi.state import replies as RP
from magi.state import rows as RW
from magi.state import tracks as TR
from magi.state.fold.map import fact_rows

from . import artifacts as MA

DESCRIBED = 8                                 # the API descriptions read of one listing's run
_NAME = re.compile(r"[A-Za-z0-9_-]+(?:\.[A-Za-z0-9]+)?")           # of a file a run's index names

File = Callable[[str], str]     # the text of a file of the run's work directory, "" for one the pod cannot give


@dataclass
class Left:
    """What `read` found of one run."""
    table: str | None = None                                             # its pod path; None: the ledger keeps none
    silent: list[M.Silent] = field(default_factory=list)                 # the hosts the run's result says nothing of
    in_part: list[str] = field(default_factory=list)                     # the scripts read in part
    described: dict[str, Any] | None = None                              # the endpoints its API descriptions list
    served: list[str] = field(default_factory=list)                      # the URLs of those descriptions
    dropped: list[tuple[str, str, str]] = field(default_factory=list)    # (format, why, subject)
    unparsed: list[tuple[str, str, str]] = field(default_factory=list)   # (format, label, why)


def read(ctx, run: RN.Run, kept: Mapping[str, str], found: Sequence[tuple[str, str, str]]) -> Left:
    """What `run` left. `kept`: pod path -> digest of the artifacts the ledger keeps of its job; `found`: the files
    parsed, each as (label, format, content)."""
    left, p, dirs = Left(), PL.load_pipelines().get(run.pipeline), PL.run_dirs(run.path)
    file: File = lambda name: (_text(ctx, posixpath.join(dirs[1], name)) or "") if dirs else ""
    if p is not None and dirs:
        if p.table is not None and (a := _table(ctx, kept.get(path := posixpath.join(dirs[0], p.table), ""))) is not None:
            left.table = path
            left.silent += _unanswered(a)
            left.in_part += _in_part(a)
        if p.described is not None:
            _described(ctx, run, posixpath.join(dirs[1], "described"), left)
        if "sends_login" in p.uses:
            _logins(run, posixpath.join(dirs[1], "templates"), file, left)
        if "asks_first" in p.uses:
            left.silent += _left_out(file)
        if "sends_login" in p.uses or any(s.login for s in p.steps):
            left.silent += _withheld(ctx, file)
    left.silent += _last_look(ctx, run, file, found)
    return left


def _text(ctx, path: str) -> str | None:
    """The text of pod file `path`; None when the pod cannot give it or it is over `EP.BYTES`."""
    try:
        data = MA.read_bytes(ctx.exec, path, EP.BYTES)
    except S.OverCap:
        return None
    return None if data is None else data.decode("utf-8", "replace").removeprefix("\ufeff")


def _table(ctx, digest: str) -> AF.Artifact | None:
    """The table the ledger keeps under `digest`."""
    held = SA.find(ctx.store.state, digest)
    return (AF.open_artifact(ctx.store.dir, held["hash"], held["kind"], held["name"])
            if held is not None and held["kind"] == TABLE.name else None)


def _unanswered(a: AF.Artifact) -> Iterator[M.Silent]:
    """The hosts of table `a` that no third party answered for. Its columns `answered` and `unanswered` hold the
    parties that gave a line's host a full answer and those that did not, joined by commas."""
    if not {"answered", "unanswered"} <= {*a.columns()}:
        return
    rows = [row for _n, row in a.rows()]
    counts = Counter(who for row in rows for who in row["unanswered"].split(",") if who)
    hosts = [r["host"] for r in rows if not r["answered"]]
    if counts or hosts:
        parties = ", ".join(f"{who} for {n} name{'s' * (n > 1)}" for who, n in counts.items())
        yield M.Silent(cause="unanswered", hosts=hosts, parties=parties[:M.PARTIES_MAX])


def _in_part(a: AF.Artifact) -> list[str]:
    """The scripts table `a` says were read in part (`artifacts.IN_PART`), each by where it was served."""
    return [value_text(redact_secret_text(f"{row.get('origin') or row['host']}{row['path']}"))
            for _n, row in a.rows() if row.get("state", "").startswith(SA.IN_PART)]


def _left_out(file: File) -> Iterator[M.Silent]:
    """The hosts a scan by a list of names left out, or asked for a part of the list alone (`exec/programs/asks_first.py`)."""
    if unseen := file(PL.UNSEEN).split():
        yield M.Silent(cause="walled", hosts=unseen)
    if ruled := [*dict.fromkeys(filter(None, map(host_of, file(PL.RULED).split())))]:
        yield M.Silent(cause="dots", hosts=ruled, names=file(PL.DOT_NAMES).split())


def _withheld(ctx, file: File) -> Iterator[M.Silent]:
    """The hosts the run did not log in to as an account, by the account and why (`pipelines.WITHHELD`); of a range those the map holds."""
    of: dict[tuple[str, str], dict[str, None]] = {}
    for cause, at, name in (x for line in file(PL.WITHHELD).splitlines() if len(x := line.split("\t")) == 3 and x[0] in M.SILENT):
        host = at if network(at) is not None else host_of(at) or at
        inside = [h["host"] for h in RW.hosts(ctx.store.map) if AC.meet((h["host"],), (host,))] if network(host) is not None else []
        of.setdefault((cause, name), {}).update(dict.fromkeys(inside or [host]))
    for (cause, name), hosts in of.items():
        yield M.Silent.model_validate({"cause": cause, "hosts": [*hosts], "names": [f"a login as {name}"]})


def _last_look(ctx, run: RN.Run, file: File, found: Sequence[tuple[str, str, str]]) -> Iterator[M.Silent]:
    """The hosts that refused, when asked again at the end of `run` (`pipelines.AGAIN`), the page they had answered
    with, and those that look failed to ask: every one it was to ask, when a line of it does not parse."""
    at = posixpath.relpath(posixpath.join(run.path or ctx.exec.workspace, PL.AGAIN), ctx.exec.workspace)
    refused, failed = dict[str, None](), dict[str, None]()
    for fmt, line in ((fmt, line) for label, fmt, data in found if label == at for line in data.splitlines()):
        try:
            refused |= dict.fromkeys(e["host"] for e in ingest(line, fmt)
                                     if any((w := RP.web(f["what"], f["value"])) is not None and w.status in RK.refusing()
                                            for f in fact_rows(M.MapUpsertHost.model_validate(e))))
            failed |= dict.fromkeys(host_of(str(x.get("url"))) or "" for x in json_lines(line, fmt) if x.get("failed"))
        except ValueError:
            failed |= dict.fromkeys(filter(None, map(host_of, file(PL.FILES["again"]).split())))
    if refused:
        yield M.Silent(cause="turned", hosts=[*refused])
    if unlooked := [h for h in failed if h not in refused]:
        yield M.Silent(cause="unlooked", hosts=unlooked, names=[RN.ANSWERED_PAGE])


def _described(ctx, run: RN.Run, kept: str, left: Left) -> None:
    """Keep the endpoints that the API descriptions and GraphQL schemas under `kept` list, as one reading of the run.
    Only a 200 of the run's own host is read, and its URL is shown with its secrets redacted on every engagement."""
    # a line a reply: its file, the status, the URL
    lines = [line.split("\t") for line in (_text(ctx, posixpath.join(kept, "index.tsv")) or "").splitlines()]
    replies = [(line[0], line[2]) for line in lines if len(line) == 3 and _NAME.fullmatch(line[0]) and line[1] == "200"
               and host_of(line[2]) == TR.hostkey(run.row)]
    served: list[tuple[str, str, dict]] = []           # (the URL as shown, what names its endpoints, their tables)
    for n, (name, url) in enumerate(replies):
        shown = value_text(redact_secret_text(url.partition("?")[0]))
        try:
            if n >= DESCRIBED:
                raise MA.NotCopied(f"past the first {DESCRIBED}")
            if (text := _text(ctx, posixpath.join(kept, name))) is None:
                raise MA.NotCopied(f"cut, gone or larger than {EP.BYTES >> 20} MiB")
            if tables := EP.tables(EP.described(url, text)):
                served.append((shown, (f"served as {run.account} at " if run.account else "served") + urlsplit(shown).path, tables))
        except (MA.NotCopied, ValueError) as e:
            left.dropped.append(("described", "unread API description", f"{shown}: {e}"))
    left.described, unkept = MA.known(ctx, f"served {run.row} {run.subject} {run.account}", [x[1:] for x in served])
    left.dropped += [("described", "unread API description", f"{served[n][0]}: {why}") for n, _at, why in unkept]
    left.served = [x[0] for x in served]


def _logins(run: RN.Run, templates: str, file: File, left: Left) -> None:
    """The nuclei templates that did not run: those picked (`picked.txt`, paths under `templates`) that the reading
    took out (`logins.txt`, paths in the pod), and default logins no scan tries; and why that reading failed."""
    unread, logins, picked, untried = (file(name).strip() for name in ("unread.txt", "logins.txt", "picked.txt", "untried.txt"))
    if unread:
        left.unparsed.append(("templates", run.pipeline, unread[-200:]))
    left.dropped += [("templates", "login-sending or unjudged template", posixpath.basename(path)) for path in sorted(
        {posixpath.join(templates, x) for x in picked.splitlines()} & {*logins.splitlines()})]
    left.dropped += [("templates", "default-login template not to be tried", line) for line in untried.splitlines()]
