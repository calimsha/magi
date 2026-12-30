"""The deliverable set (GLOSSARY: Deliverable set) and the one audit of a text that leaves.

A set is `analysis.md`, then the kind of work's `deliverables` in order. The reporter writes an entry with a template;
an entry with a view is rendered from the ledger. A per-finding entry gives each candidate finding a report of its own,
`<dir>/<finding id>.md`. A candidate is an accepted finding rated at least `deliverable.min_severity` whose id names a
file that no other document has. The other accepted findings are the appendix.

A document's name is its path under `/workspace` in the pod and under the engagement directory. A written document for a
client holds no internal name (`held`). An audited text (`audited`) leaves only when `leak` finds no secret and no value
of a registered credential in it."""
from __future__ import annotations

import posixpath
import re
from base64 import b64encode
from collections.abc import Callable, Collection, Iterable, Iterator, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, NamedTuple
from urllib.parse import unquote

from magi.fileio import write_atomic
from magi.redaction import MIN_LITERAL_SECRET, ORDINARY_WORDS, is_name, secrets_in
from magi.state.findings import accepted, ranked_findings
from magi.state.models import SEVERITIES
from magi.state.secret_gate import recorded_creds, shown_cred

from .layout import ANALYSIS_FILE
from .models import Deliverable, ProvidedCredential, SecretUnreadable
from .profile import PLATFORM_FIELD, Audience, DeliverableDoc, WorkProfile
from .render import AUDIENCE, PROSE, Hit, scrub

if TYPE_CHECKING:
    from magi.state import EventStore

EVIDENCE_MAX_BYTES = 16 * 1024 * 1024   # the most bytes of an evidence file shipped or of a credential's file read
LINES_MAX = 50          # up to so many lines of a credential's file are values of their own; a longer file is a dump
POD_ROOT = "/workspace"          # where the reporter writes the set in the pod
# A finding id that names a report file: letters and digits in words joined by one `.`, `_` or `-` (F-001), so the
# name never leaves its directory and is never hidden.
_FINDING_FILE = re.compile(r"[A-Za-z0-9]+(?:[._-][A-Za-z0-9]+)*")
OVERTAKEN = "> **NOT CURRENT**: after this text was written, the severity or the acceptance of a finding changed.\n\n"


@dataclass(frozen=True)
class Doc:
    """One document of a set."""
    name: str                       # its path under /workspace in the pod and under the engagement dir
    template: str | None            # its template under content/work/<kind>/ (None: analysis.md and a view have none)
    finding: str | None = None      # a per-finding report: its finding's id
    view: str | None = None         # rendered from the ledger as this view (`profile.View`), never written by a session
    audience: Audience = field(kw_only=True)   # whom it is for

    @property
    def pod_path(self) -> str:
        return f"{POD_ROOT}/{self.name}"

    @property
    def written_for_client(self) -> bool:
        return self.view is None and self.audience == "client"

    @property
    def reviewed(self) -> bool:
        """Whether a close-out review judges it: only a document that holds the reporter's text has an author to
        review."""
        return self.view is None or self.view in PROSE


@dataclass(frozen=True)
class DeliverableSet:
    docs: tuple[Doc, ...]
    appendix: tuple[dict, ...] = ()         # a per-finding set: the accepted findings without a report of their own
    index: Doc | None = None                # a per-finding set: the document listing its reports and the appendix

    @property
    def names(self) -> tuple[str, ...]:
        return tuple(d.name for d in self.docs)

    @property
    def written(self) -> tuple[str, ...]:
        """The names of the documents a reporter writes."""
        return tuple(d.name for d in self.docs if d.view is None)


def audience_of(e: DeliverableDoc) -> Audience:
    """Whom the documents of entry `e` are for. A written one that names no audience is a client's."""
    return AUDIENCE[e.view] if e.view is not None else e.audience or "client"


def _fixed_files(work: WorkProfile) -> set[str]:
    """The file names (no directory) of the set's documents that are not per-finding reports."""
    return {posixpath.basename(f) for f in (ANALYSIS_FILE, *(e.file for e in work.deliverables if not e.per))}


def _report_file(fid: str, taken: set[str]) -> str | None:
    """The file name of finding `fid`'s report, None when its id names no file or repeats a fixed one (`taken`)."""
    name = f"{fid}.md"
    return name if _FINDING_FILE.fullmatch(fid) and name not in taken else None


def candidates(work: WorkProfile, settings: Deliverable, st: dict) -> tuple[list[dict], list[dict]]:
    """(the candidate findings, the other accepted findings), each in report order (module docstring)."""
    rated = SEVERITIES[:SEVERITIES.index(settings.min_severity) + 1]
    taken = _fixed_files(work)

    def takes(f: dict) -> bool:
        return f.get("severity") in rated and _report_file(str(f["id"]), taken) is not None
    kept = [f for f in ranked_findings(st) if accepted(f)]
    return [f for f in kept if takes(f)], [f for f in kept if not takes(f)]


def deliverable_set(work: WorkProfile, settings: Deliverable, st: dict) -> DeliverableSet:
    """The set an engagement of kind `work` has with the ledger state `st`; `settings`: its `deliverable` section."""
    docs, appendix = [Doc(ANALYSIS_FILE, None, audience="internal")], []
    for e in work.deliverables:
        if e.per is None:
            docs.append(Doc(e.file, e.template, view=e.view, audience=audience_of(e)))
            continue
        cands, appendix = candidates(work, settings, st)
        template = (e.template or "").replace(PLATFORM_FIELD, settings.platform)
        docs += [Doc(f"{e.file}/{f['id']}.md", template, str(f["id"]), audience=audience_of(e)) for f in cands]
    per = work.per_finding
    index = next(d for d in docs if d.name == per.index) if per is not None else None
    return DeliverableSet(tuple(docs), tuple(appendix), index)


def set_shape(work: WorkProfile) -> str:
    """The set's documents as `magi engagement kinds` and a new brief name them."""
    return ", ".join([ANALYSIS_FILE, *(f"{e.file}/<finding id>.md per candidate finding" if e.per else e.file
                                       for e in work.deliverables)])


def _is_report(work: WorkProfile, name: str) -> bool:
    """`name` is a per-finding report of a set of kind `work`, `<dir>/<finding id>.md`, whatever the ledger holds
    now."""
    head, _, file = name.rpartition("/")
    pf = work.per_finding
    return (pf is not None and head == pf.file and file.endswith(".md")
            and _report_file(file.removesuffix(".md"), _fixed_files(work)) is not None)


def is_set_name(work: WorkProfile, name: str) -> bool:
    """Whether a set of kind `work` may hold document `name`. A promoted report counts after its finding stopped being a
    candidate."""
    return (name == ANALYSIS_FILE or any(e.file == name for e in work.deliverables if not e.per)
            or _is_report(work, name))


def audience(work: WorkProfile, name: str) -> Audience:
    """Whom the document `name` of a set of kind `work` is for. A name the kind gives no document is a client's."""
    if name == ANALYSIS_FILE:
        return "internal"
    fixed = next((e for e in work.deliverables if not e.per and e.file == name), None)
    entry = fixed or (work.per_finding if _is_report(work, name) else None)
    return "client" if entry is None else audience_of(entry)


def naming(work: WorkProfile, names: Iterable[str], findings: Collection[str]) -> list[str]:
    """Those of the documents `names` that may say something of one of `findings`: all but the reports of others."""
    return [n for n in names if not _is_report(work, n) or posixpath.basename(n).removesuffix(".md") in findings]


def overtaken(text: str) -> str:
    return text if text.startswith(OVERTAKEN) else OVERTAKEN + text


def finding_files(f: Mapping) -> tuple[str, str]:
    """Where the text of finding or instance `f` is: the promoted file under the engagement directory, and the draft's
    pod path. Both are "" when the ledger records no file."""
    art = f.get("draft") or f.get("container_artifact") or f.get("artifact") or ""
    return (f"findings/{posixpath.basename(art)}", art if art.startswith("/") else f"{POD_ROOT}/{art}") if art else ("", "")


def rewrite(eng_dir: Path, to: Mapping[str, Callable[[str], str]]) -> tuple[list[str], list[str]]:
    """Replace each regular file `to` names under `eng_dir` by what its function makes of the text. Returns the names
    replaced, and those that could not be, each with why."""
    changed, failed = [], []
    for name, made in to.items():
        p = eng_dir / name
        if p.is_symlink() or not p.is_file():
            continue
        try:
            write_atomic(p, made(p.read_text()), mode=p.stat().st_mode & 0o777)
            changed.append(name)
        except OSError as e:
            failed.append(f"{name} ({e.strerror or e})")
    return changed, failed


def held(audience: Audience, text: str, slug: str) -> tuple[Hit, ...]:
    """The internal names a written document for `audience` holds and may not. The operator's document may hold any."""
    return scrub.hits(text, {}, slug) if audience == "client" else ()


class Value(NamedTuple):
    """A registered credential's value, or a part of it, as the audit compares it. It goes in no event, log or
    message."""
    whose: str
    ref: str
    text: str
    needles: tuple[str, ...]       # what a longer text is searched for, none for a value that would match ordinary text


class Values(NamedTuple):
    held: tuple[Value, ...]
    unread: tuple[str, ...]        # the provided secret files, as engagement.yaml names them, not read or not decoded
    opaque: tuple[str, ...]        # the provided secret files that are not text, which no text check can hold
    lost: tuple[str, ...]          # the recorded credentials whose pod file gave nothing; a `ref:` id names no file
    whole: tuple[str, ...]         # the credentials of more than LINES_MAX lines, compared as one value
    unsearched: tuple[str, ...]    # the credentials that a longer text is not searched for, in whole or in part


class Leak(NamedTuple):
    """What keeps a text back."""
    what: str
    ref: str = ""       # the credential whose value it is, "" for what only the detector found


def audited(audience: Audience, st: EventStore) -> bool:
    """Whether a text for `audience` has to pass the audit. Where secrets are not gated, the operator's own documents
    may quote a credential."""
    return audience == "client" or st.secret_gated()


def _needles(value: str, username: str | None) -> tuple[str, ...]:
    """What a longer text is searched for to find `value`: itself, its base64 and that of a `Basic` header, each without
    padding. None for a short value or an ordinary word, which would match ordinary text."""
    if len(value) < MIN_LITERAL_SECRET or value.lower() in ORDINARY_WORDS:
        return ()
    return value, *(b64encode(x.encode()).decode().rstrip("=") for x in (value, f"{username or ''}:{value}"))


def _line_words(line: str) -> list[str]:
    """The parts of a credential file's `line` that can be a secret. A header or a setting beside them is left out, so
    that it keeps no text back."""
    if re.search(r"\s", line):
        return secrets_in(line)
    return [line] if line and not re.fullmatch(r"\[.*\]", line) else []


def _values(whose: str, ref: str, text: str, username: str | None) -> list[Value]:
    """The values of a credential whose file holds `text`: the whole text, and the parts of each line of a file of two
    to LINES_MAX lines. The `username`, with its domain or without, is no value."""
    lines = text.splitlines()
    names = (username, (username or "").rsplit("\\", 1)[-1])
    parts = [(ref, text), *((f"{ref}, line {n}", word) for n, x in enumerate(lines, 1) if 1 < len(lines) <= LINES_MAX
                            for word in _line_words(x.strip()))]
    return [Value(whose, at, v, _needles(v, username)) for at, v in parts if v and not any(is_name(v, name) for name in names)]


def credential_values(provided: Sequence[ProvidedCredential], eng_dir: Path, st: Mapping,
                      read: Callable[[Sequence[str]], Sequence[bytes | None]]) -> Values:
    """The values of every credential registered in ledger state `st`, whatever its approval, read now. `read` gives the
    content of the pod files that references name, None for one it cannot give."""
    unread: list[str] = []
    opaque: list[str] = []
    texts: list[tuple[str, str, str | None, str | None]] = []       # whose, reference, text, username
    for pc in provided:
        v = None
        try:
            v = pc.value(eng_dir)
            opaque += [pc.secret_file] if v is None else []
        except SecretUnreadable:
            unread.append(pc.secret_file)
        texts.append(("a provided credential's value", pc.ref, v, pc.username))
    given = {pc.ref for pc in provided}
    found = {shown_cred({"cred": ref})[0]: user for ref, user in recorded_creds(st).items() if ref not in given}
    files = dict(zip(found, read(list(found)), strict=True)) if found else {}
    texts += [("a recorded credential's value", ref, None if data is None else data.decode(errors="replace").strip(),
               found[ref]) for ref, data in files.items()]
    held = {ref: _values(whose, ref, text or "", user) for whose, ref, text, user in texts}
    return Values(tuple(v for values in held.values() for v in values), tuple(unread), tuple(opaque),
                  lost=tuple(ref for ref, data in files.items() if data is None),
                  whole=tuple(ref for _whose, ref, text, _user in texts if len((text or "").splitlines()) > LINES_MAX),
                  unsearched=tuple(ref for ref, values in held.items() if not values or not all(v.needles for v in values)))


_ESCAPED = re.compile(r"\\([!-/:-@\[-`{-~])")         # as Markdown escapes, and JSON commonly


def _readings(text: str) -> Iterator[str]:
    """`text` as a value may stand in it: as written, percent-decoded, and without the backslash before punctuation."""
    yield text
    if "%" in text:
        yield unquote(text)
    if "\\" in text:
        yield _ESCAPED.sub(r"\1", text)


def leak(text: str, st: EventStore, values: Values) -> Leak | None:
    """What an `audited` text holds that may not leave, None for nothing. The detector is asked only where secrets are
    gated; a credential's value is looked for on every engagement."""
    if st.secret_gated() and (hit := st.literal_secret(text)) is not None:
        return Leak(hit)
    return next((Leak(v.whose, v.ref) for reading in _readings(text) for whole in (reading.strip(),) for v in values.held
                 if v.text == whole or any(n in reading for n in v.needles)), None)


def promoted(work: WorkProfile, eng_dir: Path) -> list[str]:
    """The names of the set's documents promoted to `eng_dir`, in set order, the per-finding reports by name. A link is
    none."""
    out = []
    for name in (ANALYSIS_FILE, *(e.file for e in work.deliverables)):
        p = eng_dir / name
        if work.per_finding is not None and name == work.per_finding.file:
            found = p.iterdir() if p.is_dir() and not p.is_symlink() else ()
            out += sorted(f"{name}/{x.name}" for x in found
                          if x.is_file() and not x.is_symlink() and _is_report(work, f"{name}/{x.name}"))
        elif p.is_file() and not p.is_symlink():
            out.append(name)
    return out
