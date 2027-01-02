"""What a rendered document says before an adapter words it: the selection, the order, the numbering and the
reproductions.

Grouped by `pattern` an entry is a ledger finding with its occurrences; grouped by `instance` it is one occurrence. Its
rows are the occurrences and the entry points a review holds. An instance whose own draft no review holds is listed for
the entry points it carries and counts for nothing itself.

Entries stand demonstrated first, then by severity, proof grade, asset and ledger id, and are numbered in that order: an
id is a place in this selection, never the ledger's. A reproduction's commands come from the ledger alone, since a
worker can rewrite the pod's copy of a job's script."""
from __future__ import annotations

from collections.abc import Iterator, Sequence
from dataclasses import dataclass
from typing import Literal

from magi.engagement.profile import Audience
from magi.state import engagement_rules as ER
from magi.state import not_tested as NT
from magi.state import paths as P
from magi.state import rank as RK
from magi.state import report as RP
from magi.state.findings import (
    HOLDS,
    accepted,
    entry_points,
    grade_of,
    observed,
    own_severity,
    proof_grade,
    ranked_findings,
    severity_rank,
    shortfall,
)
from magi.state.models import PROOF_SHOWS, SEVERITIES
from magi.state.rows import pod_key, pod_path
from magi.state.runs import Runs, left_by
from magi.state.tracks import host_of

PREFIX = "V"                         # a rendered finding's id: PREFIX-<its place in the selection>
HITS_SAID = 5                        # the hits one account of a refused document names; the rest are counted
NAME_SAID = 80                       # the characters such an account prints of one name or one heading
Group = Literal["pattern", "instance"]


@dataclass(frozen=True)
class Selection:
    """Which findings a document holds and how it lists them."""
    min_severity: str | None = None     # the lowest severity included; None: every accepted finding, an unrated one too
    min_grade: str | None = None        # the lowest proof grade included; None: also a finding without a checked proof
    group: Group = "pattern"            # one entry per root cause (`pattern`) or per occurrence (`instance`)
    audience: Audience = "client"

    def __post_init__(self) -> None:
        if self.min_severity is not None and self.min_severity not in SEVERITIES:
            raise ValueError(f"min_severity {self.min_severity!r} is not one of {', '.join(SEVERITIES)}")
        if self.min_grade is not None and self.min_grade not in PROOF_SHOWS:
            raise ValueError(f"min_grade {self.min_grade!r} is not one of {', '.join(PROOF_SHOWS)}")

    @property
    def words(self) -> str:
        """The selection in one clause, as a document states it."""
        what = (f"accepted findings rated {self.min_severity} or higher" if self.min_severity
                else "every accepted finding")
        proof = f" whose proof is graded {self.min_grade} or better" if self.min_grade else ""
        return f"{what}{proof}, one entry per {'root cause' if self.group == 'pattern' else 'occurrence'}"

    @property
    def tag(self) -> str:
        """The selection in a file name: its thresholds and `by-instance`, joined by `-`; '' for every accepted
        finding, one entry per root cause."""
        return "-".join(p for p in (self.min_severity, self.min_grade, "by-instance" if self.group == "instance" else "")
                        if p)

    def why_out(self, severity: str | None, grade: str | None) -> str | None:
        """Why a finding or occurrence rated `severity` whose best proof grade is `grade` is outside the selection;
        None when it is in."""
        if self.min_severity is not None and severity_rank(severity) > SEVERITIES.index(self.min_severity):
            return f"rated below {self.min_severity}"
        if self.min_grade is not None and (grade is None
                                           or PROOF_SHOWS.index(grade) < PROOF_SHOWS.index(self.min_grade)):
            return f"proof below {self.min_grade}"
        return None


@dataclass(frozen=True)
class Step:
    """One command of a reproduction, as the ledger holds it."""
    label: str      # what the command is in the proof
    job: str
    command: str


@dataclass(frozen=True)
class Row:
    """One record of an entry, under its rendered id."""
    id: str
    rec: dict
    enters: str | None      # the occurrence it is an entry point of, None for an occurrence
    holds: bool             # False: an instance listed only for the entry points it carries
    where: str
    steps: tuple[Step, ...]
    issued: bool = False    # the harness issued the marker of its proof

    @property
    def severity(self) -> str | None:
        return own_severity(self.rec) if self.holds else None

    @property
    def grade(self) -> str | None:
        return proof_grade(self.rec) if self.holds else None

    @property
    def observed(self) -> str:
        return observed(self.rec) if self.holds else ""

    @property
    def marker(self) -> str | None:
        """The text the proof's output holds, for a row whose reproduction is printed."""
        return (self.rec.get("proof") or {}).get("marker") if self.steps else None


@dataclass(frozen=True)
class Entry:
    """One numbered finding of a document."""
    id: str
    ledger: str                 # its finding's ledger id, or its occurrence's when grouped by instance
    finding: dict
    rows: tuple[Row, ...]
    severity: str | None
    lead: str                   # the finding's first entry, which prints its report text
    siblings: tuple[str, ...]   # the other entries of the finding

    @property
    def counted(self) -> list[dict]:
        return [r.rec for r in self.rows if r.holds]

    @property
    def grade(self) -> str | None:
        return grade_of(self.counted)

    @property
    def demonstrated(self) -> bool:
        return self.grade == "effect"

    @property
    def shortfall(self) -> str:
        return shortfall(self.counted)

    @property
    def observed(self) -> str:
        return next((r.observed for r in self.rows if r.observed), "")

    @property
    def text(self) -> dict[str, str]:
        return RP.text_of(self.finding)

    @property
    def occurrences(self) -> list[Row]:
        return [r for r in self.rows if r.enters is None]

    @property
    def ways(self) -> list[Row]:
        return [r for r in self.rows if r.enters is not None]


@dataclass(frozen=True)
class Report:
    """A selection of one ledger, ordered and numbered."""
    selection: Selection
    state: dict
    entries: tuple[Entry, ...]
    left_out: tuple[tuple[str, str | None, str | None, str], ...]   # accepted: ledger id, severity, best grade, why out
    ids: dict[str, str]             # ledger finding id -> the id of its first entry
    inventory: tuple[dict, ...]     # by asset; empty for a client
    ranking: RK.Ranking | None      # the list of hosts; None for a client
    left: NT.NotTested
    paths: P.Paths                  # the ends the run reached, with the steps that led there
    rules: ER.Told | None = None    # the rules of engagement; None for the internal document

    @property
    def shown(self) -> list[Entry]:
        return [e for e in self.entries if e.demonstrated]

    @property
    def apart(self) -> list[Entry]:
        return [e for e in self.entries if not e.demonstrated]

    @property
    def slug(self) -> str:
        """The engagement's slug, an internal name of its own."""
        return self.state["engagement"]["slug"]

    @property
    def numbering(self) -> dict[str, str]:
        """Every rendered id of the document -> the ledger id it stands for."""
        return {**{e.id: e.ledger for e in self.entries},
                **{r.id: str(r.rec["id"]) for e in self.entries for r in e.rows}}

    @property
    def owed(self) -> list[str]:
        """The ledger ids of the findings in the selection without report text, in document order."""
        return list(dict.fromkeys(str(e.finding["id"]) for e in self.entries if not e.text))

    def rendered(self, ledger_id: str) -> str | None:
        """The id of the entry that holds ledger record `ledger_id` (a finding, an instance or an entry point); None
        when the selection holds none."""
        if ledger_id in self.ids:
            return self.ids[ledger_id]
        return next((e.id for e in self.entries for r in e.rows if str(r.rec["id"]) == ledger_id), None)


@dataclass(frozen=True)
class Hit:
    """One internal name (`state/internal_names.py`) and where a document holds it."""
    entry: str      # the rendered id of the finding it is under, "" outside any
    kind: str
    text: str
    where: str      # the part of the entry or the document: `title`, `observed`, `reproduction step 2`

    def __str__(self) -> str:
        return f"{self.entry or 'the document'}, {_cut(self.where)}: {self.kind} {_cut(self.text)}"


def _cut(text: str) -> str:
    """`text` as an account of a hit prints it: its first NAME_SAID characters."""
    return text if len(text) <= NAME_SAID else f"{text[:NAME_SAID]}…"


def _counted(items: Sequence[str]) -> list[str]:
    """`items` as an account names them: the first HITS_SAID, then how many more."""
    return [*items[:HITS_SAID], *([f"and {len(items) - HITS_SAID} more"] if len(items) > HITS_SAID else [])]


def said(hits: Sequence[Hit]) -> str:
    """`hits` in one line: the first names, each with its entry and parts, and how many more; '' for none."""
    places: dict[tuple[str, str, str], list[str]] = {}
    for h in hits:
        where = places.setdefault((h.entry or "the document", h.kind, _cut(h.text)), [])
        where += [_cut(h.where)] if _cut(h.where) not in where else []
    return "; ".join(_counted([f"{entry}: {kind} {text} ({', '.join(where)})"
                               for (entry, kind, text), where in places.items()]))


def listed(hits: Sequence[Hit]) -> list[str]:
    """`hits` one to a line, each with its entry and its part: the first, then how many more."""
    return _counted(list(dict.fromkeys(map(str, hits))))


def some(names: Sequence[str]) -> str:
    """`names` (paths, files) in one line under the same bounds: the first, each cut, then how many more."""
    return "; ".join(_counted([_cut(n) for n in names]))


class RefusedDocument(ValueError):
    """The text of a refused document was asked for: a client's document that holds an internal name has none."""


@dataclass(frozen=True)
class Rendered:
    """One rendered document. Read it by `text`, which raises for a refused one."""
    view: str                           # `engagement.profile.View`
    body: str
    ids: dict[str, str]                 # each rendered id it uses -> the ledger id it stands for
    owed: tuple[str, ...] = ()          # the report text the ledger lacks for it
    withheld: tuple[Hit, ...] = ()      # what a client's document left out, which it says at each place
    refused: tuple[Hit, ...] = ()       # the internal names it would still hold; any refuses it

    @property
    def text(self) -> str:
        """The document's Markdown; `RefusedDocument` for a refused one."""
        if self.refused:
            raise RefusedDocument(f"{self.name} is refused: {self.why}")
        return self.body

    @property
    def why(self) -> str:
        """What a refused document holds, in one line (`said`); '' when it is not refused."""
        return said(self.refused)

    @property
    def name(self) -> str:
        """The name a refusal calls the document by."""
        return f"{self.view}.md"


# ---------------------------------------------------------------- reproduction

class Commands:
    """The commands of an engagement's jobs as a reproduction prints them, each read once from the ledger."""

    def __init__(self, runs: Runs) -> None:
        self._runs = runs
        self._seen: dict[str, str | None] = {}

    def of(self, job: str) -> str | None:
        """The command of `job`; None for a job the ledger never saw start."""
        if job not in self._seen:
            self._seen[job] = self._runs.command_of(job)
        return self._seen[job]

    def _step(self, label: str, job: str) -> Step | None:
        command = self.of(job)
        return None if command is None else Step(label, job, command)

    def writer(self, proof: dict) -> str | None:
        """The job that left the evidence file a proof cites with the content its check read; None when the ledger names
        none."""
        key, sha = pod_key(str(proof.get("ref") or "")), proof.get("digest")
        if key is None or not sha:
            return None
        return left_by(self._runs.writes_of(pod_path(key)), str(sha))

    def steps(self, rec: dict) -> tuple[Step, ...]:
        """The reproduction of record `rec`: the control its proof names, if the ledger saw that job start, then the
        command whose output holds the marker. Empty without a checked proof that names a job of the ledger."""
        proof = rec.get("proof") or {}
        if rec.get("proof_state") != "checked":
            return ()
        job = str(proof.get("ref")) if proof.get("kind") == "exec_marker" else self.writer(proof)
        if job is None or (shows := self._step("the command whose output shows it", job)) is None:
            return ()
        before = str(proof.get("before") or "")
        first = self._step("the control, whose output does not show it", before) if before else None
        return (shows,) if first is None else (first, shows)

    def issued(self, rec: dict) -> bool:
        """Whether the harness issued the marker that record `rec`'s proof cites."""
        marker = (rec.get("proof") or {}).get("marker")
        return bool(marker) and self._runs.marker_issued(str(marker))


# ---------------------------------------------------------------- selection, order, numbering

@dataclass(frozen=True)
class _Unit:
    """An entry before it is numbered."""
    finding: dict
    places: tuple[tuple[dict, bool, tuple[dict, ...]], ...]     # as `_places` gives them
    at: int                          # the place of its first occurrence in the finding
    whole: bool                      # every occurrence of the finding (pattern), not one of them (instance)

    @property
    def counted(self) -> list[dict]:
        return [r for occ, own, ways in self.places for r in (*((occ,) if own else ()), *ways)]

    @property
    def severity(self) -> str | None:
        if self.whole:
            return self.finding.get("severity")
        return min((own_severity(r) for r in self.counted), key=severity_rank, default=None)

    @property
    def ledger_id(self) -> str:
        return str(self.finding["id"] if self.whole else self.places[0][0]["id"])


def _places(f: dict) -> list[tuple[dict, bool, tuple[dict, ...]]]:
    """Accepted finding `f`'s own draft, then each instance that a review holds or that has an entry point a review
    holds: the occurrence, whether its own draft holds, and those entry points."""
    out = []
    for occ in (f, *(f.get("instances") or ())):
        own = occ is f or occ["status"] == HOLDS
        ways = tuple(e for e in entry_points(occ) if e["status"] == HOLDS)
        if own or ways:
            out.append((occ, own, ways))
    return out


def _units(st: dict, group: Group) -> Iterator[_Unit]:
    for f in ranked_findings(st):
        if not accepted(f):
            continue
        places = _places(f)
        if group == "pattern":
            yield _Unit(f, tuple(places), 0, True)
        else:
            yield from (_Unit(f, (p,), n, False) for n, p in enumerate(places))


def _order(u: _Unit) -> tuple:
    grade = grade_of(u.counted)
    return (grade != "effect", severity_rank(u.severity), -(PROOF_SHOWS.index(grade) + 1 if grade else 0),
            u.finding.get("affected") or u.finding.get("scope_item") or "", str(u.finding["id"]), u.at)


def _where(f: dict, rec: dict, *, way: bool) -> str:
    """Where record `rec` of finding `f` is, as a table names it: its page or route, else its row's asset, with the
    other hosts the flaw was confirmed on. `way`: it is an entry point."""
    if way:
        return str(rec.get("path") or "-")
    at = (f.get("affected") or host_of(f.get("scope_item") or "") if rec is f
          else rec.get("path") or host_of(rec.get("scope_item") or "") or f.get("affected"))
    return str(at or "-") + (f" (also {sequence(hosts)})" if (hosts := rec.get("hosts")) else "")


def _rows(u: _Unit, eid: str, commands: Commands) -> tuple[Row, ...]:
    out = []
    for k, (occ, own, ways) in enumerate(u.places, 1):
        oid = f"{eid}.{k}" if u.whole else eid
        out.append(Row(oid, occ, None, own, _where(u.finding, occ, way=False), commands.steps(occ) if own else (),
                       commands.issued(occ)))
        out += [Row(f"{oid}.e{n}", w, oid, True, _where(u.finding, w, way=True), commands.steps(w), commands.issued(w))
                for n, w in enumerate(ways, 1)]
    return tuple(out)


def build(st: dict, runs: Runs, selection: Selection, *, inventory: tuple[dict, ...],
          ranking: RK.Ranking | None, left: NT.NotTested, paths: P.Paths, rules: ER.Told | None = None) -> Report:
    """The report `selection` makes of the ledger state `st`; `runs`: the ledger's run tables, which hold the
    commands."""
    units, out = [], []
    for u in _units(st, selection.group):
        grade = grade_of(u.counted)
        if (why := selection.why_out(u.severity, grade)) is None:
            units.append(u)
        else:
            out.append((u.ledger_id, u.severity, grade, why))
    units.sort(key=_order)
    width = max(2, len(str(len(units))))
    commands = Commands(runs)
    ids: dict[str, str] = {}
    of_finding: dict[str, list[str]] = {}
    numbered = [(f"{PREFIX}-{n:0{width}d}", u) for n, u in enumerate(units, 1)]
    for eid, u in numbered:
        ids.setdefault(str(u.finding["id"]), eid)
        of_finding.setdefault(str(u.finding["id"]), []).append(eid)
    entries = tuple(Entry(eid, u.ledger_id, u.finding, _rows(u, eid, commands), u.severity,
                          ids[str(u.finding["id"])], tuple(x for x in of_finding[str(u.finding["id"])] if x != eid))
                    for eid, u in numbered)
    return Report(selection, st, entries, tuple(out), ids, inventory, ranking, left, paths, rules)


def sequence(items: Sequence[str]) -> str:
    """`items` as a sentence lists them: `a`, `a and b`, `a, b and c`."""
    return items[0] if len(items) == 1 else ", ".join(items[:-1]) + " and " + items[-1] if items else ""
