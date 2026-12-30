"""The findings as readers see them: the findings and the leads, their report order and one-line forms, the
grades of their proofs, the instances and entry points a review holds, the deliverable reviews with their
rounds, and which row a finding is about. A row that still owes its proof is a lead and no finding, so nothing
here that lists, ranks or counts findings holds one.

A finding's row in the snapshot carries no instances, which are kept in a table of their own, but a summary of
them (`instance_summary`: `summarize`), which every fold that changes an instance keeps (`instance_added`,
`editing`)."""
from __future__ import annotations

import re
from collections import Counter
from collections.abc import Iterable, Iterator, Mapping, Sequence
from collections.abc import Set as AbstractSet
from typing import Any, Self

from .models import PROOF_SHOWS, SEVERITIES
from .rows import find
from .text import cut, short_name
from .tracks import host_of, lead_slug, track_key

PENDING, HOLDS, DETACHED = "pending", "holds", "detached"   # an instance's or entry point's (`models.InstanceStatus`)
CONFIRMED_SEVERITIES = ("critical", "high")                   # the ratings whose accept owes a confirmation
CONFIRMED, LOWERED = "confirmed", "lowered"                   # a confirmation's outcome (`finding.confirmation`)
LEAD = "lead"                                                 # a lead's review state (`models.FindingReview`)
PATH_SEVERITIES = ("critical", "high")                        # the ratings of a lead or finding a gated step serves
# The fact of a gate that names the lead or finding its step serves (`path_refusal`): `gate_request`'s `finding`, and
# the one a capability gate names its finding by (`capability.FACT`).
PATH_FACT = "finding"
FINDING_ID = re.compile(r"F-(\d+)")                           # a finding's id, as the store allocates it


def is_lead(f: dict) -> bool:
    """Whether findings row `f` is a lead: a claim whose proof is owed."""
    return f.get("review") == LEAD


def findings(st: dict) -> list[dict]:
    """The findings, in the order the ledger recorded them: every row of its findings section but the leads."""
    return [f for f in st.get("findings") or [] if not is_lead(f)]


def leads(st: dict) -> list[dict]:
    """The leads, in the order the ledger recorded them."""
    return [f for f in st.get("findings") or [] if is_lead(f)]


def lead_name(f: Mapping[str, Any]) -> str:
    """The short name of findings row `f`, a lead or the finding it became (`text.short_name`)."""
    return short_name(f.get("title") or "", (f.get("lead_by") or {}).get("name"))


def by_origin(every: list[dict]) -> tuple[list[dict], list[dict]]:
    """Leads `every` split by origin: those an import brought, then those recorded in this run (`handed`)."""
    return [f for f in every if not handed(f)], [f for f in every if handed(f)]


def handed(f: dict) -> bool:
    """Whether findings row `f` began as a lead recorded in this run (`lead.add`, by a session, the planner or the
    operator): its `lead_by` says by whom and what they saw. An imported one has `lead_from`."""
    return bool(f.get("lead_by"))


def lead_origin(f: dict) -> str:
    """Where lead `f` comes from, in words: the record of the ledger the planner handed it from, the row and session of
    this run that recorded it, or the engagement and finding an import took it from."""
    if by := f.get("lead_by"):
        if source := by.get("source"):
            return f"handed by the planner from {source}"
        return f"recorded by {by['row']} (session {by['session']})"
    return f"imported from {f.get('lead_from') or 'another engagement'}"


CLAIM_SHOWN, SAW_SHOWN = 300, 600      # characters of a lead's claim, and of what its recorder saw, in a list of leads


def fmt_lead(f: dict) -> str:
    """One lead on one line, its texts cut: the stage and the row that work it hold them whole. An imported one is shown
    with the severity its own engagement rated it (`there`), since this one has not proven it."""
    if by := f.get("lead_by"):
        return "%s [%s] %s %r%s; %s, which saw: %s" % (
            f["id"], f"for {by['for_class']}" if by.get("for_class") else "lead, picked" if by.get("picked") else "lead", f.get("scope_item") or "-",
            cut(f.get("title") or "", CLAIM_SHOWN), f": site {f['fix_site']}" if f.get("fix_site") else "", lead_origin(f),
            cut(by["saw"], SAW_SHOWN))
    flaw = [f"root cause {f['root_cause']}"] if f.get("root_cause") else []
    if f.get("fix_site"):
        flaw.append(f"fix site {f['fix_site']}")
    if pre := f.get("preconditions"):
        flaw.append("preconditions: " + "; ".join(pre))
    return "%s [%s there] %s %r: %s; from %s" % (f["id"], f.get("severity"), f.get("affected") or f.get("scope_item") or "-",
                                                 f.get("title"), ", ".join(flaw) or "-", f.get("lead_from") or "-")


def accepted(f: dict) -> bool:
    """Whether finding `f`'s review accepted its draft."""
    return f.get("review") == "accept"


def review_pending(f: dict) -> bool:
    """Whether finding `f`'s draft awaits its review."""
    return f.get("review") == "pending"


def needs_revision(f: dict) -> bool:
    """Whether finding `f`'s review asked for a revision."""
    return f.get("review") == "revise"


def own_severity(f: dict) -> str | None:
    """The rating of finding `f`'s own draft: `draft_severity` once it has instances or entry points, else its severity."""
    return f.get("draft_severity", f.get("severity"))


def rated_by(f: dict) -> list[str]:
    """The reviewers whose accept the rating of finding `f` rests on: its own draft's, and that of each record it
    holds that is rated as high as it is. `f` carries its instances (`instance_records`)."""
    return [r["reviewer"] for r in (f, *(r for r in holding(f) if r["severity"] == f["severity"])) if r.get("reviewer")]


def unconfirmed(f: dict) -> bool:
    """Whether finding `f` owes a confirmation: its own draft is accepted at high or critical and no second
    review has confirmed or lowered it since the verdict that accepted it."""
    return accepted(f) and own_severity(f) in CONFIRMED_SEVERITIES and not f.get("confirmation")


def confirmation_word(f: dict) -> str:
    """What finding `f`'s confirmation says beside its verdict: `confirmed by <binding>` or `lowered by <binding>`
    (the outcome alone when no binding was recorded), '' when it has none."""
    if not (outcome := f.get("confirmation")):
        return ""
    return f"{outcome} by {f['confirmer']}" if f.get("confirmer") else str(outcome)


def path_refusal(st: dict, si: str, fid: object) -> str | None:
    """Why `fid` names no lead or finding on a high or critical path of row `si` (ADR-0039). The gate policy
    asks again at each gate pass: a rating lowered or a rejection since the ask takes the path away."""
    f = find(st.get("findings") or [], "id", fid) if isinstance(fid, str) else None
    if f is None:
        return f"{fid!r} names no lead or finding of the ledger: name one of your row by its own id (F-NNN)"
    at = f.get("scope_item") or ""
    if si not in (at, track_key(host_of(at), lead_slug(f["id"]))):      # its row, or the one opened for it
        return f"{fid} is {at or 'no row'}'s, not {si}'s: name a lead or finding of your own row"
    if f.get("review") == "reject":
        return f"{fid} was rejected by its review: it is no path"
    if (sev := f.get("severity")) not in PATH_SEVERITIES:
        rated = f"rated {sev}" if sev in SEVERITIES else "unrated"
        return (f"{fid} is {rated}: only a lead or finding rated high or critical keeps a gated step for the operator "
                "— ask without `finding`, or name the finding you record with its severity")
    return None


def on_path(st: dict, si: str, fid: object) -> bool:
    """Whether `fid` names a lead or finding on a high or critical path of row `si` as the ledger `st` stands
    (`path_refusal`)."""
    return isinstance(fid, str) and path_refusal(st, si, fid) is None


def proof_grade(rec: dict) -> str | None:
    """What the checked proof of `rec` (a finding, an instance or an entry point) shows; None without one. A
    claim review may lower the grade the harness recorded, and never raises it."""
    if rec.get("proof_state") != "checked":
        return None
    proof = rec["proof"]
    return min((proof["grade"], (proof.get("reviewed") or {}).get("grade") or proof["grade"]), key=PROOF_SHOWS.index)


def observed(rec: dict) -> str:
    """The one-sentence account of what the proof of `rec` (a finding, an instance or an entry point) showed: the claim
    review's corrected sentence when it found the worker's overstated, else the worker's; '' when neither was given."""
    proof = rec.get("proof") or {}
    return str((proof.get("reviewed") or {}).get("observed") or proof.get("observed") or "")


def claim_reviewed(rec: dict) -> str | None:
    """What a claim review said of the proof `rec` cites now: `supported` or `overstated`; None while none has
    read it."""
    return ((rec.get("proof") or {}).get("reviewed") or {}).get("claim")


def demonstrated(f: dict) -> bool:
    """Whether finding `f` is demonstrated: the proof of its own draft or of an instance or entry point it
    holds is graded `effect`. An accepted finding that is not stays accepted."""
    return best_grade(f) == "effect"


def severity_rank(severity: str | None) -> int:
    """`severity`'s place in report order, critical first; unrated after every rating."""
    return SEVERITIES.index(severity) if severity in SEVERITIES else len(SEVERITIES)


def ranked_findings(st: dict) -> list[dict]:
    """`findings(st)` highest severity first (unrated last), then by asset, then id."""
    return sorted(findings(st), key=lambda f: (severity_rank(f.get("severity")),
                                               f.get("affected") or f.get("scope_item") or "", str(f["id"])))


def severity_tally(rows: list[dict]) -> dict[str, int]:
    """How many of `rows` carry each severity, in report order (`?` for a row without one)."""
    out: dict[str, int] = {}
    for f in sorted(rows, key=lambda f: severity_rank(f.get("severity"))):
        sev = str(f.get("severity") or "?")
        out[sev] = out.get(sev, 0) + 1
    return out


def entry_points(rec: dict) -> list[dict]:
    """The entry points of `rec`, a finding's own draft or an instance, in the order recorded, detached ones
    included."""
    return list(rec.get("entry_points") or ())


def instance_records(f: dict) -> list[dict]:
    """Finding `f`'s instances, every status, in the order recorded, as `f` carries them. A row that has some
    and carries none, as the snapshot's does, raises; `instance_facts` is what it says without them."""
    if "instances" in f:
        return f["instances"]
    if f.get("instance_summary"):
        raise LookupError(f"finding {f.get('id')} has instances its row does not carry: they are read from the store "
                          "(EventStore.instances)")
    return []


def instances_and_entries(f: dict) -> list[dict]:
    """Finding `f`'s instances and entry points, detached ones included: its own draft's entry points, then each
    instance followed by its own (`instance_records`)."""
    return [*entry_points(f), *(r for i in instance_records(f) for r in (i, *entry_points(i)))]


def holding(f: dict) -> list[dict]:
    """The drafts beyond its own that finding `f`'s severity and grade count: the instances and entry points a
    review holds. An entry point holds by the verdict on its own draft, whatever its instance's."""
    return [r for r in instances_and_entries(f) if r["status"] == HOLDS]


def _own_holding(f: dict) -> list[dict]:
    """The entry points of finding `f`'s own draft that a review holds: the holding records its row carries."""
    return [e for e in entry_points(f) if e["status"] == HOLDS]


def _held(instances: Sequence[dict]) -> Iterator[dict]:
    """The instances and the entry points of the instances that a review holds, in the order recorded: each instance
    before its own entry points."""
    for i in instances:
        if i["status"] == HOLDS:
            yield i
        for e in entry_points(i):
            if e["status"] == HOLDS:
                yield e


def _note_of(rec: dict) -> str:
    """The note the checked proof of `rec` carries, '' when it has none."""
    return str((rec.get("proof") or {}).get("note") or "")


def _counts(instances: Sequence[dict]) -> dict[str, int]:
    """`summarize`'s `n`."""
    seen = Counter(i["status"] for i in instances)
    return {s: seen[s] for s in _STATUSES if seen[s]}


def _entries(instances: Sequence[dict]) -> int:
    """`summarize`'s `entries`."""
    return sum(1 for i in instances for e in entry_points(i) if e["status"] == HOLDS)


def _rows(instances: Sequence[dict]) -> list[str]:
    """`summarize`'s `rows`."""
    return list(dict.fromkeys(si for r in _held(instances) if (si := r.get("scope_item"))))


def _grades(instances: Sequence[dict]) -> dict[str, str]:
    """`summarize`'s `grades`."""
    grades: dict[str, str] = {}
    for r in _held(instances):
        if (grade := proof_grade(r)) is not None:
            grades.setdefault(grade, "")
            if not grades[grade]:
                grades[grade] = _note_of(r)
    return grades


def _first_note(instances: Sequence[dict], grade: str) -> str:
    """The first note a held proof of `grade` carries, '' when none does: `_grades`' entry of `grade`."""
    return next((n for r in _held(instances) if proof_grade(r) == grade and (n := _note_of(r))), "")


def _first_observed(instances: Sequence[dict]) -> str:
    """`summarize`'s `observed`."""
    return next((o for r in _held(instances) if (o := observed(r))), "")


def _sites(instances: Sequence[dict]) -> list[str]:
    """`summarize`'s `sites`."""
    return list(dict.fromkeys(i["site"] for i in instances if i["status"] != DETACHED and i.get("site")))


def _merged(instances: Sequence[dict]) -> list[str]:
    """`summarize`'s `merged`."""
    return list(dict.fromkeys(m for i in instances if (m := i.get("merged_from")) and FINDING_ID.fullmatch(str(m))))


def summarize(instances: Sequence[dict]) -> dict | None:
    """What a finding's row keeps of its instances, each list in the order recorded. This is the reference:
    `instance_added` and `editing` must leave what it gives of the instances that result."""
    if not instances:
        return None
    out: dict = {"n": _counts(instances)}           # the instances by status, a status with none left out
    if entries := _entries(instances):
        out["entries"] = entries                    # how many entry points of the instances a review holds
    # of the instances and their entry points that a review holds:
    if rows := _rows(instances):
        out["rows"] = rows                          # the rows that recorded them
    if grades := _grades(instances):
        out["grades"] = grades                      # each proof grade, with the first note of a proof of it
    if seen := _first_observed(instances):
        out["observed"] = seen                      # the first sentence of what a proof showed
    # of the instances alone:
    if sites := _sites(instances):
        out["sites"] = sites                        # the fix sites of those not detached, in normal form
    if merged := _merged(instances):
        out["merged"] = merged                      # the findings folded in, whose ids are never given again
    return out


# ---------------------------------------------------------------- the summary, kept as the folds change instances

_STATUSES = (PENDING, HOLDS, DETACHED)
_SUMMARY_KEYS = ("n", "entries", "rows", "grades", "observed", "sites", "merged")      # the order `summarize` writes


def _facts(rec: dict, instance: bool) -> tuple:
    """What instance or entry point `rec` gives the summary: its status, (row, grade, note, observed) while
    held and, for an instance, its fix site while not detached and the finding it was folded from."""
    status = rec["status"]
    held = (rec.get("scope_item") or None, proof_grade(rec), _note_of(rec), observed(rec)) if status == HOLDS else None
    if not instance:
        return status, held
    site, was = rec.get("site"), rec.get("merged_from")
    return (status, held, (site or None) if status != DETACHED else None,
            was if was and FINDING_ID.fullmatch(str(was)) else None)


def _set(out: dict, key: str, value: Any) -> None:
    """`out[key]` is `value`, or absent when it is empty (`summarize` leaves out what is empty)."""
    if value:
        out[key] = value
    else:
        out.pop(key, None)


def _last(instances: Sequence[dict], inst: dict, rec: dict) -> bool:
    """Whether no record after `rec` holds, in the order `_held` gives: `inst` is `rec` itself or the instance it is an
    entry point of."""
    for j in reversed(instances):
        if j is inst:
            break
        if j["status"] == HOLDS or any(e["status"] == HOLDS for e in entry_points(j)):
            return False
    for e in reversed(entry_points(inst)):
        if e is rec:
            break
        if e["status"] == HOLDS:
            return False
    return True


def _joined(out: dict, instances: Sequence[dict], inst: dict, rec: dict, now: tuple) -> None:
    """`rec` (`inst` is it or its instance) holds now and did not: what it gives joins `out`. A field keeps
    the order recorded, so it is read from the instances again only where `rec` may come first for it."""
    scope, grade, note, seen = now
    if scope:
        rows = out.get("rows")
        if rows is None:
            out["rows"] = [scope]
        elif scope not in rows:
            if _last(instances, inst, rec):
                rows.append(scope)
            else:
                out["rows"] = _rows(instances)
        elif next((r for r in _held(instances) if r.get("scope_item") == scope), None) is rec:
            out["rows"] = _rows(instances)
    if grade is not None:
        grades = out.setdefault("grades", {})
        if not grades.get(grade):
            grades[grade] = note
        elif note:
            grades[grade] = _first_note(instances, grade)
    if seen:
        if "observed" not in out:
            out["observed"] = seen
        elif out["observed"] != seen:
            out["observed"] = _first_observed(instances)


def _rehold(out: dict, instances: Sequence[dict], inst: dict, rec: dict, was: tuple | None, now: tuple | None) -> None:
    """What `rec` gives as a held record changed from `was` to `now` (None: not held). Another record may now
    be the first for a field `rec` gave something to, so that one is read from the instances again."""
    if was is None:
        assert now is not None
        _joined(out, instances, inst, rec, now)
        return
    if (now is None or was[0] != now[0]) and (was[0] or (now and now[0])):
        _set(out, "rows", _rows(instances))
    if (now is None or was[1:3] != now[1:3]) and (was[1] is not None or (now and now[1] is not None)):
        _set(out, "grades", _grades(instances))
    if was[3] != (now[3] if now else ""):
        _set(out, "observed", _first_observed(instances))


def _changed(f: dict, rec: dict, parent: dict | None, before: tuple | None, after: tuple) -> None:
    """Finding `f`'s summary after `rec`, an instance of `f` (`parent` None) or an entry point of its instance `parent`,
    went from the `_facts` `before` (None: it is new, the last of its list) to `after`."""
    out = f.get("instance_summary") or {}
    instances, inst = f["instances"], rec if parent is None else parent
    if parent is None:
        if before is None or before[0] != after[0]:
            counts = dict(out.get("n", ()))
            if before is not None:
                counts[before[0]] = counts.get(before[0], 0) - 1
            counts[after[0]] = counts.get(after[0], 0) + 1
            out["n"] = {s: counts[s] for s in _STATUSES if counts.get(s)}
    elif delta := (after[0] == HOLDS) - (before is not None and before[0] == HOLDS):
        _set(out, "entries", out.get("entries", 0) + delta)
    if (was := before[1] if before else None) != after[1]:
        _rehold(out, instances, inst, rec, was, after[1])
    if parent is None:
        if before is None:                                   # the last instance: what it files at and folds in joins
            if (site := after[2]) and site not in (sites := out.setdefault("sites", [])):
                sites.append(site)
            if (came := after[3]) and came not in (merged := out.setdefault("merged", [])):
                merged.append(came)
        else:
            if before[2] != after[2]:
                _set(out, "sites", _sites(instances))
            if before[3] != after[3]:
                _set(out, "merged", _merged(instances))
    if (keys := [k for k in _SUMMARY_KEYS if k in out]) != list(out):
        out = {k: out[k] for k in keys}
    f["instance_summary"] = out


class editing:
    """`with editing(f, rec, parent): <change rec>`: `f`'s summary follows a change to `rec`, an instance or
    an entry point of instance `parent`. `f`'s own draft and its entry points are no part of it."""

    __slots__ = ("before", "f", "parent", "rec")

    def __init__(self, f: dict, rec: dict, parent: dict | None = None) -> None:
        self.f, self.rec, self.parent = f, rec, parent
        self.before = None if rec is f or parent is f else _facts(rec, parent is None)

    def __enter__(self) -> Self:
        return self

    def __exit__(self, exc_type: object, *_: object) -> None:
        if self.before is not None and exc_type is None:
            after = _facts(self.rec, self.parent is None)
            if after != self.before:
                _changed(self.f, self.rec, self.parent, self.before, after)


def instance_added(f: dict, rec: dict, parent: dict | None = None) -> None:
    """`rec`, whole, was appended to finding `f`'s instances (`parent` None) or to the entry points of its instance
    `parent`: the summary of `f` follows (`editing`). An entry point of `f`'s own draft (`parent` is `f`) is none."""
    if parent is not f:
        _changed(f, rec, parent, None, _facts(rec, parent is None))


def instance_facts(f: dict) -> dict:
    """What finding `f` says of its instances (`summarize`): of those it carries when it carries them, else its row's
    `instance_summary`; empty for a finding with none."""
    if "instances" in f:
        return summarize(f["instances"]) or {}
    return f.get("instance_summary") or {}


def held_counts(f: dict) -> tuple[int, int]:
    """How many instances and how many entry points of finding `f` a review holds: its own draft's and its
    instances' (`instance_facts`)."""
    facts = instance_facts(f)
    return facts.get("n", {}).get(HOLDS, 0), len(_own_holding(f)) + facts.get("entries", 0)


def fmt_entry(e: dict) -> str:
    """One entry point in a finding's listing: id, status/severity, the page or route it is entered through (`path`;
    its draft when its record named none), its proof (`proof=` its grade when checked, else its proof state)."""
    grade = proof_grade(e)
    return (f"{e['id']} {e['status']}/{e['severity']} {e.get('path') or e['draft']} "
            + (f"proof={grade}" if grade else f"proof {e.get('proof_state') or 'none'}"))


def deliverable_reviews(st: dict) -> list[dict]:
    """The close-out's deliverable reviews, oldest first."""
    return list(st.get("deliverable_reviews") or [])


def numbered(dr: list[dict]) -> list[tuple[int, dict]]:
    """Each of the deliverable reviews `dr` (oldest first) with its document's round: a document's nth review
    is its round n, counted on across close-outs, whatever round the review recorded."""
    seen: Counter[str | None] = Counter()
    out: list[tuple[int, dict]] = []
    for d in dr:
        seen[d.get("artifact")] += 1
        out.append((seen[d.get("artifact")], d))
    return out


def review_rounds(dr: list[dict]) -> int:
    """The most rounds one document went through in the deliverable reviews `dr` (`numbered`); 0 when it holds none."""
    return max((n for n, _ in numbered(dr)), default=0)


def grade_of(recs: Iterable[dict]) -> str | None:
    """The best proof grade among the records `recs` (`effect` > `accepted` > `reached`); None when none of them is
    checked."""
    grades = [g for r in recs if (g := proof_grade(r))]
    return max(grades, key=PROOF_SHOWS.index) if grades else None


def best_grade(f: dict) -> str | None:
    """The best proof grade of finding `f` (`grade_of`): the best of its own proof's and its holding instances' and
    entry points'; None when none of them is checked. The instances' are read from `instance_facts`."""
    return max([g for g in (grade_of((f, *_own_holding(f))), *instance_facts(f).get("grades", ())) if g],
               key=PROOF_SHOWS.index, default=None)


def proof_word(f: dict) -> str:
    """What the proofs of finding `f` amount to, in the one-line form: `proof=<grade>` of its best grade, `no proof` when
    none is checked; an accepted finding that is not demonstrated adds `not demonstrated`."""
    grade = best_grade(f)
    word = f"proof={grade}" if grade else "no proof"
    return word + ", not demonstrated" if accepted(f) and not demonstrated(f) else word


def fmt_finding(f: dict) -> str:
    """One finding on one line, its severity marked `unconfirmed` while it owes a confirmation."""
    confirmation = confirmation_word(f)
    return "%s [%s%s%s, %s] %s review=%s%s%s%s: %s" % (
        f["id"], "unconfirmed " if unconfirmed(f) else "", f.get("severity"), f"/{f['status']}" if f.get("status") else "",
        proof_word(f), f.get("affected") or f.get("scope_item") or "-", f.get("review"),
        f" by {f['reviewer']}" if f.get("reviewer") else "", f", {confirmation}" if confirmation else "",
        " promoted" if f.get("promoted") else "", f.get("title"))


def fmt_deliverable_review(n: int, d: dict, *, note: bool = True) -> str:
    """One deliverable review on one line: artifact, the round of its document it is (`n`, as `numbered` counts it,
    whatever round it recorded) and its time, verdict, bindings and, with `note`, the reviewer's note."""
    line = f"{d.get('artifact') or '-'} round {n} at {d.get('ts')}: {d.get('verdict')}"
    for k in ("author", "reviewer"):
        if d.get(k):
            line += f" {k}={d[k]}"
    return line + (f" — {d['note']}" if note and d.get("note") else "")


def rows_linked(f: dict, rows: AbstractSet[str]) -> set[str]:
    """The rows among `rows` that finding `f` is about: those of the instances and entry points a review
    holds, and its scope_item or, when it has none, each row its artifact or title names."""
    out = {str(si) for si in (*(e.get("scope_item") for e in _own_holding(f)), *instance_facts(f).get("rows", ()))
           if si in rows}
    if own := f.get("scope_item"):
        if own in rows:
            out.add(own)
    else:
        for si in rows:
            # `-` may follow (`<scope-item>-<what>.md`), a word character or `.` may not (10.0.0.1, 10.0.0.10)
            tok = re.compile(r"(?<![\w.:-])" + re.escape(si) + r"(?![\w.])")
            if tok.search(f.get("container_artifact") or "") or tok.search(f.get("title") or ""):
                out.add(si)
    return out


def linked(f: dict, si: str) -> bool:
    """A finding about row `si` (`rows_linked`)."""
    return bool(rows_linked(f, {si}))


def repo_findings(st: dict, si: str) -> list[dict]:
    """The findings on repository row `si`: on the row or one of its audit surfaces (the host row of their scope item),
    in ledger order."""
    return [f for f in findings(st) if host_of(f.get("scope_item") or "") == si]


def proof_tiers(st: dict) -> tuple[list[dict], list[dict]]:
    """The accepted findings in report order, split into those demonstrated and those not: a finding that is
    not keeps its severity and is listed apart, never dropped."""
    acc = [f for f in ranked_findings(st) if accepted(f)]
    return [f for f in acc if demonstrated(f)], [f for f in acc if not demonstrated(f)]


def tally(st: dict) -> dict[str, dict[str, int]]:
    """Per severity in report order, how many findings are `accepted` and how many of these are `demonstrated`
    (`demonstrated`; a severity no accepted one carries is absent)."""
    acc = [f for f in findings(st) if accepted(f)]
    shown = severity_tally([f for f in acc if demonstrated(f)])
    return {sev: {"accepted": n, "demonstrated": shown.get(sev, 0)} for sev, n in severity_tally(acc).items()}


def _shortfall(grade: str | None, notes: Sequence[str]) -> str:
    """`shortfall`'s sentence: the best proof `grade` (`no proof` without one) and the first of the `notes` a proof of that
    grade carries."""
    return (f"best proof grade {grade}" if grade else "no proof") + (f" ({notes[0]})" if notes else "")


def shortfall(recs: Sequence[dict]) -> str:
    """Why the records `recs` demonstrate nothing: their best proof grade (`no proof` without a checked one) and, when
    a proof of that grade carries one, the harness check's note."""
    grade = grade_of(recs)
    return _shortfall(grade, [n for r in recs if proof_grade(r) == grade and (n := _note_of(r))])


def not_demonstrated_reason(f: dict) -> str:
    """Why finding `f` is not demonstrated (`shortfall` of its own draft and of the instances and entry points it
    holds, the instances' read from `instance_facts`)."""
    own, kept = (f, *_own_holding(f)), instance_facts(f).get("grades", {})
    grade = best_grade(f)
    return _shortfall(grade, [*(n for r in own if proof_grade(r) == grade and (n := _note_of(r))),
                              *([kept[grade]] if kept.get(grade) else [])])


def observed_of(f: dict) -> str:
    """The sentence of `observed` for finding `f` as a whole: its own, else that of the first holding instance or entry
    point with one (the instances', from `instance_facts`)."""
    return (observed(f) or next((o for e in _own_holding(f) if (o := observed(e))), "")
            or instance_facts(f).get("observed", ""))


def _graded(rec: dict) -> dict:
    """A copy of instance or entry point `rec` with its `proof_grade` and `observed`, and its entry points' (`with_proof`)."""
    return {**rec, "proof_grade": proof_grade(rec), "observed": observed(rec),
            **({"entry_points": [_graded(e) for e in rec["entry_points"]]} if rec.get("entry_points") else {})}


def with_proof(f: dict, instances: Sequence[dict] | None = None) -> dict:
    """A copy of finding `f` with what the helpers above say of it and its records, for the web API. It lists
    `instances` when given (a page of them), else those `f` carries."""
    shown = f.get("instances") if instances is None else instances
    return {**{k: v for k, v in f.items() if k != "instance_summary"}, "proof_grade": best_grade(f),
            "demonstrated": demonstrated(f), "observed": observed_of(f),
            **({"instances": [_graded(i) for i in shown]} if shown else {}),
            **({"entry_points": [_graded(e) for e in f["entry_points"]]} if f.get("entry_points") else {})}
