"""The checklists of the content, and those in force on an engagement's rows (`docs/engagement-files.md`, "The
checklists a row is held to").

A skill keeps its checklist in `content/skills/<skill>/checklist.yaml`. A kind of work names the skills whose checklists
are in force on its live rows and on its repository rows, and `engagement.yaml` may name others in their place. The
work's own `facets:` are a checklist named after the work, in force on both kinds of row in every case.

Nothing here is cached: an edit of a file reaches a live run at the coordinator's next scan. `faults` holds the content
to the rules that the checklists answer alone, `tests/test_content.py` to those that need the rest of the content.
"""
from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Collection, Iterable, Mapping
from dataclasses import dataclass
from functools import cached_property
from pathlib import Path
from typing import Annotated, Any, Literal, NamedTuple, get_args

import yaml
from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator, model_validator

from magi import yamlio
from magi.engagement.profile import checklists_held
from magi.state import facets as FC
from magi.state import facts as FT
from magi.state import models as M

FILE = "checklist.yaml"
ID_RE = r"^[a-z0-9]+(?:-[a-z0-9]+)*$"
ID_MAX = 40
NAME_RE = re.compile(r"[a-z0-9-]{1,60}")       # a checklist's name: a skill's or a kind of work's (`FacetOpen.declared`)
NEED_MAX = 80                                  # one `needs` entry (`FacetOpen.needs`)
TITLE_MAX = M.FACET_TITLE_MAX
DO_MAX = M.FACET_DO_MAX
_FORBIDDEN = ("foothold.", "object:", "cve-")      # the ledger's own names: a foothold check, a business object, a CVE
ATTEMPT_PER = ("cve", "goal", "row")                # what `closes: attempt` is declared for
# what a `when: has` asks of a row and the subject of its step; `coordinator/checklists.py::HAS` reads each
Has = Literal["account", "conditions", "source", "hostname"]
Per = Literal["row", "port", "product", "account", "domain", "cve", "deadend", "goal", "seed", "object"]
At = Literal["host", "service", "directory"]        # the row's host, one service of it, the directory it serves
_FACET_WHEN = re.compile(r"((?:[a-z0-9-]+/)?[a-z0-9-]+) is (\S.*)")
_Value = Annotated[str, Field(min_length=1, max_length=40)]
_Names = Annotated[list[_Value], Field(min_length=1)]


class ChecklistFault(Exception):
    """A checklist, or a kind of work's checklist keys, that cannot be in force: it stops a run as `content invalid`."""


class Closes(BaseModel):
    """What closes a step: a fact in a shape, a ledger record or, when it is empty, an attempt."""
    model_config = ConfigDict(extra="forbid")
    fact: str | None = Field(default=None, min_length=1, max_length=80)
    shape: M.FacetShape | None = None
    values: list[_Value] = Field(default_factory=list, max_length=12)
    record: M.FacetRecord | None = None

    @model_validator(mode="after")
    def _one(self) -> Closes:
        if self.fact is not None and self.record is not None:
            raise ValueError("a closer is a fact or a record, not both")
        if self.fact is not None and self.shape is None:
            raise ValueError("a fact closer names its shape")
        if self.fact is None and (self.shape is not None or self.values):
            raise ValueError("a shape belongs to a fact closer")
        if (self.shape == "one-of") != bool(self.values):
            raise ValueError("a `one-of` shape lists its values, and no other shape does")
        return self

    @property
    def how(self) -> str:
        return "fact" if self.fact else "record" if self.record else "attempt"


class Declared(BaseModel):
    """One step of a checklist. It is opened once for each subject its `per` names and its `when` admits; the harness
    runs its pipeline (`run`, `content/pipelines/<run>.yaml`) before a session is asked for it."""
    model_config = ConfigDict(extra="forbid")
    id: str = Field(pattern=ID_RE, max_length=ID_MAX)
    title: str = Field(min_length=1, max_length=TITLE_MAX)
    phase: M.FacetPhase
    per: Per
    # the right an account holds for the step, and where (None: anywhere on the row's host): of a step per account, one whose
    # `when` has an account, and one about the row in the phase post-exploitation, which asks `runs` on the host by default
    right: M.RightAsked | None = None
    at: At | None = None
    when: dict[str, str | bool | _Names] = Field(default_factory=dict)
    closes: Closes
    do: str = Field(min_length=1, max_length=DO_MAX)            # what the worker is told to do
    # the reference that covers the step: one of its skill's, by its name; a work's own step names it `<skill>/<reference>`
    ref: str | None = Field(default=None, min_length=1)
    needs: list[Annotated[str, Field(min_length=1, max_length=NEED_MAX)]] = Field(default_factory=list, max_length=4)
    run: str | None = Field(default=None, pattern=r"^[a-z][a-z0-9-]*$", max_length=64)

    @field_validator("closes", mode="before")
    @classmethod
    def _attempt(cls, v: Any) -> Any:
        return {} if v == "attempt" else v

    @field_validator("when")
    @classmethod
    def _keys(cls, v: dict[str, str | bool | _Names]) -> dict[str, str | bool | _Names]:
        if unknown := sorted(set(v) - set(FC.WHEN)):
            raise ValueError(f"when: {', '.join(unknown)} is no condition ({', '.join(FC.WHEN)})")
        if listed := sorted(k for k, x in v.items() if isinstance(x, list) and k != "service"):
            raise ValueError(f"when: {', '.join(listed)} takes one value; `service` alone takes a list")
        if "facet" in v and not _FACET_WHEN.fullmatch(str(v["facet"])):
            raise ValueError("when: facet is `<id> is <value>`, the id of another checklist's in full")
        if "has" in v and v["has"] not in get_args(Has):
            raise ValueError(f"when: has is one of {', '.join(get_args(Has))}, not {v['has']}")
        return v

    @field_validator("needs")
    @classmethod
    def _needs(cls, v: list[str]) -> list[str]:
        for n in v:
            kind, _, what = n.partition(":")
            if kind not in ("helper", "tool") or not what:
                raise ValueError(f"needs: {n!r} is `helper:<role>` or `tool:<id>`")
        return v

    @model_validator(mode="after")
    def _per(self) -> Declared:
        c = self.closes
        if c.record is not None and self.per not in FC.RECORDS[c.record]:
            raise ValueError(f"record {c.record} closes a facet about {', '.join(FC.RECORDS[c.record])}, not {self.per}")
        if self.per == "seed" and (c.record != "run" or self.run is None):
            raise ValueError("a step per seed names a pipeline (`run`) and is closed by its run (`closes: {record: run}`)")
        if c.how == "attempt" and self.per not in ATTEMPT_PER:
            raise ValueError(f"`closes: attempt` is declared only per {', '.join(ATTEMPT_PER)}")
        if c.how == "attempt" and self.run is not None:
            raise ValueError("`run` is of a step a fact or a record closes: no run is an attempt")
        if self.per == self.when.get("has"):
            raise ValueError(f"when: has {self.per} says nothing of a step per {self.per}, whose subjects those are")
        if (self.right or self.at) and not (self.per == "account" or self.when.get("has") == "account"
                                            or self.per == "row" and self.phase == "post-exploitation"):
            raise ValueError("right and at are of a step per account, of one whose `when` has an account, and of one per row in "
                             "the phase post-exploitation")
        return self


@dataclass(frozen=True)
class InForce:
    """One declaration in force on a kind of row."""
    checklist: str
    skill: str | None       # the skill that keeps it; for a work's own step the one its `ref` names, None for none
    decl: Declared

    @cached_property
    def full_id(self) -> str:
        return f"{self.checklist}/{self.decl.id}"

    @property
    def ref(self) -> str | None:
        """The name of its reference among those of `skill`."""
        return self.decl.ref and _named(self.decl.ref)[1]

    @cached_property
    def prerequisite(self) -> tuple[str, str] | None:
        """The full id of the step whose answer the `when: facet` reads, and the answer it asks for; None when it reads
        none. An id without a slash is of this checklist."""
        m = _FACET_WHEN.fullmatch(str(self.decl.when.get("facet") or ""))
        return (m[1] if "/" in m[1] else f"{self.checklist}/{m[1]}", m[2]) if m else None

    @cached_property
    def digest(self) -> str:
        return digest(self.decl, self.skill)


def _named(ref: str) -> tuple[str, str]:
    """(the skill, the reference) that the `ref` of a work's own step names, "" for no skill."""
    skill, _, name = ref.rpartition("/")
    return skill, name


def digest(d: Declared, skill: str | None) -> str:
    """The digest of what a facet keeps of its declaration. When it changes, the scan opens the facet again under the
    new words, its state kept."""
    body = json.dumps([d.title, d.phase, d.do, skill, d.ref, d.needs, d.run, d.closes.model_dump()], sort_keys=True)
    return hashlib.sha256(body.encode()).hexdigest()[:16]


def _parse(raw: Any, where: str) -> list[Declared]:
    if raw is None:
        return []
    if not isinstance(raw, list):
        raise ChecklistFault(f"{where}: a checklist is a list of declarations")
    out = []
    for n, item in enumerate(raw, 1):
        try:
            out.append(Declared.model_validate(item))
        except ValidationError as e:
            errs = "; ".join(": ".join(x for x in (".".join(str(x) for x in err["loc"]),
                                                    err["msg"].removeprefix("Value error, ")) if x)
                             for err in e.errors())
            raise ChecklistFault(f"{where}: declaration {n}: {errs}") from None
    return out


def _yaml(path: Path) -> Any:
    try:
        return yamlio.load(path.read_text())
    except (OSError, yaml.YAMLError) as e:
        raise ChecklistFault(f"{path}: {e}") from None


def skill_file(content_dir: Path, skill: str) -> Path:
    return content_dir / "skills" / skill / FILE


def files(content_dir: Path) -> list[Path]:
    """Every checklist file of the content, by skill name."""
    return sorted((content_dir / "skills").glob(f"*/{FILE}"))


def read_skill(content_dir: Path, skill: str) -> list[Declared]:
    """The declarations of `skill`; none when it keeps no checklist."""
    p = skill_file(content_dir, skill)
    return _parse(_yaml(p), str(p)) if p.exists() else []


@dataclass(frozen=True)
class WorkKeys:
    """A kind of work's checklist keys: the skills named for its live and for its repository rows, and its own steps."""
    live: tuple[str, ...]
    repository: tuple[str, ...]
    facets: tuple[Declared, ...]


def work_keys(content_dir: Path, work: str) -> WorkKeys:
    """The checklist keys of `work`, read from its file now and never from the profile a process caches. All are empty
    when there is no such file, which the profile's loader refuses."""
    p = content_dir / "work" / f"{work}.yaml"
    if not p.exists():
        return WorkKeys((), (), ())
    doc = _yaml(p)
    if doc is not None and not isinstance(doc, Mapping):
        raise ChecklistFault(f"{p}: a work file is a mapping of its keys")
    doc = doc or {}
    lists = doc.get("checklists")
    if lists is None:
        lists = {}
    if not isinstance(lists, Mapping) or set(lists) - {"live", "repository"}:
        raise ChecklistFault(f"{p}: checklists: holds `live` and `repository`, each a list of skills")
    held: dict[str, tuple[str, ...]] = {}
    for k in ("live", "repository"):
        v = lists.get(k)
        v = [] if v is None else v
        if not isinstance(v, list) or not all(isinstance(x, str) and NAME_RE.fullmatch(x) for x in v):
            raise ChecklistFault(f"{p}: checklists: {k} is a list of skill names ([a-z0-9-], at most 60 characters)")
        held[k] = tuple(v)
    return WorkKeys(held["live"], held["repository"], tuple(_parse(doc.get("facets"), f"{p}: facets")))


def _unmet(decls: Collection[InForce]) -> list[tuple[InForce, str]]:
    """Each of `decls`, in force on one kind of row, whose prerequisite is not among them, with that one's full id:
    nothing could ever open such a step."""
    ids = {f.full_id for f in decls}
    return [(f, pre[0]) for f in decls if (pre := f.prerequisite) and pre[0] not in ids]


class PipelineFacts(NamedTuple):
    """What a pipeline must be for a declaration to name it as its `run`."""
    table: bool             # it leaves a table, which a fact closer takes its answer from
    session: bool           # it signs in with an account, which the harness's own runs never do
    seed: bool              # the harness may run it on a seed


def _run_faults(decls: Iterable[InForce], pipelines: Mapping[str, PipelineFacts]) -> list[str]:
    """Why the pipelines `decls` name cannot settle their steps. A `when: facet` cannot read a step with a `run` either:
    its answer is a table and no word."""
    decls = list(decls)
    runs = {f.full_id for f in decls if f.decl.run is not None}
    out = []
    for f in decls:
        if (pre := f.prerequisite) is not None and pre[0] in runs:
            out.append(f"{f.full_id}: when facet reads the answer of {pre[0]}, which a run closes")
        if (name := f.decl.run) is None:
            continue
        p = pipelines.get(name)
        why = ("names no pipeline" if p is None else
               "runs as an account" if p.session else
               "is none the harness runs on a seed" if f.decl.per == "seed" and not p.seed else
               "leaves no table to close it with" if f.decl.closes.how == "fact" and not p.table else "")
        if why:
            out.append(f"{f.full_id}: run {name} {why}")
    return out


def in_force(content_dir: Path, work: str, named: Iterable[str] | None,
             pipelines: Mapping[str, PipelineFacts]) -> tuple[list[InForce], list[InForce]]:
    """The declarations in force on (the live rows, the repository rows) of an engagement whose `engagement.yaml` names
    the checklists `named` (None: the work's stand). ChecklistFault when one could not be opened or settled there."""
    keys = work_keys(content_dir, work)
    if keys.facets and not NAME_RE.fullmatch(work):
        raise ChecklistFault(f"work {work}: its name is no checklist name ([a-z0-9-], at most 60 characters)")
    own = [InForce(work, _named(d.ref or "")[0] or None, d) for d in keys.facets]
    if named is not None:
        named = list(named)
        if bad := [n for n in named if not NAME_RE.fullmatch(n)]:
            raise ChecklistFault(f"engagement.yaml: checklists: {', '.join(map(repr, bad))} is no skill name")
        if missing := [n for n in named if n != work and not skill_file(content_dir, n).exists()]:
            raise ChecklistFault(f"engagement.yaml: checklists: no skill keeps a {FILE} for {', '.join(missing)}")
    live, repo = checklists_held(work, {"live": keys.live, "repository": keys.repository}, bool(own), named)
    # a checklist the work names and no file holds reads as an empty one: `faults` tells of it, not a run
    of = {s: own if s == work else [InForce(s, s, d) for d in read_skill(content_dir, s)] for s in dict.fromkeys([*live, *repo])}
    rows = [f for s in live for f in of[s]], [f for s in repo for f in of[s]]
    if unmet := dict.fromkeys(f"{f.full_id} reads the answer of {pre}, which is not in force on the same rows"
                              for decls in rows for f, pre in _unmet(decls)):
        raise ChecklistFault(f"checklists: {'; '.join(unmet)}")
    if broken := dict.fromkeys(why for decls in rows for why in _run_faults(decls, pipelines)):
        raise ChecklistFault(f"checklists: {'; '.join(broken)}")
    return rows


def stamp(content_dir: Path, work: str) -> tuple[tuple[str, int, int], ...]:
    """What the checklist files and the file of `work` are now, as far as a stat tells. When it changes, the scan reads
    every row again."""
    out = []
    for p in (*files(content_dir), content_dir / "work" / f"{work}.yaml"):
        try:
            s = p.stat()
        except OSError:
            out.append((str(p), -1, -1))
        else:
            out.append((str(p), s.st_mtime_ns, s.st_size))
    return tuple(out)


# ---------------------------------------------------------------- the rules a checklist is held to


def _ref_resolves(content_dir: Path, skill: str, ref: str) -> bool:
    return (content_dir / "skills" / skill / "references" / f"{ref}.md").exists()


def _closes_faults(where: str, d: Declared) -> list[str]:
    """The faults of a fact closer against the registry of fact names (`facts.READ`)."""
    out = []
    c = d.closes
    if c.fact is not None:
        name = FT.name(c.fact)
        if name != c.fact:
            out.append(f"{where}: fact {c.fact} is not canonical: {name}")
        if name.lower().startswith(_FORBIDDEN):
            out.append(f"{where}: fact {c.fact}: a name under foothold., object: or CVE- is the ledger's own")
        registered = FT.READ.get(FT.key(c.fact))
        kind, _, takes = registered.shape.partition(":") if registered is not None else ("", "", "")
        if registered is not None and kind != c.shape:
            out.append(f"{where}: fact {c.fact} is registered as {kind}, not {c.shape}")
        elif kind == "one-of" and (stray := [v for v in c.values if v.lower() not in takes.split(",")]):
            out.append(f"{where}: fact {c.fact} takes {' or '.join(takes.split(','))}, not {', '.join(stray)}")
    return out


def faults(content_dir: Path, works: Mapping[str, WorkKeys], roles: Iterable[str],
           pipelines: Mapping[str, PipelineFacts], unassigned: Collection[str] = ()) -> list[str]:
    """Each broken rule that the checklists and the kinds of work answer alone, in words. `roles` are the helper roles,
    `unassigned` the skills whose checklist may be named by no work."""
    out: list[str] = []
    roles = set(roles)
    every: dict[str, list[Declared]] = {}
    skills = files(content_dir)
    for p in skills:
        try:
            every[p.parent.name] = _parse(_yaml(p), str(p))
        except ChecklistFault as e:
            out.append(str(e))
    for work, keys in works.items():
        every[work] = list(keys.facets)
    held = {p.parent.name for p in skills}
    by_id = {f"{checklist}/{d.id}": d for checklist, decls in every.items() for d in decls}
    shapes: dict[str, tuple[str, str]] = {}
    for checklist, decls in every.items():
        seen: set[str] = set()
        for d in decls:
            where = f"{checklist}/{d.id}"
            if d.id in seen:
                out.append(f"{where}: the id is declared twice")
            seen.add(d.id)
            out += _closes_faults(where, d)
            if d.closes.fact is not None:
                first = shapes.setdefault(FT.key(d.closes.fact), (str(d.closes.shape), where))
                if first[0] != str(d.closes.shape):
                    out.append(f"{where}: fact {d.closes.fact} is {d.closes.shape} here and {first[0]} at {first[1]}")
            if pre := InForce(checklist, checklist, d).prerequisite:
                other = by_id.get(pre[0])
                if other is None or other.per != d.per or d.per == "account" and (other.right, other.at) != (d.right, d.at):
                    out.append(f"{where}: when facet names no declaration about the same subjects (per {d.per}): {pre[0]}")
            if d.ref is not None:
                skill, name = (checklist, d.ref) if checklist in held else _named(d.ref)
                if not _ref_resolves(content_dir, skill, name):
                    out.append(f"{where}: ref {d.ref} is no reference of {skill or 'a skill it names (<skill>/<reference>)'}")
            for n in d.needs:
                kind, _, what = n.partition(":")
                if kind == "helper" and what not in roles:
                    out.append(f"{where}: needs {n}: no helper role is {what}")
    out += _run_faults((InForce(checklist, checklist, d) for checklist, decls in every.items() for d in decls), pipelines)
    named = {s for keys in works.values() for s in (*keys.live, *keys.repository)}
    for work, keys in works.items():
        for s in (*keys.live, *keys.repository):
            if s not in held:
                out.append(f"work {work}: checklist {s} has no {FILE}")
        for rows, lists in (("live", keys.live), ("repository", keys.repository)):
            decls = [InForce(s, s, d) for s in (*lists, work) for d in every.get(s, ())]
            out += [f"work {work}: {f.full_id} reads the answer of {pre}, which is not in force on its {rows} rows"
                    for f, pre in _unmet(decls) if pre in by_id]
    out += [f"{p}: no work names this checklist" for p in skills if p.parent.name not in named | set(unassigned)]
    return out
