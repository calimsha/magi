"""The skills of `content/skills` as sessions read them: the catalogue, a skill's text, its references and the search
(`docs/architecture/worker-tools.md`, "Skills").

The frontmatter of a SKILL.md holds `name`, `description` and `cwe`, the weakness classes the skill tests as CWE ids
(`CWE-89`), an empty list for one that tests none. In its text a reference of the same skill is written
`references/<name>.md` and served as the call that opens it; one of another skill is written as that call,
`skill_ref('<owner>', '<name>')`. A line that sends the reader on names what triggers it and the skill or reference that
carries on, under a closing `## Next steps` heading or where it arises.
"""
from __future__ import annotations

import re
import sqlite3
import threading
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path

import yaml

from magi import yamlio

_REF_LINK = re.compile(r"references/([A-Za-z0-9._-]+)\.md")
_HEADING = re.compile(r"#{1,6}\s+(.+?)\s*#*\s*$")
_FENCE = re.compile(r"\s*(```|~~~)")
_TOKEN = re.compile(r"[A-Za-z0-9_]+")
_CALL = re.compile(r"skill_(?:ref|load)\([^)]*\)")   # a call in a snippet loses its match markers, so it copies as is
SEARCH_LIMIT_MAX = 20
SPREAD_FILES = 30                    # a strict search leaves out a term whose own match spans more files than this
COVERING_TERMS = 8                   # a strict search reads this many distinct terms of its query, the first ones
_COVERING_CHARS = 200                # and looks for them in this many characters of it
_PER_FILE = 2                        # hits one file may take, so a long reference cannot crowd the others out


class SkillError(Exception):
    pass


@dataclass
class SkillMeta:
    name: str
    description: str
    references: list[str]
    cwe: tuple[str, ...] = ()      # the frontmatter's `cwe`, as written

    @property
    def summary(self) -> str:
        return f"{self.name}: {_first_sentence(self.description)}"

    @property
    def line(self) -> str:
        """The skill's line in the catalogue, the workers' and the planner's alike."""
        return f"- {self.summary}" + (f" [refs: {', '.join(self.references)}]" if self.references else "")


@dataclass(frozen=True)
class Open:
    """What one tool call of a worker opens: a reference of a skill or, with `ref` None, the skill's spine."""
    skill: str
    ref: str | None = None

    @property
    def name(self) -> str:
        """What opens it under any skill (`SkillsService.opens`)."""
        return f"{self.skill}/{self.ref}" if self.ref else self.skill

    @property
    def call(self) -> str:
        return f"skill_ref('{self.skill}', '{self.ref}')" if self.ref else f"skill_load('{self.skill}')"


def skill_family(name: str) -> str:
    """The name up to its first `-`; a `*-methodology` skill is a family of its own."""
    return name if name.endswith("-methodology") else name.split("-")[0]


def _rewrite_refs(skill: str, text: str) -> str:
    return _REF_LINK.sub(lambda m: f"skill_ref('{skill}', '{m.group(1)}')", text)


class SkillsService:
    def __init__(self, root: Path):
        self.root = Path(root)
        if not self.root.is_dir():
            raise SkillError(f"skills root {self.root} not found")
        self._index: list[SkillMeta] | None = None
        self._index_sig: tuple | None = None
        self._fts: sqlite3.Connection | None = None
        self._fts_sig: tuple | None = None
        self._fts_lock = threading.Lock()

    def _dir(self, name: str) -> Path:
        if not re.fullmatch(r"[a-z0-9][a-z0-9-]*", name or ""):
            raise SkillError(f"bad skill name {name!r}")
        d = self.root / name
        if not (d / "SKILL.md").is_file():
            raise SkillError(f"no skill {name!r}")
        return d

    def _signature(self) -> tuple:
        """What the catalogue rests on: each SKILL.md's mtime, and which references there are, whatever they hold."""
        return (tuple(sorted((str(f), f.stat().st_mtime_ns) for f in self.root.glob("*/SKILL.md"))),
                tuple(sorted(str(f) for f in self.root.glob("*/references/*.md"))))

    def index(self) -> list[SkillMeta]:
        """The skills by directory, read again when a SKILL.md changes or a reference is added or removed."""
        sig = self._signature()
        if self._index is None or sig != self._index_sig:
            out = []
            for f in sorted(self.root.glob("*/SKILL.md")):
                fm, _ = _split(f.read_text())
                out.append(SkillMeta(fm.get("name", f.parent.name), fm.get("description", ""),
                                     self.refs(f.parent.name), tuple(str(c) for c in fm.get("cwe") or ())))
            self._index, self._index_sig = out, sig
        return list(self._index)

    def index_text(self) -> str:
        """The catalogue, a line for each skill, with the first sentence of its description alone."""
        return "\n".join(m.line for m in self.index())

    def refs(self, name: str) -> list[str]:
        """The names of a skill's references, sorted; none for a skill that does not exist."""
        return sorted(p.stem for p in (self.root / name / "references").glob("*.md"))

    def has(self, name: str) -> bool:
        try:
            self._dir(name)
        except SkillError:
            return False
        return True

    def load(self, name: str) -> str:
        """The spine of `name` under a head that names its references. The text is the same for every session, whatever
        its stage's material, because it stands in the prefix that first messages share."""
        d = self._dir(name)
        fm, body = _split((d / "SKILL.md").read_text())
        skill = fm.get("name", name)
        refs = self.refs(name)
        head = f"# skill: {skill}\n"
        if refs:
            head += f"references (open with skill_ref('{skill}', '<name>')): " + ", ".join(refs) + "\n"
        return head + "\n" + _rewrite_refs(skill, body.strip()) + "\n"

    def ref(self, name: str, ref: str) -> str:
        d = self._dir(name)
        if not re.fullmatch(r"[a-z0-9][a-z0-9._-]*", ref or "") or "/" in ref:
            raise SkillError(f"bad reference name {ref!r}")
        stem = ref.removesuffix(".md")
        p = d / "references" / (stem + ".md")
        if not p.is_file():
            own = self.refs(name)
            owners = sorted(x.parent.parent.name for x in self.root.glob(f"*/references/{stem}.md"))
            hint = (f"reference '{stem}' lives in skill(s) {', '.join(owners)} — call skill_ref('<owner>', '{stem}')"
                    if owners else f"no skill has a reference '{stem}'")
            raise SkillError(f"skill {name!r} has no reference {ref!r}; its references are: "
                             f"{', '.join(own) or 'none'}. {hint}")
        return _rewrite_refs(name, p.read_text())

    def opens(self, skill: str | None, names: Iterable[str]) -> tuple[list[Open], list[str]]:
        """(what `names` open, in order and each once; the names that open nothing). A name is a reference of `skill`,
        `<skill>/<name>` for another skill's, since names recur across skills, or a skill's name for its spine."""
        own = set(self.refs(skill)) if skill and self.has(skill) else set()
        found: dict[Open, None] = {}
        unknown: list[str] = []
        for name in names:
            stem = name.removesuffix(".md")
            owner, slash, qualified = stem.partition("/")
            if slash:
                if self.has(owner) and qualified in self.refs(owner):
                    found[Open(owner, qualified)] = None
                else:
                    unknown.append(name)
            elif skill is None:                 # a bare name has no owner to be read under
                unknown.append(name)
            elif stem in own:
                found[Open(skill, stem)] = None
            elif stem != skill and self.has(stem):
                found[Open(stem)] = None
            elif stem != skill:                 # `skill` itself is no fault: its spine is not asked for here
                unknown.append(name)
        return list(found), unknown

    def select(self, skill: str | None, refs: Iterable[str] = ()) -> list[Open]:
        """The material a steer carries: `refs`, or the spine of `skill` when there are none. SkillError for a name that
        opens nothing."""
        names = tuple(refs)
        if skill is None:
            if names:
                raise SkillError("refs without a skill: name the skill they are references of")
            return []
        if not self.has(skill):
            raise SkillError(f"no skill {skill}: name one exact name of the Skills catalogue")
        found, unknown = self.opens(skill, names)
        if unknown:
            raise SkillError(f"{', '.join(unknown)}: no reference of {skill}, no skill and no '<skill>/<reference>' "
                             f"of one (its references: {', '.join(self.refs(skill)) or 'none'})")
        if not names or any(n.removesuffix(".md") == skill for n in names):
            return [Open(skill), *found]
        return found

    def read(self, o: Open) -> str:
        return self.ref(o.skill, o.ref) if o.ref else self.load(o.skill)

    def _files(self) -> list[tuple[str, str | None, Path]]:
        """(skill, reference or None for the spine, path) of every served file."""
        out: list[tuple[str, str | None, Path]] = []
        for f in sorted(self.root.glob("*/SKILL.md")):
            out.append((f.parent.name, None, f))
            out += [(f.parent.name, r.stem, r) for r in sorted((f.parent / "references").glob("*.md"))]
        return out

    def _search_index(self) -> sqlite3.Connection:
        """The full-text index of every section of every served file, in memory; rebuilt when any file changes."""
        files = self._files()
        sig = tuple((str(p), p.stat().st_mtime_ns) for _, _, p in files)
        if self._fts is not None and sig == self._fts_sig:
            return self._fts
        db = sqlite3.connect(":memory:", check_same_thread=False)
        db.execute("CREATE VIRTUAL TABLE s USING fts5(heading, body, skill UNINDEXED, ref UNINDEXED, "
                   "tokenize='porter unicode61')")
        for skill, ref, p in files:
            text = p.read_text()
            if ref is None:
                fm, text = _split(text)
                text = f"{fm.get('description', '')}\n{text}"
            text = _rewrite_refs(skill, text)            # indexed as served, so a snippet shows the tool call
            db.executemany("INSERT INTO s VALUES (?, ?, ?, ?)",
                           [(h, b, skill, ref) for h, b in _sections(text) if b.strip() or h])
        self._fts, self._fts_sig = db, sig
        return db

    def search(self, query: str, limit: int = 8) -> str:
        """The sections that match `query`, best first, each named by the call that opens it. Every term must match or,
        when no section has them all, any one."""
        terms = _terms(query)
        if not terms:
            raise SkillError("empty search: give one or more terms (a technique, tool, protocol or error string)")
        rows, loose = self._found(terms, max(1, min(int(limit), SEARCH_LIMIT_MAX)), strict=False)
        if not rows:
            return f"no section of any skill or reference matches {query.strip()!r}; try fewer or other terms"
        head = (f"{len(rows)} section(s) for {query.strip()!r}"
                + (" (no section has every term; these match some)" if loose else "") + ", best first:")
        lines = [head]
        for heading, snip, skill, ref in rows:
            call = f"skill_load('{skill}')" if ref is None else f"skill_ref('{skill}', '{ref}')"
            lines.append(f"- {call}" + (f" § {heading}" if heading else ""))
            lines.append("  " + _CALL.sub(lambda m: m.group(0).replace("[", "").replace("]", ""), " ".join(snip.split())))
        return "\n".join(lines) + "\n"

    def covering(self, query: str) -> list[Open]:
        """The files that a record's words `query` point at, best first: those with a section that matches every term,
        the terms found in too many files left out."""
        terms = list(dict.fromkeys(t.lower() for t in _terms(query[:_COVERING_CHARS])))[:COVERING_TERMS]
        if not terms:
            return []
        # the limit cuts nothing: a term that is kept matches in at most SPREAD_FILES files
        rows, _ = self._found(terms, SPREAD_FILES, strict=True, per_file=1)
        return [Open(skill, ref) for _heading, _snip, skill, ref in rows]

    def _found(self, terms: list[str], limit: int, *, strict: bool,
               per_file: int = _PER_FILE) -> tuple[list[tuple[str, str, str, str | None]], bool]:
        """(the sections that match `terms`, best first; whether they match only some of them). A `strict` search never
        settles for some: it matches every term it keeps, or nothing."""
        with self._fts_lock:
            db = self._search_index()
            if strict:
                # a term found in more files than this names nothing a file covers: `http tomcat` searches `tomcat`
                terms = [t for t in terms if _files(db, t) <= SPREAD_FILES]
            if not terms:
                return [], False
            phrases = ['"' + t + '"' for t in terms]
            rows = self._query(db, " AND ".join(phrases), limit, per_file)
            if rows or strict or len(phrases) == 1:
                return rows, False
            return self._query(db, " OR ".join(phrases), limit, per_file), True

    @staticmethod
    def _query(db: sqlite3.Connection, match: str, limit: int,
               per_file: int = _PER_FILE) -> list[tuple[str, str, str, str | None]]:
        """The best sections, at most `per_file` of one file and `limit` in all."""
        # the cap on a file is applied before the limit: more rows are fetched while one file fills the first ones
        fetch = max(1, limit) * 4
        while True:
            rows = db.execute("SELECT heading, snippet(s, 1, '[', ']', '…', 24), skill, ref FROM s WHERE s MATCH ? "
                              "ORDER BY bm25(s, 4.0, 1.0) LIMIT ?", (match, fetch)).fetchall()
            out, seen = [], {}
            for row in rows:
                key = (row[2], row[3])
                if seen.get(key, 0) < per_file:
                    seen[key] = seen.get(key, 0) + 1
                    out.append(row)
                    if len(out) == limit:
                        return out
            if len(rows) < fetch:
                return out
            fetch *= 2


def _terms(query: str) -> list[str]:
    """The terms of a query: each word as the phrase of its tokens, `ms-rprn` as `ms rprn`."""
    return [t for t in (" ".join(_TOKEN.findall(w)) for w in (query or "").split()) if t]


def _files(db: sqlite3.Connection, term: str) -> int:
    """How many files have a section matching the phrase `term`."""
    return db.execute("SELECT COUNT(*) FROM (SELECT DISTINCT skill, ref FROM s WHERE s MATCH ?)",
                      ('"' + term + '"',)).fetchone()[0]


def _sections(text: str) -> list[tuple[str, str]]:
    """(heading, body) per markdown section; a `#` line inside a code fence is a shell comment, not a heading."""
    out: list[tuple[str, str]] = []
    heading, body, fence = "", [], False
    for line in text.splitlines():
        if _FENCE.match(line):
            fence = not fence
        elif not fence and (m := _HEADING.fullmatch(line)):
            out.append((heading, "\n".join(body)))
            heading, body = m.group(1), []
            continue
        body.append(line)
    out.append((heading, "\n".join(body)))
    return out

def _first_sentence(description: str, cap: int = 160) -> str:
    """The first sentence of a description, cut between two words past `cap` characters."""
    first = description.strip().split(". ", 1)[0].strip().rstrip(".")
    if len(first) > cap:
        first = first[:cap].rsplit(" ", 1)[0] + "…"
    return first or "(no description)"


def _split(text: str) -> tuple[dict, str]:
    if text.startswith("---\n"):
        parts = text.split("---\n", 2)
        if len(parts) == 3:
            try:
                return yamlio.load(parts[1]) or {}, parts[2]
            except yaml.YAMLError:
                pass
    return {}, text
