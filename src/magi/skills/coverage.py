"""Which skills declare which weakness class, from the `cwe` list of each SKILL.md.

A declaration is the claim of the skill's author. Nothing checks a skill's text against it, so a class that a skill
tests without declaring it reads as missing. `docs/skills-coverage.md` is generated and never edited by hand:
`uv run python -m magi.skills.coverage > docs/skills-coverage.md`. A test keeps it equal to what `render` returns.
"""
from __future__ import annotations

from collections.abc import Iterable, Mapping, Sequence

from magi.config import paths
from magi.skills.service import SkillMeta, SkillsService

# The 2025 CWE Top 25 Most Dangerous Software Weaknesses, in rank order
# (https://cwe.mitre.org/top25/archive/2025/2025_cwe_top25.html).
TOP25_EDITION = "2025"
TOP25: tuple[tuple[str, str], ...] = (
    ("CWE-79", "Cross-site Scripting"),
    ("CWE-89", "SQL Injection"),
    ("CWE-352", "Cross-Site Request Forgery"),
    ("CWE-862", "Missing Authorization"),
    ("CWE-787", "Out-of-bounds Write"),
    ("CWE-22", "Path Traversal"),
    ("CWE-416", "Use After Free"),
    ("CWE-125", "Out-of-bounds Read"),
    ("CWE-78", "OS Command Injection"),
    ("CWE-94", "Code Injection"),
    ("CWE-120", "Classic Buffer Overflow"),
    ("CWE-434", "Unrestricted Upload of File with Dangerous Type"),
    ("CWE-476", "NULL Pointer Dereference"),
    ("CWE-121", "Stack-based Buffer Overflow"),
    ("CWE-502", "Deserialization of Untrusted Data"),
    ("CWE-122", "Heap-based Buffer Overflow"),
    ("CWE-863", "Incorrect Authorization"),
    ("CWE-20", "Improper Input Validation"),
    ("CWE-284", "Improper Access Control"),
    ("CWE-200", "Exposure of Sensitive Information to an Unauthorized Actor"),
    ("CWE-306", "Missing Authentication for Critical Function"),
    ("CWE-918", "Server-Side Request Forgery"),
    ("CWE-77", "Command Injection"),
    ("CWE-639", "Authorization Bypass Through User-Controlled Key"),
    ("CWE-770", "Allocation of Resources Without Limits or Throttling"),
)


def _number(cwe: str) -> int:
    return int(cwe.removeprefix("CWE-"))


def _link(cwe: str) -> str:
    return f"[{cwe}](https://cwe.mitre.org/data/definitions/{_number(cwe)}.html)"


def by_class(skills: Iterable[SkillMeta]) -> dict[str, list[str]]:
    """Each declared CWE id, in numeric order → the skills that declare it, by name."""
    out: dict[str, list[str]] = {}
    for s in sorted(skills, key=lambda s: s.name):
        for c in dict.fromkeys(s.cwe):
            out.setdefault(c, []).append(s.name)
    return dict(sorted(out.items(), key=lambda kv: _number(kv[0])))


def _names(classes: Mapping[str, list[str]], cwe: str) -> str:
    return ", ".join(f"`{n}`" for n in classes.get(cwe, ())) or "**none declared**"


def render(skills: Sequence[SkillMeta]) -> str:
    """The text of `docs/skills-coverage.md` for `skills`."""
    classes = by_class(skills)
    gaps = [c for c, _ in TOP25 if c not in classes]
    lines = [
        "# Declared skill coverage",
        "",
        "Generated from the `cwe` list of each `content/skills/*/SKILL.md`; do not edit. Regenerate with",
        "`uv run python -m magi.skills.coverage > docs/skills-coverage.md`.",
        "",
        "A row lists the skills that *declare* a class. Nothing checks a skill's text against its declaration, so a",
        "class a skill tests without declaring it reads as missing here: **none declared** is a lead to audit, not",
        "proof of a gap.",
        "",
        f"{len(skills)} skills declare {len(classes)} weakness classes. "
        f"{len(TOP25) - len(gaps)} of the {TOP25_EDITION} CWE Top 25 are declared by a skill"
        + (f"; none declares {', '.join(gaps)}." if gaps else "."),
        "",
        f"## CWE Top 25 ({TOP25_EDITION})",
        "",
        "| Rank | CWE | Weakness | Skills |",
        "|---:|---|---|---|",
        *(f"| {i} | {_link(c)} | {name} | {_names(classes, c)} |" for i, (c, name) in enumerate(TOP25, 1)),
        "",
        "## Other declared classes",
        "",
        "| CWE | Skills |",
        "|---|---|",
        *(f"| {_link(c)} | {_names(classes, c)} |" for c in classes if c not in dict(TOP25)),
        "",
        "## Skills that declare no class",
        "",
        *(f"- `{s.name}`" for s in sorted(skills, key=lambda s: s.name) if not s.cwe),
    ]
    return "\n".join(lines) + "\n"


if __name__ == "__main__":
    print(render(SkillsService(paths.content_dir() / "skills").index()), end="")
