"""The report text: the prose of a rendered deliverable, which the reporter records and the ledger keeps. Everything
else in such a document is read from the ledger by `engagement/render`.

An accepted finding has the fields `FIELDS`, kept on its row as `report`. The engagement has an executive summary, the
one row of the section `report_text`. No text may change the structure of the document it is printed in or hold an
internal name (`refusal`)."""
from __future__ import annotations

import re

from . import internal_names as IN
from .findings import accepted, ranked_findings
from .models import REPORT_FIELDS

FIELDS: tuple[str, ...] = tuple(REPORT_FIELDS)
SUMMARY = "summary"                         # the `report_text` row of the executive summary
# a line that opens a Markdown heading, a table row, a thematic break or an HTML tag: the document has its own
_STRUCTURE = re.compile(r"^[ \t]{0,3}(?:#{1,6}(?:[ \t]|$)|\||<|(?:[-*_][ \t]*){3,}$)", re.MULTILINE)


def text_of(f: dict) -> dict[str, str]:
    """Finding `f`'s report text by field."""
    return dict(f.get("report") or {})


def summary(st: dict) -> str:
    """The engagement's executive summary, "" while none is recorded."""
    return next((str(r["text"]) for r in st.get("report_text") or () if r["field"] == SUMMARY), "")


def owed(st: dict) -> list[str]:
    """The ids of accepted findings without report text, in report order. A missing executive summary is not named."""
    return [str(f["id"]) for f in ranked_findings(st) if accepted(f) and not text_of(f)]


def refusal(text: str, slug: str = "") -> str | None:
    """Why `text` may not be recorded as report text, None when it may; `slug` is the engagement's. Fenced code may hold
    any line, but no internal name."""
    if (why := IN.refusal(text, slug)) is not None:
        return (f"{why}. A rendered document numbers its findings itself, and those numbers do not exist while you "
                "write: refer to another finding by its title or by what it is (\"the injection in the search page\"), "
                "to a capture by what it shows, and never to a job, a file of the pod or the engagement")
    fenced = False
    for line in text.splitlines():
        if line.lstrip().startswith(("```", "~~~")):
            fenced = not fenced
        elif not fenced and _STRUCTURE.match(line):
            return (f"the line {line.strip()[:60]!r} is a heading, a table row, a rule or an HTML tag: report text is "
                    "paragraphs, lists and fenced code, and the rendered document adds its own structure")
    return None
