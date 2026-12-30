"""`crawl-replies`: what the pipeline `ext-js` read of the replies its crawl stored, a JSON object a line for each reply
and each family of `content/families.yaml` whose pattern the reply holds. The file holds no text of a page.

A host gets one fact for each family, `reply:<family>`: how many of its URLs were of it, the status of the first and the
first `URLS_CAP` of them. A line of another shape, or of a family without a pattern, refuses the file (ValueError)."""
from __future__ import annotations

from magi.state import families
from magi.state import models as M

from . import web as W

URLS_CAP = 10


def parse_crawl_replies(text: str, *, source: str = "", confidence: M.Confidence = "medium") -> list[dict]:
    known = {f.id for f in families.table().values() if f.reply}
    found: dict[str, dict[str, dict[str, str]]] = {}            # host -> family -> URL as a fact keeps it -> its status
    for n, line in enumerate(W.json_lines(text, "crawl replies"), 1):
        # `ext-js` tells of an unfinished reading in a file of its own: refusing it has the job say so, the rest stands
        if isinstance(why := line.get("unread"), str):
            raise ValueError(f"the crawl's stored replies were not all read ({W.value_text(why)})")  # noqa: TRY004 - a malformed file is the ingest contract's ValueError
        try:
            if (family := W.field(line, "reply", str, required=True)) not in known:
                raise ValueError(f"{W.value_text(family)!r} is no family with a reply's pattern")
            host, _, url = W.endpoint(W.field(line, "url", str, required=True))
            status = W.status_text(W.field(line, "status", int, required=True))
        except ValueError as e:
            raise ValueError(f"not crawl replies: line {n}: {e}") from None
        found.setdefault(host, {}).setdefault(family, {}).setdefault(url.replace(";", "%3B"), status)
    return [M.MapUpsertHost(host=host, source=source, confidence=confidence, facts=[
        M.FactSpec(what=f"reply:{family}", method="crawl", value=f"replies {len(urls)}, {next(iter(urls.values()))}, "
                   f"urls {';'.join([*urls][:URLS_CAP])}") for family, urls in held.items()]
    ).model_dump(exclude={"actor"}, exclude_none=True) for host, held in found.items()]
