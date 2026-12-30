"""Page numbers and windows: the one reading of a request's `page`, and the one clamp of a page to the pages there
are."""
from __future__ import annotations

PAGE = 30            # the rows of one page unless a view names its own
MAX_DIGITS = 9       # a number longer than this is cut, so the page asked stays a small int


def whole_number(raw: str | None) -> int | None:
    """The non-negative whole number `raw` spells in ASCII digits, else None."""
    n = (raw or "").strip()[:MAX_DIGITS]
    return int(n) if n.isascii() and n.isdigit() else None


def page_asked(raw: str | None) -> int:
    """The 1-based page a request's `page` names, the first when it is no number. It may lie past the last page."""
    return whole_number(raw) or 1


def page_window(total: int, page: int, size: int = PAGE) -> tuple[int, int]:
    """(`page` clamped to the pages there are, their number) for `total` rows."""
    pages = max(1, (total + size - 1) // size)
    return max(1, min(int(page or 1), pages)), pages


def paginate(rows: list, page: int, size: int = PAGE) -> dict:
    """A page of a list for the UI. `page` is clamped to the pages there are."""
    total = len(rows)
    page, pages = page_window(total, page, size)
    return {"rows": rows[(page - 1) * size: page * size], "page": page, "pages": pages, "size": size, "total": total}
