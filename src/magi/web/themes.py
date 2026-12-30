"""The colour schemes, listed once in `themes.json`, which the client reads too. A browser's choice is a cookie, and
harness.yaml's `web.theme` stands in for one that has none. The colours are the client's (`client/src/skin.css`), and
the sign-in page's few are in `static/login.css`."""
from __future__ import annotations

import json
from pathlib import Path

from magi.config import defaults as D

SPEC = json.loads(Path(__file__).with_name("themes.json").read_text())
THEMES = tuple(s["id"] for s in SPEC["schemes"])
COOKIE = "magi_theme"


def pick(cookie: str | None, cfg: dict | None = None) -> str:
    """The scheme to show: the browser's cookie, else harness.yaml's `web.theme`, else the default. An unknown name
    counts as none."""
    if cookie is not None and cookie in THEMES:
        return cookie
    conf = ((cfg or {}).get("web") or {}).get("theme")
    return conf if isinstance(conf, str) and conf in THEMES else D.WEB["theme"]
