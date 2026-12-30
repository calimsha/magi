"""The colour schemes (`web/themes.py`, listed once in `web/themes.json`): the neutral ones lead, the default is the
config's, and the skin and the sign-in page each carry a block of colours for every scheme and for no other."""
import re
from pathlib import Path

from magi.config import defaults as D
from magi.web import themes as TH

WEB = Path(TH.__file__).parent


def test_the_list_offers_the_neutral_schemes_first_and_the_evangelion_style_ones_with_a_pilot():
    schemes = {s["id"]: s for s in TH.SPEC["schemes"]}
    neutral = [schemes[t]["family"] == "neutral" for t in TH.THEMES]
    assert neutral == sorted(neutral, reverse=True) and any(neutral) and not all(neutral)
    assert all((s["mascot"] is None) == (s["family"] == "neutral") for s in schemes.values())
    assert TH.SPEC["default"] == D.WEB["theme"] and D.WEB["theme"] in TH.THEMES


def test_a_cookie_or_web_theme_naming_a_known_scheme_wins_over_the_default():
    assert TH.pick(None) == D.WEB["theme"] and TH.pick("nope", {"web": {"theme": "nope"}}) == D.WEB["theme"]
    assert TH.pick("dark", {"web": {"theme": "magi"}}) == "dark"
    assert TH.pick(None, {"web": {"theme": "eva01"}}) == "eva01" and TH.pick("light") == "light"


def _blocks(css: str) -> set[str]:
    return set(re.findall(r"html\[data-theme=['\"]?([a-z0-9]+)['\"]?\]", css))


def test_the_skin_and_the_sign_in_page_carry_colours_for_exactly_the_listed_schemes():
    assert _blocks((WEB / "client/src/skin.css").read_text()) == set(TH.THEMES)
    assert _blocks((WEB / "static/login.css").read_text()) == set(TH.THEMES)
