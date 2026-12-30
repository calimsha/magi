"""Fixtures shared by the settings API's test files (`tests/test_web_api_settings*.py`)."""
import pytest
from fixtures.web import ENG

from magi.web import viewmodels


@pytest.fixture(autouse=True)
def no_docker(monkeypatch):
    """The sections that pick bindings read each binding's conform record from the runners: none here unless a test
    provides them."""
    monkeypatch.setattr(viewmodels, "binding_conform", lambda cfg, client: [])


def rows_of(c, eng: str = ENG) -> dict[str, dict]:
    """Every setting of an engagement's Settings model, by key."""
    return {r["key"]: r for g in c.get(f"{eng}/settings").json()["groups"] for card in g["cards"] for r in card["rows"]}
