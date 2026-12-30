"""Fixtures shared by the system API's test files (`tests/test_web_api_system*.py`)."""


RUNNER = "magi-runner-pi"


def _actions(out: dict) -> list[str]:
    return [r["action"] for r in out["rows"]]


def host(c, slug: str, /, **args):
    """The response of host command `slug`, posted to the root command route as the System page posts it:
    confirmed."""
    return c.post(f"/api/commands/{slug}", json={**args, "confirm": "yes"})
