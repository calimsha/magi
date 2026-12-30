"""The frozen harness configuration the unit suite runs on (`tests/fixtures/harness.yaml`), and the default the checkout
ships (`harness.default.yaml`), for the tests of the shipped configuration.

Import from here, never from `conftest`: pytest imports every conftest.py as the module `conftest`, so
tests/integration/conftest.py shadows tests/conftest.py."""
import re
import shutil
from pathlib import Path

from fixtures.engyaml import load_yaml

REPO = Path(__file__).resolve().parents[2]
FROZEN_HARNESS = Path(__file__).resolve().parent / "harness.yaml"
DEFAULT_HARNESS = REPO / "harness.default.yaml"

# the Exegol host settings as the pod manager resolves them from env; `exegol` keeps wrapper commands PATH-relative, and
# the image and My-Resources (a directory no host holds) are pinned so an operator's .env never reaches a test
EXEGOL_ENV = {"MAGI_EXEGOL_WRAPPER": "exegol", "MAGI_EXEGOL_IMAGE": "free",
              "MAGI_EXEGOL_MY_RESOURCES": "/nonexistent-magi-unit-tests/my-resources"}


def frozen_cfg() -> dict:
    """The frozen harness configuration as a fresh dict, which the caller may change."""
    return load_yaml(FROZEN_HARNESS)


def frozen_harness_in(d) -> Path:
    """A copy of the frozen harness.yaml as `d/harness.yaml`; `d` exists."""
    return Path(shutil.copy(FROZEN_HARNESS, Path(d) / "harness.yaml"))


def default_examples_text() -> str:
    """harness.default.yaml with its examples taken as its comments say: `bindings: {}` and `roles: {}` each become
    the mapping commented out under it."""
    text = DEFAULT_HARNESS.read_text()
    for key in ("bindings", "roles"):
        m = re.search(rf"^{key}: \{{\}}\n((?:  # .*\n)+)", text, re.MULTILINE)
        assert m, f"harness.default.yaml holds no commented example under `{key}: {{}}`"
        text = text[:m.start()] + f"{key}:\n" + re.sub(r"^  # ", "  ", m.group(1), flags=re.MULTILINE) + text[m.end():]
    return text
