"""Pod lifecycle against a real Docker daemon; `test_pod_gateway.py` has the pods the Exegol wrapper creates."""
from pathlib import Path

import pytest
import yaml
from fixtures.engyaml import engagement_model

from magi.pods.manager import PodError, PodManager

ROOT = Path(__file__).resolve().parents[2]


@pytest.fixture(scope="module")
def pm(docker_client):
    cfg = yaml.safe_load((ROOT / "tests" / "fixtures" / "harness.yaml").read_text())["pods"]
    return PodManager(cfg, client=docker_client)


def test_starting_a_pod_that_is_not_there_fails(pm, tmp_path):
    with pytest.raises(PodError, match="no container exegol-definitely-missing"):
        pm.start(engagement_model("lab", "definitely-missing"), tmp_path)


