"""Pod lifecycle against a real Docker daemon; `test_pod_gateway.py` has the pods that stand behind a gateway."""
import shutil
from pathlib import Path

import pytest
import yaml
from fixtures.engyaml import amend_engagement, engagement_model, new_engagement

from magi.commands.pods import HostPods
from magi.config.paths import harness_cfg
from magi.engagement.models import pod_container
from magi.exec.dockerapi import by_name
from magi.pods.manager import PodError, PodManager

ROOT = Path(__file__).resolve().parents[2]


@pytest.fixture(scope="module")
def pm(docker_client):
    cfg = yaml.safe_load((ROOT / "tests" / "fixtures" / "harness.yaml").read_text())["pods"]
    return PodManager(cfg, client=docker_client)


def test_starting_a_pod_that_is_not_there_fails(pm, tmp_path):
    with pytest.raises(PodError, match="no container exegol-definitely-missing"):
        pm.start(engagement_model("lab", "definitely-missing"), tmp_path)


@pytest.mark.timeout(1500)            # the image's first setup alone takes minutes
def test_a_process_past_the_memory_limit_is_ended_and_the_pod_answers_until_the_limit_is_lifted(tmp_path, docker_client, exegol_image):
    """The least limit the setting takes, so a pod is seen to start and stand in it. The process fills 1 GiB, which the
    host's swap would hold if it were not under the limit."""
    if shutil.which("exegol") is None:
        pytest.skip("the Exegol wrapper is not installed")
    slug, image = "mem-itest", exegol_image.rpartition(":")[2]
    d = amend_engagement(new_engagement(tmp_path / "engagements/osints" / slug, slug, "osint"),
                         pod={"image": image, "memory": "512m", "desktop": True})
    pods = HostPods(d, harness_cfg)

    def ran(*argv: str) -> int | None:
        return by_name(docker_client, pod_container(slug)).exec_run(list(argv)).exit_code
    fills = ("python3", "-c", "len(b'x' * (1 << 30))")
    try:
        assert "memory: 512m at most" in pods.up(no_wait=False)
        assert ran(*fills) == 137
        assert pods.status()["status"] == "running" and ran("true") == 0
        amend_engagement(d, pod={"image": image, "desktop": True})
        pods.up(no_wait=True)
        assert pods.status()["memory"] is None and ran(*fills) == 0
    finally:
        pods.remove(reason="the test is over")


