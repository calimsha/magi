import os

import pytest

if not os.environ.get("MAGI_INTEGRATION"):
    collect_ignore_glob = ["test_*.py"]


@pytest.fixture(scope="session")
def docker_client():
    import docker
    return docker.from_env()


@pytest.fixture(scope="session")
def exegol_image() -> str:
    """The Exegol image the throwaway containers run: `MAGI_INTEGRATION_IMAGE`, else the full image."""
    return os.environ.get("MAGI_INTEGRATION_IMAGE") or "registry.exegol.com/exegol:full"
