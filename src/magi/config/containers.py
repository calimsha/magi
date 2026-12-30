"""The names a pod's and a runner's container may have. No name matches both, and the name rules of magi-web's Docker
proxy (`docker/docker-proxy/web.cfg`) are these two, so the console reaches no other container of the kind."""
from __future__ import annotations

_NAME = "[a-z0-9][a-z0-9_.-]*"           # what follows the prefix: a docker container name's characters, lowercase
RUNNER_CONTAINER = f"^magi-runner-{_NAME}$"
POD_CONTAINER = f"^exegol-{_NAME}$"
