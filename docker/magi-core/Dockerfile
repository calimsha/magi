# magi-core: coordinator, event store, exec service, worker-MCP hubs, CLI, and the web UI (magi-web runs this image).
# Base images pinned by digest; `magi runtime pins` names how to bump them.
#
# Stage `client`: builds the web client (Vue, Vite) from the lockfile; only its `dist/` reaches the final image, so
# Node, node_modules and the sources stay out of it, and nothing built is committed. The client imports the colour
# scheme list and the pages' words from `../themes.json` and `../words.json`, siblings of its directory in the repo:
# `/themes.json` and `/words.json` here.
FROM node:26-trixie-slim@sha256:a74d637856659a6f5bb7e8e815a0c9c0be1901711ae0d0279c1e8a53e8d0c27e AS client
WORKDIR /client
COPY src/magi/web/client/package.json src/magi/web/client/package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY src/magi/web/client ./
COPY src/magi/web/themes.json src/magi/web/words.json /
RUN npm run build

FROM python:3.14-slim-trixie@sha256:6d1ef73b35eb9aa9e2e268517bc82e2e8ec7a74dbac397b46c70b020331084d0
# Docker publishes no checksum for its static binaries: DOCKER_SHA256 is the sha256 of the versioned tarball
# (`curl -fsSL <url> | sha256sum`); bump both together.
ARG DOCKER_VERSION=29.10.2
ARG DOCKER_SHA256=6813af07af22b513006ef8c5a06ce9de8e19342274fdd300999ebd11ef5501d9
ARG UV_VERSION=0.14.0
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates curl git \
 && rm -rf /var/lib/apt/lists/* \
 && curl -fsSL -o /tmp/docker.tgz "https://download.docker.com/linux/static/stable/x86_64/docker-${DOCKER_VERSION}.tgz" \
 && echo "${DOCKER_SHA256}  /tmp/docker.tgz" | sha256sum -c - \
 && tar -xzf /tmp/docker.tgz -C /usr/local/bin --strip-components=1 docker/docker \
 && rm -f /tmp/docker.tgz \
 && docker --version \
 && pip install --no-cache-dir "uv==${UV_VERSION}"
WORKDIR /magi
COPY pyproject.toml uv.lock README.md ./
COPY src ./src
COPY --from=client /client/dist ./src/magi/web/client/dist
# compiled here: the service's user cannot write the bytecode, so each `magi` would compile all it imports
RUN uv sync --frozen --no-dev && ln -s /magi/.venv/bin/magi /usr/local/bin/magi \
 && python -m compileall -q -j 0 /usr/local/lib/python3.14 .venv src
# content/ and harness.yaml are bind-mounted (editable without a rebuild); engagements/ is a bind mount too.
ENV MAGI_HARNESS_YAML=/magi/harness.yaml MAGI_IN_CONTAINER=1 PYTHONUNBUFFERED=1
# The one process of its own keeps the gateways' rules; runs are `docker exec`ed beside it, so its end is never the container's.
CMD ["sh", "-c", "while :; do magi gateway keep; sleep 2; done"]
