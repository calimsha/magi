# Runner: pi (@earendil-works/pi-coding-agent), driven over `pi --mode rpc` (JSONL on stdin/stdout).
# Each provider the harness's bindings name reaches pi through its API key in the service environment (compose.yaml
# passes it from .env when set there) or through a login made in the runner (`/login <provider>`, kept in the home
# volume). @gotgenes/pi-anthropic-auth, which shapes the Anthropic subscription login for a runner command that loads
# it, is in an image built with PI_AUTH_EXTENSION=1 alone (compose.yaml passes MAGI_PI_AUTH_EXTENSION from .env;
# default 0).
# Worker tool isolation is per session: `-ne`, only the extensions the harness names with `-e`, `--tools 'mcp__magi__*'`,
# and /opt/pi-ext/magi.ts refusing every other tool name.
# Base images are pinned by digest; `magi runtime pins` names how to bump them.
FROM node:26-trixie-slim@sha256:a74d637856659a6f5bb7e8e815a0c9c0be1901711ae0d0279c1e8a53e8d0c27e AS node
FROM debian:trixie-slim@sha256:faa19aad47c2bab02ff384beff2e98af8a452d6a089015a639b502e123d48979
ARG PI_VERSION=1.12.0
ARG PI_AUTH_VERSION=3.10.0
# libatomic1: Node 26 links it, and the slim image has none.
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates curl git libatomic1 procps \
 && rm -rf /var/lib/apt/lists/*
# pi requires node >= 22.19.0; Debian suites ship older.
COPY --from=node /usr/local/bin/node /usr/local/bin/node
COPY --from=node /usr/local/lib/node_modules /usr/local/lib/node_modules
RUN ln -s /usr/local/lib/node_modules/npm/bin/npm-cli.js /usr/local/bin/npm \
 && ln -s /usr/local/lib/node_modules/npm/bin/npx-cli.js /usr/local/bin/npx \
 && node -e 'const [a,b]=process.versions.node.split(".").map(Number);process.exit(a>22||(a===22&&b>=19)?0:1)'
RUN npm install -g --ignore-scripts --no-audit --no-fund @earendil-works/pi-coding-agent@${PI_VERSION} && pi --version
# Extensions live outside the home volume (a named volume seeds from the image only on its first creation).
# With PI_AUTH_EXTENSION=1 the auth extension is installed at PI_AUTH_VERSION. --legacy-peer-deps: its
# pi-ai/pi-coding-agent peers are supplied by the running pi; a physical copy here would bypass pi's extension module
# mapping. auth-entries.txt lists the package's pi.extensions entries (relative to its package dir); a runner command
# that loads the extension (`runtime.runners.pi.command` with `-e`) names the first one.
ARG PI_AUTH_EXTENSION=0
RUN mkdir -p /opt/pi-ext && case "${PI_AUTH_EXTENSION}" in 0) exit 0 ;; 1) ;; \
      *) echo "PI_AUTH_EXTENSION must be 0 or 1, not '${PI_AUTH_EXTENSION}'" >&2; exit 1 ;; esac \
 && cd /opt/pi-ext && npm init -y >/dev/null \
 && npm install --omit=dev --ignore-scripts --legacy-peer-deps --no-audit --no-fund @gotgenes/pi-anthropic-auth@${PI_AUTH_VERSION} \
 && node -e "const m=require('/opt/pi-ext/node_modules/@gotgenes/pi-anthropic-auth/package.json');if(!m.pi||!m.pi.extensions)process.exit(1);console.log(m.pi.extensions.join('\n'))" > /opt/pi-ext/auth-entries.txt \
 && cat /opt/pi-ext/auth-entries.txt
# magi.ts: the worker's MCP server, the tool-name refusal hook and the context hook; evict.ts: the eviction of old
# tool results the context hook applies; stop.ts: the stop before a model call at the context line or a wrap-up
# turn's call count; callsource.ts: the caller a request to Mistral names, loaded by every session of a runner
# command that names it (`runtime.runners.pi.command` with `-e`). models.json: catalog entries pi does not ship
# (claude-mythos-5-2, zai-glm-5-3-flash, mistral-5-flash); the runner setup copies it into pi's agent dir in the
# home volume.
COPY magi.ts evict.ts stop.ts callsource.ts models.json /opt/pi-ext/
RUN useradd -m -u 1000 -s /bin/bash runner \
 && mkdir -p /home/runner/work /home/runner/.pi/agent && chown -R runner:runner /home/runner
USER runner
WORKDIR /home/runner/work
ENV HOME=/home/runner PI_TELEMETRY=0 PI_SKIP_VERSION_CHECK=1
CMD ["sleep", "infinity"]
