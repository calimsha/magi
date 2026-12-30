#!/usr/bin/env bash
# MAGI — bring the whole stack up (after a boot, a fresh clone, or a code change). Idempotent.
#
#   ./start.sh            start everything, wait for the UI, print the status
#   ./start.sh --build    same, rebuilding the images first (after code changes)
#   ./start.sh --status   report only
#   ./start.sh --down     stop the compose stack (volumes and CLI logins are kept) and remove the host agent's systemd user
#                         unit, so nothing starts at boot; the next ./start.sh installs it again
#   --force               with up/--build/--down: go ahead while a coordinator is live (its run dies with magi-core)
#
# What "everything" is: the compose project `magi` (docker-proxy, magi-core, magi-web, the pi runner), the host
# agent (`magi agent`, a systemd --user unit that runs the Exegol wrapper and compose for the web UI) and the host-side
# CLI (`uv run magi …`). Engagement containers are created later, per engagement, by the wrapper.
set -euo pipefail
cd "$(dirname "$(readlink -f "$0")")"

mode=up
build=()
force=0
for arg in "$@"; do
  case "$arg" in
    --build) build=(--build) ;;
    --status) mode=status ;;
    --down) mode=down ;;
    --force) force=1 ;;
    *) sed -n 2,9p "$0"; exit 2 ;;
  esac
done

say()  { printf '\033[1;32m▸\033[0m %s\n' "$*"; }
warn() { printf '\033[1;33m!\033[0m %s\n' "$*"; }
die()  { printf '\033[1;31m✗\033[0m %s\n' "$*" >&2; exit 1; }

docker_reachable() {
  docker info >/dev/null 2>&1 && return 0
  die "Docker does not answer this user. Start it: sudo systemctl enable --now docker. If it runs, let your user use it: sudo usermod -aG docker $(id -un), then reboot (your user's services keep the groups they started with)"
}

# everything this script calls, before it writes a file: one run names all that is missing
check_machine() {
  local missing=()
  command -v uv >/dev/null || missing+=("uv (https://docs.astral.sh/uv/)")
  command -v curl >/dev/null || missing+=("curl")
  command -v openssl >/dev/null || missing+=("openssl")
  if ! command -v docker >/dev/null; then
    missing+=("Docker Engine with its compose and buildx plugins (https://docs.docker.com/engine/install/)")
  else
    docker compose version >/dev/null 2>&1 || missing+=("Docker's compose plugin")
    docker buildx version >/dev/null 2>&1 || missing+=("Docker's buildx plugin")
  fi
  [ ${#missing[@]} -eq 0 ] || die "missing on this machine: $(printf '%s; ' "${missing[@]}")install them, then run this command again (docs/install.md)"
  docker_reachable
  systemctl --user show-environment >/dev/null 2>&1 \
    || die "no systemd user session here, and the host agent runs in one: log in as $(id -un) itself (on the console or over ssh, not through su or sudo), then run this command again"
}

# compose up/down can stop or recreate magi-core (where coordinators run) and the runners (where their sessions run)
refuse_if_live() {
  [ "$force" = 1 ] && return 0
  command -v uv >/dev/null || die "uv is not installed: cannot check for live coordinators (pass --force to skip the check)"
  local live sep='; '
  live=$(uv run --quiet magi runtime live --root engagements) \
    || die "could not check for live coordinators (uv run magi runtime live failed); pass --force to skip the check"
  [ -z "$live" ] && return 0
  die "live run(s): ${live//$'\n'/$sep} — stop them first (web UI or \`uv run magi stop -d engagements/<type>/<slug>\`; a magi process listed with its host pid ends with its session, or \`kill <pid>\`), or pass --force (their runs die)"
}

agent_health() {
  curl -fsS -m 3 --unix-socket .magi/agent.sock -H "X-Magi-Token: ${MAGI_AGENT_TOKEN:-}" http://magi-agent/health 2>/dev/null
}

status() {
  echo; say "compose project magi"
  docker compose ps --format 'table {{.Name}}\t{{.Status}}' 2>/dev/null || warn "compose stack not running"
  echo; say "host agent (magi-agent.service)"
  printf '  unit: %s / %s\n' "$(systemctl --user is-enabled magi-agent.service 2>/dev/null || echo not-installed)" \
                            "$(systemctl --user is-active magi-agent.service 2>/dev/null || echo inactive)"
  if h=$(agent_health); then printf '  health: %s\n' "$(echo "$h" | cut -c1-160)"; else warn "  health: agent not answering on .magi/agent.sock; its log says why: journalctl --user -u magi-agent.service -n 30"; fi
  echo; say "web UI"
  if curl -fs -m 3 -o /dev/null http://127.0.0.1:8781/healthz; then
    echo "  http://127.0.0.1:8781  (sign in with MAGI_WEB_TOKEN from .env)"
  else
    warn "  not answering on 127.0.0.1:8781; its log says why: docker compose logs --tail 30 magi-web"
  fi
  if [ -d "/lib/modules/$(uname -r)" ]; then
    [ -c /dev/net/tun ] && echo "  tun device: ok" || warn "  /dev/net/tun missing: VPN tunnels cannot be created"
  else
    warn "  no kernel module tree for the running kernel ($(uname -r)): VPN tunnels cannot be created until you reboot"
  fi
}

if [ "$mode" = down ]; then
  docker_reachable
  refuse_if_live
  say "stopping the compose stack (volumes kept)"
  docker compose down
  unit=~/.config/systemd/user/magi-agent.service
  if [ -e "$unit" ]; then
    say "removing the host agent unit"
    systemctl --user disable --now -q magi-agent.service || die "could not stop and disable magi-agent.service (the unit is kept)"
    rm -f "$unit"
    systemctl --user daemon-reload
  else
    say "host agent unit not installed"
  fi
  exit 0
fi

if [ "$mode" = status ]; then
  set -a; [ -f .env ] && . ./.env; set +a
  status
  exit 0
fi

# ---------------------------------------------------------------- preconditions
check_machine
# harness.yaml, the stack's configuration, is the operator's (untracked): made from the tracked harness.default.yaml
# when it is missing, before anything reads it and before compose binds it (compose makes a missing bind source a
# directory)
if [ ! -e harness.yaml ]; then
  cp harness.default.yaml harness.yaml
  say "harness.yaml created from harness.default.yaml: the stack's configuration, yours to edit (it has no binding: add them on the web's Settings page, with magi config set-binding / set-role, or by uncommenting its examples)"
fi
[ -f harness.yaml ] || die "harness.yaml is not a file (a docker compose up without one makes a directory there): remove it and run ./start.sh again"
if [ ! -f .env ]; then
  install -m 600 .env.example .env   # owner-only: it holds the API keys and tokens (sed -i below keeps the mode)
  sed -i "s/^MAGI_WEB_TOKEN=.*/MAGI_WEB_TOKEN=$(openssl rand -hex 24)/; s/^MAGI_AGENT_TOKEN=.*/MAGI_AGENT_TOKEN=$(openssl rand -hex 24)/; \
          s/^MAGI_AGENT_INSTALL_TOKEN=.*/MAGI_AGENT_INSTALL_TOKEN=$(openssl rand -hex 24)/; \
          s/^MAGI_UID=.*/MAGI_UID=$(id -u)/; s/^MAGI_GID=.*/MAGI_GID=$(id -g)/" .env
  warn ".env created from .env.example with fresh tokens — set in it the API key of each provider your bindings use (ANTHROPIC_API_KEY, OPENAI_API_KEY, MISTRAL_API_KEY, …), then run the same command again"
  exit 1
fi
set -a; . ./.env; set +a
[ -n "${MAGI_WEB_TOKEN:-}" ] || die "MAGI_WEB_TOKEN is empty in .env, and the web UI does not start without it: put the output of 'openssl rand -hex 24' behind the ="
[ -n "${MAGI_AGENT_TOKEN:-}" ] || die "MAGI_AGENT_TOKEN is empty in .env, and the host agent does not start without it: put the output of 'openssl rand -hex 24' behind the ="
wrapper=${MAGI_EXEGOL_WRAPPER:-$(command -v exegol || echo "$HOME/.local/bin/exegol")}
command -v "$wrapper" >/dev/null || warn "Exegol wrapper not found at '$wrapper': pods cannot be created. Install it (pipx install exegol), or set MAGI_EXEGOL_WRAPPER in .env"
refuse_if_live

# ---------------------------------------------------------------- host side: CLI + agent
say "host CLI (uv sync)"
uv sync -q
# The stack's containers have no Exegol install: record the host's wrapper path in .env (once; an operator value is
# kept) so the wrapper commands magi-core/magi-web print name it.
missing=$(uv run --quiet python - <<'PY'
import shutil
from pathlib import Path
from magi.config import exegol as e
env = {ln.split("=", 1)[0].strip() for ln in Path(".env").read_text().splitlines() if "=" in ln and not ln.lstrip().startswith("#")}
found = shutil.which(e.wrapper_bin())
if e.ENV_WRAPPER not in env and found:
    print(f"{e.ENV_WRAPPER}={found}")
PY
) || die "could not resolve the Exegol wrapper path (uv run python failed)"
if [ -n "$missing" ]; then
  printf '%s\n' "# host path of the Exegol wrapper (resolved by start.sh; edit to override)" "$missing" >> .env
  set -a; . ./.env; set +a
  say ".env: recorded the Exegol wrapper path for the stack"
fi
unit=~/.config/systemd/user/magi-agent.service
unit_tpl=$(<deploy/magi-agent.service)
unit_text=${unit_tpl//@REPO@/"$PWD"}
unit_text=${unit_text//@UV@/"$(command -v uv)"}
if [ "$unit_text" != "$(cat "$unit" 2>/dev/null)" ]; then
  mkdir -p ~/.config/systemd/user && printf '%s\n' "$unit_text" > "$unit"
  systemctl --user daemon-reload
  say "host agent unit installed"
fi
systemctl --user enable -q magi-agent.service 2>/dev/null || true
if [ ${#build[@]} -gt 0 ] || ! systemctl --user is-active -q magi-agent.service; then
  systemctl --user restart magi-agent.service
fi
if [ "$(loginctl show-user "$USER" -p Linger --value 2>/dev/null)" != yes ]; then
  warn "user services only start at login (loginctl enable-linger $USER to start the agent at boot)"
fi

# ---------------------------------------------------------------- the stack
if [ ${#build[@]} -gt 0 ]; then
  say "syncing runner pins (Dockerfile ARGs from harness.yaml)"
  uv run magi runtime pins --sync || die "the runner's versions could not be read from harness.yaml, so nothing was built: correct what the line above names, then run ./start.sh --build again"
  # git's exit 1 is a difference; another failure (no repository) says nothing of the pins
  differs=0
  git diff --quiet HEAD -- docker/runner-pi/Dockerfile 2>/dev/null || differs=$?
  [ "$differs" != 1 ] || warn "harness.yaml names other versions of the runner's programs than this checkout's harness.default.yaml, and the runner is built with those of harness.yaml. To take the checkout's, copy cli_version and extension_version into harness.yaml and run ./start.sh --build again"
fi
say "compose up${build:+ (with build)}"
# the proxies read their allowlist (docker/docker-proxy/*.cfg) as they start, and compose does not see that one changed
docker compose up -d --no-deps --force-recreate docker-proxy docker-proxy-web
docker compose up -d "${build[@]}"

say "waiting for the web UI"
for _ in $(seq 1 60); do
  curl -fsS -m 2 -o /dev/null http://127.0.0.1:8781/healthz 2>/dev/null && break
  sleep 1
done
for _ in $(seq 1 15); do agent_health >/dev/null && break; sleep 1; done

say "runners"
uv run magi runtime check 2>&1 | sed 's/^/  /' || warn "magi runtime check failed (runners still starting? run it again in a minute)"

status
