#!/bin/sh
# Starts the runners' proxy. MAGI_LOCAL_MODEL (compose.yaml, .env): the one server of the operator's own network it also lets a
# runner reach, `host:port`, for a model he serves himself; empty: none.
set -eu
at=${MAGI_LOCAL_MODEL:-}
: > /tmp/local.conf
if [ -n "$at" ]; then
  host=${at%:*} port=${at##*:}
  case "$host" in ''|.*|*[!A-Za-z0-9.-]*) echo "MAGI_LOCAL_MODEL=$at: expected host:port, as in host.docker.internal:11434" >&2; exit 2;; esac
  case "$port" in ''|*[!0-9]*) echo "MAGI_LOCAL_MODEL=$at: expected host:port, as in host.docker.internal:11434" >&2; exit 2;; esac
  printf 'acl local_name dstdomain -n %s\nacl local_port port %s\nhttp_access allow local_name local_port\n' "$host" "$port" > /tmp/local.conf
fi
exec /usr/sbin/squid-gnutls -N
