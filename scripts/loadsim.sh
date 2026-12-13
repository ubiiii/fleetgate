#!/usr/bin/env bash
# Starts fleetd (in-memory store by default, or Postgres if FLEETGATE_PG_DSN
# is set) and runs loadsim against it. Extra fleetd flags via FLEETD_FLAGS.
# Usage: scripts/loadsim.sh [loadsim flags]
set -euo pipefail
cd "$(dirname "$0")/.."
WORK=$(pwd)/demo-data/loadsim
BIN=$(pwd)/bin
mkdir -p "$BIN" && rm -rf "$WORK" && mkdir -p "$WORK"
go build -o "$BIN/" ./cmd/fleetd ./cmd/fleetctl ./cmd/loadsim

STORE=memory
[ -n "${FLEETGATE_PG_DSN:-}" ] && STORE=postgres
"$BIN/fleetd" serve -dev -data-dir "$WORK" -store "$STORE" -admin-addr 127.0.0.1:28080 \
  -device-addr 127.0.0.1:28443 -log-level error ${FLEETD_FLAGS:-} >"$WORK/fleetd.log" 2>&1 &
PID=$!
trap 'kill $PID 2>/dev/null || true' EXIT
for _ in $(seq 50); do curl -sf http://127.0.0.1:28080/healthz >/dev/null && break; sleep 0.1; done

export FLEETCTL_API=http://127.0.0.1:28080
OPS=$("$BIN/fleetd" token -data-dir "$WORK" -sub loadsim -role operator)
TENANT=$(FLEETCTL_TOKEN=$OPS "$BIN/fleetctl" tenant create -name loadsim | sed -n 's/^  "id": "\(.*\)",$/\1/p')
ADMIN=$("$BIN/fleetd" token -data-dir "$WORK" -sub loadsim -role tenant_admin -tenant "$TENANT")
echo "store=$STORE"
"$BIN/loadsim" -api http://127.0.0.1:28080 -device https://127.0.0.1:28443 -ca "$WORK/ca.pem" \
  -token "$ADMIN" -tenant "$TENANT" "$@"
