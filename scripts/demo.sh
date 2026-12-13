#!/usr/bin/env bash
# fleetgate local demo: the whole story on loopback, in-memory store, no
# Docker. Runs fleetd, 8 device agents for one customer and 1 for another,
# then walks through enrollment, rotation, config, a signed rollout, a
# canary halt on bad firmware, revocation, tenant isolation, break-glass
# support access, and audit-log verification.
set -euo pipefail

cd "$(dirname "$0")/.."
ROOT=$(pwd)
WORK="$ROOT/demo-data"
BIN="$ROOT/bin"
ADMIN_ADDR=127.0.0.1:18080
DEVICE_ADDR=127.0.0.1:18443
export FLEETCTL_API="http://$ADMIN_ADDR"

step() { printf '\n\033[1;36m==> %s\033[0m\n' "$*"; }
note() { printf '    %s\n' "$*"; }
field() { sed -n "s/^  \"$1\": \"\{0,1\}\([^\",]*\)\"\{0,1\},\{0,1\}$/\1/p" | head -1; }

PIDS=()
cleanup() {
  for p in "${PIDS[@]:-}"; do kill "$p" 2>/dev/null || true; done
  wait 2>/dev/null || true
}
trap cleanup EXIT

step "Build"
mkdir -p "$BIN"
go build -o "$BIN/" ./cmd/fleetd ./cmd/agent ./cmd/fleetctl
rm -rf "$WORK" && mkdir -p "$WORK/logs"
fleetctl() { "$BIN/fleetctl" "$@"; }
tok() { "$BIN/fleetd" token -data-dir "$WORK/fleetd" -sub "$1" -role "$2" ${3:+-tenant "$3"} -ttl 1h; }

step "Start fleetd (in-memory store, 15s device certificates so rotation is visible)"
"$BIN/fleetd" serve -dev -data-dir "$WORK/fleetd" -store memory \
  -admin-addr "$ADMIN_ADDR" -device-addr "$DEVICE_ADDR" -cert-ttl 15s -checkpoint-interval 5s \
  >"$WORK/logs/fleetd.log" 2>&1 &
PIDS+=($!)
for _ in $(seq 50); do curl -sf "$FLEETCTL_API/healthz" >/dev/null && break; sleep 0.1; done
note "operator API http://$ADMIN_ADDR, device mTLS https://$DEVICE_ADDR"

OPS=$(tok ops@vendor operator)
ACME=$(FLEETCTL_TOKEN=$OPS fleetctl tenant create -name "Acme Retail" | field id)
GLOBEX=$(FLEETCTL_TOKEN=$OPS fleetctl tenant create -name "Globex Clinics" | field id)
ALICE=$(tok alice@acme tenant_admin "$ACME")
BOB=$(tok bob@globex tenant_admin "$GLOBEX")
SAM=$(tok sam@vendor-support support)
note "tenants: Acme=$ACME Globex=$GLOBEX"

step "Vendor creates an offline TUF repository (2-of-3 root keys); devices ship with root v1"
FLEETCTL_TOKEN=$OPS fleetctl tuf init -repo "$WORK/tuf-repo"
FLEETCTL_TOKEN=$OPS fleetctl tuf publish -repo "$WORK/tuf-repo"
TRUSTED_ROOT="$WORK/tuf-repo/metadata/1.root.json"

step "Enroll devices: each gets a one-time token, generates its own key, receives a 15s cert"
start_agent() { # name tenant-token tenant extra-args...
  local name=$1 token=$2 tenant=$3; shift 3
  local enroll
  enroll=$(FLEETCTL_TOKEN=$token fleetctl token create -tenant "$tenant" -ttl 10m -ca-out "$WORK/ca.pem" 2>/dev/null)
  LAST_TOKEN=$enroll
  "$BIN/agent" -server "https://$DEVICE_ADDR" -ca "$WORK/ca.pem" -token "$enroll" -name "$name" \
    -tuf-root "$TRUSTED_ROOT" -heartbeat 1s "$@" >"$WORK/logs/$name.log" 2>&1 &
  PIDS+=($!)
}
for i in 1 2 3 4 5 6 7 8; do start_agent "acme-cam-0$i" "$ALICE" "$ACME" -firmware 1.0.0 -bad-firmware 2.0.0; done
start_agent globex-door-01 "$BOB" "$GLOBEX" -firmware 1.0.0
sleep 3
DEVICES=$(FLEETCTL_TOKEN=$ALICE fleetctl device list -tenant "$ACME" | grep -o '"id": "dev_[0-9a-f]*"' | cut -d'"' -f4)
DEV1=$(echo "$DEVICES" | sed -n 1p); DEV2=$(echo "$DEVICES" | sed -n 2p); DEV8=$(echo "$DEVICES" | sed -n 8p)
note "Acme devices enrolled: $(echo "$DEVICES" | wc -l)"
GLOBEX_DEV=$(FLEETCTL_TOKEN=$BOB fleetctl device list -tenant "$GLOBEX" | grep -o '"id": "dev_[0-9a-f]*"' | cut -d'"' -f4)
note "replaying the enrollment token globex-door-01 already used:"
"$BIN/agent" -server "https://$DEVICE_ADDR" -ca "$WORK/ca.pem" -token "$LAST_TOKEN" -name replay 2>&1 | sed 's/^/    /' || true

step "Certificate rotation: agents rotate at 2/3 of lifetime (here ~10s)"
sleep 9
FLEETCTL_TOKEN=$ALICE fleetctl device get -tenant "$ACME" -device "$DEV1" \
  | grep -E '"serial"|"not_after"' | sed 's/^ */    /'
note "(each line pair is one certificate issued to $DEV1)"

step "Remote config: operator sets desired state, device long-poll picks it up"
FLEETCTL_TOKEN=$ALICE fleetctl config set -tenant "$ACME" -device "$DEV1" \
  -json '{"stream":{"resolution":"1080p","fps":15},"retention_days":30}' | grep -E 'desired_version|in_sync' | sed 's/^ */    /'
sleep 1
FLEETCTL_TOKEN=$ALICE fleetctl config get -tenant "$ACME" -device "$DEV1" | grep -E 'version|in_sync' | sed 's/^ */    /'

step "Signed firmware 1.1.0: sign offline, publish, staged rollout 25% -> 50% -> 100%"
head -c 4096 /dev/urandom >"$WORK/cam-1.1.0.bin"
FLEETCTL_TOKEN=$OPS fleetctl firmware add -repo "$WORK/tuf-repo" -file "$WORK/cam-1.1.0.bin" -version 1.1.0
RO=$(FLEETCTL_TOKEN=$ALICE fleetctl rollout create -tenant "$ACME" -target cam-1.1.0.bin -stages 25,50,100 -threshold 0.2 -min-reports 1 | field id)
for _ in $(seq 30); do
  ST=$(FLEETCTL_TOKEN=$ALICE fleetctl rollout get -tenant "$ACME" -id "$RO" | field status)
  [ "$ST" != active ] && break; sleep 1
done
FLEETCTL_TOKEN=$ALICE fleetctl rollout get -tenant "$ACME" -id "$RO" | grep -E '"status"|"stage_percent"|"cohort"|"succeeded"|"failed"' | sed 's/^ */    /'

step "Bad firmware 2.0.0: canary devices fail their health check, rollout auto-halts"
head -c 4096 /dev/urandom >"$WORK/cam-2.0.0.bin"
FLEETCTL_TOKEN=$OPS fleetctl firmware add -repo "$WORK/tuf-repo" -file "$WORK/cam-2.0.0.bin" -version 2.0.0
RO2=$(FLEETCTL_TOKEN=$ALICE fleetctl rollout create -tenant "$ACME" -target cam-2.0.0.bin -stages 25,50,100 -threshold 0.2 -min-reports 1 | field id)
for _ in $(seq 30); do
  ST=$(FLEETCTL_TOKEN=$ALICE fleetctl rollout get -tenant "$ACME" -id "$RO2" | field status)
  [ "$ST" != active ] && break; sleep 1
done
FLEETCTL_TOKEN=$ALICE fleetctl rollout get -tenant "$ACME" -id "$RO2" | grep -E '"status"|"status_reason"|"stage_percent"|"failed"' | sed 's/^ */    /'
sleep 2 # inventory comes from heartbeats, which fleetd batches every second
note "firmware on Acme devices now (canaries rolled back to 1.1.0; others never offered 2.0.0):"
FLEETCTL_TOKEN=$ALICE fleetctl device list -tenant "$ACME" | grep -o '"firmware_version": "[^"]*"' | sort | uniq -c | sed 's/^ */    /'

step "Revocation: Acme revokes a device; its next request is refused"
FLEETCTL_TOKEN=$ALICE fleetctl device revoke -tenant "$ACME" -device "$DEV8"
sleep 2
grep -m1 -E 'heartbeat failed' "$WORK/logs/"acme-cam-0*.log | sed 's/^.*logs\//    /' || true

step "Tenant isolation: Globex's admin cannot read Acme's device, even by ID"
FLEETCTL_TOKEN=$BOB fleetctl device get -tenant "$ACME" -device "$DEV1" 2>&1 | sed 's/^/    Acme tenant in URL: /' || true
FLEETCTL_TOKEN=$BOB fleetctl device get -tenant "$GLOBEX" -device "$DEV1" 2>&1 | sed 's/^/    own tenant + Acme device ID: /' || true

step "Break-glass: support has no standing access"
FLEETCTL_TOKEN=$SAM fleetctl device get -tenant "$ACME" -device "$DEV1" 2>&1 | sed 's/^/    support read, no grant: /' || true
GRANT=$(FLEETCTL_TOKEN=$SAM fleetctl breakglass request -tenant "$ACME" -devices "$DEV1" \
  -reason "ticket 4411: camera drops stream after 1.1.0" -duration 10s | field id)
note "support requested grant $GRANT (pending)"
FLEETCTL_TOKEN=$SAM fleetctl breakglass approve -tenant "$ACME" -id "$GRANT" 2>&1 | sed 's/^/    support self-approve: /' || true
FLEETCTL_TOKEN=$ALICE fleetctl breakglass approve -tenant "$ACME" -id "$GRANT" | grep -E '"state"|"expires_at"' | sed 's/^ */    customer approved: /'
FLEETCTL_TOKEN=$SAM fleetctl device get -tenant "$ACME" -device "$DEV1" | grep -E '"name"|"firmware_version"' | sed 's/^ */    support read (in scope): /'
FLEETCTL_TOKEN=$SAM fleetctl device get -tenant "$ACME" -device "$DEV2" 2>&1 | sed 's/^/    support read (out of scope): /' || true
FLEETCTL_TOKEN=$SAM fleetctl config set -tenant "$ACME" -device "$DEV1" -json '{"debug":true}' 2>&1 | sed 's/^/    support config write: /' || true
note "waiting for the 10s grant to expire..."
sleep 11
FLEETCTL_TOKEN=$SAM fleetctl device get -tenant "$ACME" -device "$DEV1" 2>&1 | sed 's/^/    support read after expiry: /' || true

step "Audit: Acme verifies its tamper-evident log (signed checkpoint + Merkle proofs)"
FLEETCTL_TOKEN=$ALICE fleetctl audit verify -tenant "$ACME" -state "$WORK/acme-audit-state.json"
note "more activity, then verify again: the new log must extend the saved checkpoint"
FLEETCTL_TOKEN=$ALICE fleetctl config set -tenant "$ACME" -device "$DEV2" -json '{"retention_days":14}' >/dev/null
FLEETCTL_TOKEN=$ALICE fleetctl audit verify -tenant "$ACME" -state "$WORK/acme-audit-state.json"
note "Globex cannot read Acme's log:"
FLEETCTL_TOKEN=$BOB fleetctl audit verify -tenant "$ACME" 2>&1 | tail -1 | sed 's/^/    /' || true

step "Done. Logs: $WORK/logs"
