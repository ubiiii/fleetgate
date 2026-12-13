# fleetgate

A zero-trust control plane for cloud-managed IoT device fleets (security
cameras, door controllers): per-device identity with short-lived mTLS
certificates, signed and staged firmware rollouts, customer-approved
just-in-time support access, and a tamper-evident audit log that customers
can verify themselves.

Written in Go with a small dependency set (standard library + `pgx`).

> **Not production software.** fleetgate is a portfolio/learning project.
> It has not been deployed or used by anyone. It is not affiliated with, and
> does not describe the internals of, any device vendor. Incidents below are
> referenced only as public incident classes.

## Problems and what fleetgate does about them

| Real-world problem | fleetgate's answer | Where |
|---|---|---|
| Default or shared device credentials (Mirai-style botnets of cameras/DVRs) | Each device generates its own P-256 key; enrolls once with a one-time, short-TTL, hashed, tenant-bound token; gets a 24h client certificate whose identity the server chooses; rotates at 2/3 of lifetime; serial checked against the revocation list on **every handshake and every request**. All device traffic is mTLS 1.3. | [identity](docs/design/identity.md), `internal/identity`, `internal/server/device.go` |
| Support tooling with standing cross-tenant "super admin" access (a 2021 breach of a cloud camera vendor exposed ~150k customer cameras across tenants this way) | Default deny in one authorization layer. Support has **no** standing access; it can request a grant (devices, reason, ≤1h) that a tenant admin must approve; grants are read-only, device-scoped, bound to the requester, checked for expiry at every use, and every access is audit-logged before data is returned. Tenant isolation is tested against ID guessing. | [break-glass](docs/design/break-glass.md), `internal/authz` |
| Unsigned or rollback-able firmware updates | TUF-inspired metadata: root (2-of-3 threshold), targets, snapshot, timestamp roles with separate keys; version monotonicity (rollback), 24h timestamp expiry (freeze), SHA-256 + length of images, root key rotation. The device verifies the whole chain; fleetd is not trusted. | [updates](docs/design/updates.md), `internal/tuf` |
| A signed-but-broken release bricks the fleet | Staged rollout (e.g. 10% → 50% → 100%) with deterministic per-device bucketing, post-install health reports, and automatic halt when a stage's failure rate exceeds a threshold. | `internal/rollout`, `internal/server/rollout.go` |
| "Who accessed my cameras?" answered with "trust us" | Per-tenant append-only log as an RFC 6962 Merkle tree with signed checkpoints, inclusion and consistency proofs. `fleetctl audit verify` detects edited entries and rewritten history. | [audit log](docs/design/audit-log.md), `internal/merkle`, `internal/audit` |
| Configuring thousands of devices remotely | Versioned desired vs. reported config ("device shadow"), delivered by long-poll; heartbeats batched into one DB write per second. | `internal/server/device.go`, `internal/server/heartbeat.go` |

Threat model (STRIDE per component, data flow, attack tree for firmware
updates): [docs/threat-model.md](docs/threat-model.md).

## Architecture

```mermaid
flowchart LR
  subgraph devices[Devices]
    A1[agent<br/>cam-01]
    A2[agent<br/>cam-02]
    LS[loadsim<br/>N agents]
  end
  subgraph ops[People]
    CLI[fleetctl]
  end
  subgraph signing[Offline signing env]
    REPO[TUF repo + keys<br/>fleetctl tuf / firmware]
  end
  subgraph fleetd[fleetd]
    DEV[device API :8443<br/>mTLS 1.3, revocation check<br/>enroll / rotate / heartbeat /<br/>config long-poll / TUF / report]
    ADM[operator API :8080<br/>bearer token]
    AZ[authz<br/>single policy point]
    RO[rollout evaluator]
    AU[audit log<br/>Merkle + checkpoints]
    CA[internal CA]
  end
  ST[(Store interface<br/>Postgres or in-memory)]
  A1 & A2 & LS -->|mTLS| DEV
  CLI -->|HTTPS| ADM
  REPO -->|signed metadata + images| ADM
  ADM --> AZ --> ST
  DEV --> CA
  DEV --> RO --> ST
  ADM --> AU --> ST
  DEV --> AU
```

| Binary | Purpose |
|---|---|
| `cmd/fleetd` | Control plane: operator REST API, device mTLS API on a separate port, audit checkpointer, heartbeat flusher. `fleetd token` mints operator tokens for local use. |
| `cmd/agent` | Device simulator: enroll, rotate, heartbeat, long-poll config, verify + install firmware, report health. `-bad-firmware 2.0.0` makes that version fail its health check. |
| `cmd/fleetctl` | CLI: tenants, enrollment tokens, devices, config, TUF repo + firmware signing, rollouts, break-glass, audit verify. |
| `cmd/loadsim` | Runs N agents (each with its own key, cert and TLS connection) against fleetd and reports measured throughput and latency. |

Packages: `identity` (CA, CSR, tokens), `authn` (bearer tokens), `authz`
(policy), `tuf`, `rollout`, `merkle`, `audit`, `store` (+ `memstore`,
`pgstore` with embedded SQL migrations, `storetest` conformance suite run
against both), `server`, `agent`, `client`.

## Quickstart

Requirements: Go 1.25+ (go.mod says 1.25 because `pgx` v5.13 requires it),
`curl`. No Docker needed for the demo.

```sh
./scripts/demo.sh            # whole story, in-memory store, ~1 minute
go test -race ./...          # unit + end-to-end tests
```

Postgres store tests run when `FLEETGATE_TEST_PG_DSN` is set (CI runs them
against a Postgres service container):

```sh
FLEETGATE_TEST_PG_DSN=postgres://user:pass@localhost:5432/db?sslmode=disable \
  go test ./internal/store/pgstore/
```

With Docker: `docker compose up --build` starts Postgres and fleetd
(`-dev` key generation, development only).

Manual walk-through:

```sh
go build -o bin/ ./cmd/...
bin/fleetd serve -dev -data-dir ./data &                  # in-memory store
export FLEETCTL_TOKEN=$(bin/fleetd token -data-dir ./data -sub ops -role operator)
bin/fleetctl tenant create -name "Acme"                   # -> ten_...
export FLEETCTL_TOKEN=$(bin/fleetd token -data-dir ./data -sub alice -role tenant_admin -tenant ten_...)
bin/fleetctl token create -tenant ten_... -ca-out ca.pem  # -> fgenr_... (shown once)
bin/agent -ca ca.pem -token fgenr_... -name cam-01
```

## Demo output (excerpt)

From one run of `./scripts/demo.sh` on the machine described below (some lines
omitted, long IDs and hashes shortened with `…`):

```
==> Enroll devices: each gets a one-time token, generates its own key, receives a 15s cert
    Acme devices enrolled: 8
    replaying the enrollment token globex-door-01 already used:
    agent: enroll: fleetd: HTTP 401: invalid enrollment token
==> Certificate rotation: agents rotate at 2/3 of lifetime (here ~10s)
    "serial": "d1ee7b1dad6ccb0fd1e6a1f93f0eb3f7",
    "not_after": "2026-12-13T06:10:30.842376278Z"
    "serial": "0822c50e115b44d59d275be4062b457a",
    "not_after": "2026-12-13T06:10:40.843876588Z"
==> Signed firmware 1.1.0: sign offline, publish, staged rollout 25% -> 50% -> 100%
signed target cam-1.1.0.bin: version 1.1.0, 4096 bytes, sha256 1e48c6ec…7d43c
published root v1, targets v2, snapshot v2, timestamp v2
    "status": "completed",
    "cohort": 8,
    "succeeded": 8,
==> Bad firmware 2.0.0: canary devices fail their health check, rollout auto-halts
    "status": "halted",
    "status_reason": "stage 1 (50%): 1 of 1 reporting devices failed, threshold 20%",
    firmware on Acme devices now (canaries rolled back to 1.1.0; others never offered 2.0.0):
    8 "firmware_version": "1.1.0"
==> Revocation: Acme revokes a device; its next request is refused
    acme-cam-08.log: level=WARN msg="heartbeat failed" err="fleetd: HTTP 401: device certificate not accepted"
==> Tenant isolation: Globex's admin cannot read Acme's device, even by ID
    Acme tenant in URL: fleetctl: HTTP 403: forbidden
    own tenant + Acme device ID: fleetctl: HTTP 404: not found
==> Break-glass: support has no standing access
    support read, no grant: fleetctl: HTTP 403: forbidden
    support requested grant bg_221d657f… (pending)
    support self-approve: fleetctl: HTTP 403: forbidden
    customer approved: "state": "active"
    support read (in scope): "name": "acme-cam-01",
    support read (out of scope): fleetctl: HTTP 403: forbidden
    support config write: fleetctl: HTTP 403: forbidden
    waiting for the 10s grant to expire...
    support read after expiry: fleetctl: HTTP 403: forbidden
==> Audit: Acme verifies its tamper-evident log (signed checkpoint + Merkle proofs)
OK  signed checkpoint: tenant=ten_a83c52b3… size=51 root=65f36b8c… time=2026-12-13T06:10:46Z
OK  all 51 entries hash to the signed root
    breakglass.approved        1
    breakglass.requested       1
    device.cert_rotated        22
    device.enrolled            8
    device.revoked             1
    rollout.halt               1
    support.access             1
    …
OK  signed checkpoint: tenant=ten_a83c52b3… size=52 root=657283b2… time=2026-12-13T06:10:46Z
OK  all 52 entries hash to the signed root
OK  log is an append-only extension of the saved checkpoint (size 51 -> 52)
```

## Measured performance

All numbers below were measured with `scripts/loadsim.sh` on one machine:
**Intel Core i9-14900KF (32 threads), 94 GB RAM, Linux 6.8, Go 1.27.5**,
with fleetd and loadsim on the same host (so they compete for CPU), over
loopback. Each simulated device has its own ECDSA key, certificate and TLS
1.3 connection. These are single-node numbers for this setup only, not a
capacity claim.

**In-memory store** (`-store memory`):

| Scenario | Result |
|---|---|
| Enroll 2,000 devices, 64 concurrent (keygen + handshake + CSR + issuance) | 9,929 enrollments/s; p50 5.3 ms, p99 16.7 ms |
| 2,000 devices heartbeating every 1 s for 20 s | 1,998 heartbeats/s (= offered load), 0 errors; p50 107 µs, p99 1.6 ms |
| 1,000 devices heartbeating back-to-back for 15 s | 264,987 heartbeats/s; p50 149 µs, p99 24.9 ms |
| Config push to 200 long-polling devices | PUT → device applied + reported: p50 220 µs, p99 526 µs |

**Postgres 16.4** on the same host, data directory on a spinning SATA HDD
(Seagate ST12000NM000J), default settings (`synchronous_commit=on`, pgx pool
of 32 connections):

| Scenario | Write-through heartbeats (one commit each) | Batched heartbeats (`-heartbeat-flush 1s`, default) |
|---|---|---|
| 2,000 devices every 1 s, 20 s | 1,707 heartbeats/s (could not keep up with 2,000 offered); p50 159 ms, p99 419 ms | 1,997 heartbeats/s; p50 380 µs, p99 2.3 ms |
| 1,000 devices back-to-back, 15 s | 1,854 heartbeats/s; p50 518 ms, p99 719 ms | 60,699 heartbeats/s; p50 15.8 ms, p99 20.2 ms |
| Enroll 1,000–2,000 devices, 64 concurrent (3 runs) | 59–61 enrollments/s; p50 0.90–0.91 s, p99 2.7–3.0 s | (same: enrollment is not batched) |
| Config push to 200 long-polling devices | | p50 33 ms, p99 59 ms |

What the numbers say:

* With Postgres on a spinning disk, the first bottleneck was one
  synchronous commit (fsync) per heartbeat. Coalescing heartbeats per device
  and writing them with a single `UPDATE ... FROM unnest(...)` per second
  removed it (write-through numbers were measured before that change, which
  behaves like `-heartbeat-flush 0`). Revocation checks are never batched.
* Enrollment against Postgres is slow on this disk: each enrollment makes
  four commits, and audit appends within one tenant are serialized by a
  row lock. Batching audit appends (group commit) would be the next fix;
  it is not implemented.
* The in-memory store uses a single mutex and no disk; the 265k/s figure
  does not reflect a realistic storage path.

Reproduce: `scripts/loadsim.sh -devices 2000 -duration 20s -interval 1s -fanout 200`
(set `FLEETGATE_PG_DSN` to use Postgres, `FLEETD_FLAGS=-heartbeat-flush=0` for
write-through).

## Security properties (and how they are tested)

Every claim below has a test; most are in the end-to-end test
`internal/e2e/e2e_test.go`, which starts fleetd in-process with an in-memory
store and a fake clock, and drives real agents over real mTLS.

* Reused, expired and never-issued enrollment tokens are rejected (401); a
  malformed request does not burn a valid token; tokens are single-use under
  concurrency (16 goroutines, both stores).
* A certificate's identity cannot be chosen by the device's CSR.
* Expired certificates are rejected; revoked devices are rejected on an
  already-open keep-alive connection (401) and on new connections (TLS
  handshake failure); a revoked or expired certificate cannot rotate itself.
* Tenant B cannot read, write or revoke tenant A's devices, config, audit log
  or break-glass grants, either by naming tenant A (403) or by guessing a
  device ID under its own tenant (404). The operator role cannot read tenant
  data.
* Support has no access without a grant; cannot approve its own grant; a
  grant allows only read on listed devices; a colleague cannot use it; it
  stops working at expiry and on revocation; every use appears in the audit
  log with the grant ID.
* Devices reject: tampered images (hash/length), unsigned targets, replayed
  older metadata (rollback), expired timestamps (freeze), mix-and-match
  metadata, metadata signed by the wrong role's key or by a rotated-out key,
  root rotations without a threshold of old keys, duplicated signatures
  counted toward a threshold, and downgrades.
* A canary stage with failing devices halts the rollout; the rest of the
  fleet is never offered the bad version.
* Editing an audit entry is detected; rewriting history and re-signing is
  detected by the consistency proof against a saved checkpoint; tenant B's
  entries cannot pass as tenant A's log.

## Limitations and non-goals

Stated plainly, so nobody mistakes this for more than it is:

* **Not production.** No HA testing, no load testing beyond one host, no
  external security review.
* Operator authentication is a minimal HMAC bearer token minted by
  `fleetd token`; a real system would use an OIDC IdP with MFA. The operator
  API listens on plain HTTP and expects TLS termination in front (the ALB in
  the Terraform module).
* One CA key signs device and server certificates; it is a file locally and
  a Secrets Manager secret in AWS. Production should use an offline root and
  a non-exportable intermediate (KMS asymmetric key / AWS Private CA).
* TUF keys are files in a local directory; the timestamp is re-signed
  manually (`fleetctl tuf timestamp`) rather than by an online service.
  Subset of TUF only (no delegations, consistent snapshots).
* The agent keeps its key and trusted TUF state in memory; a real device
  uses a secure element and persists rollback state.
* Device health and firmware version are self-reported; no attestation or
  secure boot.
* Audit log: tamper-evident, not tamper-proof; no external witnesses
  (split-view attacks possible); proofs are O(n) per request.
* Config long-poll wake-ups are in-process: with several fleetd replicas, a
  change made on one replica reaches devices polling another on their next
  poll or heartbeat.
* No rate limiting, no Redis (presence is batched into Postgres instead),
  no Kafka/SQS.
* Not implemented: envelope encryption / crypto-shredding of clip metadata
  (listed stretch goal).
* Terraform is validated (`terraform validate`) but has **never been
  applied**.

## Deployment sketch

`deploy/terraform` (AWS, validate-only): ECS Fargate service (ARM64,
read-only root FS, non-root), an NLB doing TCP passthrough so mTLS terminates
in fleetd, an ALB with TLS 1.3 policy for the operator API, RDS Postgres 16
(encrypted with a customer-managed KMS key, `rds.force_ssl`, password managed
by RDS), and Secrets Manager secrets (KMS-encrypted) injected into the task.
Terraform creates the secret containers but never their values, so no key
material lands in state. `deploy/k8s` has equivalent optional manifests
(restricted pod security, NetworkPolicy, PDB).

## Repository layout

```
cmd/            fleetd, agent, fleetctl, loadsim
internal/       identity, authn, authz, tuf, rollout, merkle, audit,
                store (memstore, pgstore, storetest), server, agent, client,
                e2e (end-to-end test), testenv (in-process test harness)
deploy/         terraform (AWS), k8s
docs/           threat-model.md, design/{identity,break-glass,updates,audit-log}.md
scripts/        demo.sh, loadsim.sh
```

## License

MIT, see [LICENSE](LICENSE).
