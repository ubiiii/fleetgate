# fleetgate threat model

Scope: the fleetgate control plane (`fleetd`), the device agent protocol,
the firmware signing workflow (`fleetctl` + offline keys), the Postgres
store and the AWS deployment in `deploy/terraform`. This is a portfolio
project, not a production system; the model is here to show what each
control is for and where the gaps are.

## Assets

| Asset | Why it matters |
|-------|----------------|
| Device control (config, firmware) | Whoever controls it controls cameras and door locks. |
| Customer data reachable through the API (device inventory, config, stream settings) | Confidentiality across tenants. |
| CA private key | Can mint device and server certificates. |
| TUF root / targets keys | Can authorize firmware for the whole fleet. |
| Audit checkpoint key | Can sign checkpoints (but cannot rewrite history unseen by customers who keep state). |
| Token HMAC key | Can mint operator API tokens for any role. |
| Audit log | Customers' evidence of who accessed what. |

## Trust boundaries and data flow

```mermaid
flowchart LR
  subgraph Customer site
    D[Device agent<br/>own P-256 key]
  end
  subgraph Vendor offline signing env
    K[fleetctl + TUF keys<br/>root 2-of-3, targets, snapshot, timestamp]
  end
  subgraph Operators
    TA[Tenant admin / viewer]
    SUP[Vendor support]
    OP[Vendor operator]
  end
  subgraph AWS VPC
    NLB[NLB :443<br/>TCP passthrough]
    ALB[ALB :443<br/>HTTPS]
    F[fleetd<br/>device API :8443 mTLS<br/>operator API :8080]
    PG[(RDS Postgres<br/>KMS-encrypted)]
    SM[Secrets Manager + KMS<br/>CA key, token key, audit key]
  end
  D -- "mTLS 1.3 (B1)" --> NLB --> F
  TA -- "HTTPS + bearer token (B2)" --> ALB --> F
  SUP -- "HTTPS + bearer token (B2)" --> ALB
  OP -- "HTTPS + bearer token (B2)" --> ALB
  K -- "signed metadata + images (B3)" --> ALB
  F -- "TLS (B4)" --> PG
  SM -- "injected at task start (B5)" --> F
```

* **B1 device ↔ cloud**: untrusted network; devices may be physically
  captured.
* **B2 humans ↔ operator API**: authenticated by bearer token; roles and
  tenants enforced by `internal/authz`.
* **B3 signing env ↔ cloud**: fleetd is *not* trusted to vouch for firmware;
  devices verify signatures themselves.
* **B4 fleetd ↔ database**: database contents are not trusted by customers
  (audit log verification) or devices (TUF).
* **B5 secrets**: only the ECS execution role can decrypt them.

## STRIDE per component

### Device agent / device API (B1)

| Threat | Example | Control | Residual risk |
|--------|---------|---------|---------------|
| **S**poofing | Attacker impersonates a device using a default/shared credential. | Per-device key generated on the device; one-time, tenant-bound, hashed enrollment token; client cert with server-chosen identity; mTLS on every request. | Token theft before use lets an attacker enroll *a* device into that tenant (bounded by 1h TTL, single use, audit entry). |
| S | Device asks for a cert naming another device/tenant. | CSR identity fields ignored; identity from server records. | — |
| S | Attacker impersonates fleetd to devices. | Agent trusts only the fleetgate CA (not system roots); server cert has `serverAuth` EKU; device certs are `clientAuth` only. | CA key compromise (see below). |
| **T**ampering | Modify firmware or metadata in transit or in storage. | TUF signatures, hashes, lengths; TLS. | — |
| **R**epudiation | Device denies having enrolled/rotated. | `device.enrolled` / `device.cert_rotated` audit entries with serials. | — |
| **I**nformation disclosure | Device reads another device's config. | Device identity comes from its verified certificate; all device queries are scoped to that (tenant, device). | — |
| **D**oS | Flood enrollment or long-poll connections. | Body size limits, header timeouts, long-poll cap (30s), single-use tokens. | No rate limiting; a captured device can still send many requests. |
| **E**levation | Stolen device cert used after device decommissioned. | Revocation checked on every handshake and every request; 24h lifetime; unknown serials rejected. | Key extraction from a device that is *not* yet revoked. |

### Operator API and authorization (B2)

| Threat | Example | Control | Residual risk |
|--------|---------|---------|---------------|
| S | Forged or altered bearer token. | HMAC-SHA256 checked before parsing; no algorithm negotiation; expiry; strict claim shape (tenant roles need a tenant, support/operator must not have one). | HMAC key compromise mints any token; production should use an IdP with MFA. |
| T | Tenant A edits tenant B's device config. | Single authorization layer (tenant match) + tenant-scoped store queries + composite FKs. | — |
| R | Support engineer denies viewing a camera. | `support.access` audit entry written *before* data is returned; fail closed. | — |
| I | Cross-tenant read via ID guessing. | Tenant-scoped queries return 404; random 128-bit IDs. | — |
| I | Support tool with standing cross-tenant access (2021 incident class). | No standing access; JIT grants approved by tenant admin, scoped to devices, read-only, ≤1h, bound to requester, checked at every use. | A tenant admin can be socially engineered into approving. |
| D | Expensive audit proof requests. | Page limits on entries. | Proof generation is O(n); no per-tenant rate limit. |
| E | Viewer approves break-glass or writes config. | Role/action matrix, default deny; table-driven tests cover every role. | — |

### Firmware signing and rollout (B3)

| Threat | Example | Control | Residual risk |
|--------|---------|---------|---------------|
| S | Attacker with fleetd/admin access publishes firmware. | Devices accept only targets signed by the targets key chained to their trusted root. Publishing metadata needs the `operator` role *and* the keys. | — |
| T | Replace image bytes in storage. | SHA-256 + length in signed targets. | — |
| T | Rollback to an old signed image/metadata. | Version monotonicity per role; anti-downgrade on firmware version. | Trusted state is in memory in the simulator (resets on restart). |
| T | Freeze: keep serving old metadata. | 24h timestamp expiry, 7d snapshot. | Window of up to 24h. |
| T | Mix-and-match metadata from different releases. | Snapshot pins targets version; timestamp pins snapshot hash. | — |
| E | Steal one root key. | 2-of-3 threshold; root rotation requires old and new thresholds. | Keys are files in this project; real deployment needs HSMs/tokens. |
| D | Bad (but validly signed) firmware bricks the fleet. | Canary stages, health reports, auto-halt on failure rate. | Health is self-reported; devices offline during rollout are not counted. |

### Store and audit log (B4)

| Threat | Example | Control | Residual risk |
|--------|---------|---------|---------------|
| T | Insider edits/deletes audit rows. | Merkle tree + signed checkpoints + consistency proofs; DB trigger rejects UPDATE/DELETE. | Undetected by customers who never verify or keep no state; no external witnesses (split view possible). |
| T | Attacker rewrites history and re-signs. | Consistency proof against customer-saved checkpoint fails. | Same as above. |
| I | Database dump leaks enrollment tokens. | Only SHA-256 hashes stored. | Dump still leaks inventory and config. |
| I | Database at rest. | RDS storage encryption with customer-managed KMS key; `rds.force_ssl`. | Clip-metadata envelope encryption / crypto-shredding not implemented. |

### Secrets and deployment (B5)

| Threat | Example | Control | Residual risk |
|--------|---------|---------|---------------|
| I | Secrets in Terraform state or image. | Terraform creates secret containers only; values set out of band; image contains no secrets; RDS password managed by RDS. | CA key is exportable (Secrets Manager), not a KMS asymmetric key. |
| E | Container breakout / tampering. | distroless static image, non-root UID 65532, read-only root filesystem, no task-role permissions. | — |
| E | Over-broad IAM. | Execution role can read exactly four secrets + the DB secret and decrypt with one key. | — |

## Attack tree: install malicious firmware on a customer's camera

```
GOAL: camera runs attacker-controlled firmware
├── 1. Get the device to accept an unsigned/altered image
│   ├── 1.1 Tamper image in storage or transit ............ BLOCKED: SHA-256 + length in signed targets
│   ├── 1.2 Serve image not listed in targets ............. BLOCKED: unknown target rejected
│   └── 1.3 Present other signed metadata as targets ...... BLOCKED: _type check, key-per-role
├── 2. Get valid signatures over malicious targets
│   ├── 2.1 Steal targets key ............................. POSSIBLE (keys as files here); mitigated by
│   │                                                       root rotation of the targets key; real: HSM
│   ├── 2.2 Steal one root key and rotate in own keys ..... BLOCKED: 2-of-3 threshold
│   ├── 2.3 Steal two root keys ........................... POSSIBLE: game over by design (threshold)
│   └── 2.4 Compromise fleetd / operator account .......... BLOCKED for signing (fleetd holds no TUF keys)
├── 3. Install an OLD signed image with a known vulnerability
│   ├── 3.1 Replay old targets/snapshot/timestamp ......... BLOCKED: version monotonicity (ErrRollback)
│   ├── 3.2 Offer old image under current metadata ........ BLOCKED: anti-downgrade on signed version
│   └── 3.3 Reboot device to reset trusted state .......... POSSIBLE in simulator (state in memory);
│                                                           real device persists state
├── 4. Prevent a security fix from installing (freeze)
│   ├── 4.1 Replay stale but valid metadata ............... MITIGATED: 24h timestamp expiry
│   └── 4.2 Block network ................................. NOT ADDRESSED (availability)
└── 5. Push a signed-but-bad release to the whole fleet
    └── 5.1 Insider/mistake publishes broken image ........ MITIGATED: canary stages + auto-halt
```

## Explicit non-goals

* Physical attacks on devices (key extraction, glitching), secure boot,
  device attestation.
* Video storage and streaming; envelope encryption of clip metadata.
* Network-level DoS protection, rate limiting, WAF.
* Multi-region deployment and disaster recovery.
* A real identity provider for operators.
