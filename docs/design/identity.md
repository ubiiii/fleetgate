# Design note: device identity

## Problem

Fleets that ship with a default or shared credential (the Mirai botnet class
of incident: factory-default passwords on cameras and DVRs) let one leaked
secret unlock every device. Long-lived per-device credentials are better but
still leave a stolen credential valid for years.

## Decision

Every device has its own key pair and a short-lived X.509 client
certificate issued by fleetgate's internal CA. All device-to-cloud traffic
uses mutual TLS 1.3.

```
operator ──(1) create enrollment token──▶ fleetd   (token shown once, SHA-256 stored)
device: generate P-256 key, build CSR
device ──(2) POST /v1/device/enroll {token, CSR}──▶ fleetd (server-auth TLS)
fleetd: consume token atomically, create device record,
        issue 24h client cert bound to (tenant, device), record serial
device ──(3) all further requests over mTLS──▶ fleetd
device at 2/3 of lifetime ──(4) POST /v1/device/rotate {new CSR} over mTLS──▶ new cert
```

### Enrollment tokens

* 256 random bits, prefixed `fgenr_` so secret scanners can recognize them.
* Stored as SHA-256 only. A slow password hash is unnecessary for 256-bit
  random secrets; a database leak still yields no usable token.
* Bound to one tenant at creation. The device's tenant comes from the
  token record, never from the request.
* Single use, enforced by one conditional `UPDATE ... WHERE used_at IS NULL
  AND expires_at > now() RETURNING` (atomic: of two concurrent requests with
  the same token exactly one wins; tested with 16 concurrent goroutines
  against both stores).
* Short TTL (default 1h, max 24h).
* Unknown, reused and expired tokens return the same `401` so the endpoint
  is not an oracle.
* The request is validated (name, CSR, proof of possession) before the
  token is consumed, so a malformed request cannot burn a valid token.

### Certificates

* Device keys: ECDSA P-256 (supported by common hardware secure elements);
  Ed25519 CSRs are also accepted. RSA and other curves are rejected.
* The CSR's self-signature is checked (proof of possession). Everything
  identity-related in the CSR (subject, SANs, extensions) is ignored: the
  CA writes the identity from server-side records. A device cannot ask for
  a certificate naming another device or tenant.
* Identity is encoded as one SPIFFE-style URI SAN,
  `spiffe://fleetgate/tenant/<tenant>/device/<device>`, plus CN = device ID.
  A certificate with zero or several identity URIs is rejected.
* `ExtKeyUsage = clientAuth` only, so a device certificate can never act as
  a server certificate.
* 128-bit random serial numbers. Lifetime 24h by default.
* `NotBefore` is backdated 5 minutes for clock skew. The agent measures its
  rotation point from when it received the certificate, not from
  `NotBefore`, so short lifetimes still rotate at the intended time.

### Verification on every connection and every request

The device listener uses `tls.VerifyClientCertIfGiven` (a new device has no
certificate yet; only `/v1/device/enroll` works without one). For a
presented certificate:

1. Go's TLS stack verifies the chain to the fleetgate CA, validity period
   (using fleetd's clock) and `clientAuth` usage.
2. `VerifyConnection` looks the serial up in the store during the
   handshake. Unknown serials are rejected (allow-list, not deny-list: a
   certificate minted with a stolen CA key but never recorded is refused),
   as are revoked serials, serials whose recorded tenant/device differ from
   the certificate, and revoked devices.
3. The same check runs again on every HTTP request, because keep-alive lets
   one handshake carry many requests. Revoking a device cuts off its open
   connection on the next request (tested: existing connection gets `401`,
   new connection fails the handshake).

### Rotation

The agent rotates at 2/3 of the certificate lifetime, authenticating with the
current certificate and a CSR for a fresh key. The old certificate stays
valid until it expires (24h at most); this avoids breaking in-flight
connections and is bounded by the short lifetime. Revoking the device
revokes all of its certificates.

## Alternatives considered

* **Long-lived certificates + CRL/OCSP.** Revocation distribution to the
  verifier is the hard part; here the verifier *is* fleetd, which can look
  the serial up directly, and short lifetimes bound the damage if that
  lookup is ever skipped.
* **Pre-provisioned factory certificates.** Better than tokens when the
  manufacturer can inject keys into a secure element; the enrollment flow
  would then authenticate with the factory certificate instead of a token.
  Out of scope for a simulator.

## Limitations

* One CA key signs device and server certificates. Production should use an
  offline root plus an online intermediate whose key is non-exportable (AWS
  KMS asymmetric key or AWS Private CA). The Terraform module stores the CA
  key in Secrets Manager encrypted with a customer-managed KMS key, which
  is weaker than a non-exportable key.
* The agent keeps its key in process memory; a real device keeps it in a
  secure element or TPM so it cannot be copied.
* No device attestation: enrollment proves possession of a token, not that
  the device runs genuine firmware on genuine hardware.
* No rate limiting on the enrollment endpoint (256-bit tokens make guessing
  pointless, but it is still a cheap DoS target).
