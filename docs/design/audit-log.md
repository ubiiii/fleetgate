# Design note: tamper-evident audit log

## Problem

When a customer asks "who accessed my cameras?", an ordinary database table
can only answer "trust us". Anyone with write access to the database (an
insider, an attacker, a buggy migration) can edit or delete rows, and the
customer cannot tell.

## Decision

Each tenant has its own append-only log, organized as a Merkle tree with
RFC 6962 (Certificate Transparency) hashing, and fleetd signs **checkpoints**
(signed tree heads). Customers verify the log with `fleetctl audit verify`.

* **Entries** are JSON documents (time, actor, role, action, resource,
  grant ID, details). The stored bytes are exactly what is hashed.
* **Leaf hash** `SHA-256(0x00 || entry)`, **node hash** `SHA-256(0x01 ||
  left || right)`. Different prefixes stop a leaf from being passed off as
  an interior node (second-preimage attack on naive Merkle trees).
* **Checkpoint**: a small text body, signed with Ed25519:

  ```
  fleetgate audit checkpoint v1
  <tenant id>
  <tree size>
  <base64 root hash>
  <unix time>
  ```

  The first line is a domain separator. fleetd signs one every
  `-checkpoint-interval` for tenants whose log grew, and on request.
* **Proofs**: inclusion (`PATH`) and consistency (`PROOF`) proofs per RFC
  6962 §2.1, verified with the algorithms from RFC 9162 §2.1.3.2 and
  §2.1.4.2. The implementation is tested against the RFC 6962 reference
  vectors and exhaustively for all tree sizes up to 33.
* **Per-tenant logs**: a tenant only sees and verifies its own entries;
  appends for different tenants do not contend.
* **Dense indexes**: in Postgres, appends increment a per-tenant counter
  row (`UPDATE tenants SET audit_size = audit_size + 1 ... RETURNING`); the
  row lock serializes appends within a tenant. A trigger rejects `UPDATE`
  and `DELETE` on `audit_entries` (defense in depth only; a superuser can
  drop it, which is why clients verify cryptographically).

## What `fleetctl audit verify` checks

1. Fetches a fresh checkpoint and verifies its signature with the pinned
   public key (pinned via `-pubkey` or on first use in the `-state` file).
2. Fetches every entry the checkpoint covers and checks they hash to the
   signed root: the log the server shows is the log it signed.
3. If a previous checkpoint is saved in `-state`, fetches a consistency
   proof and checks the new tree is an append-only extension of the old
   one: nothing the customer saw before was changed, reordered or removed.
4. Saves the new checkpoint.

Tested attacks (`internal/audit`, `internal/e2e`):

* An entry is edited in the database after a checkpoint → step 2 fails.
* History is rewritten *and* a fresh checkpoint is signed over it (attacker
  controls the server or the key) → step 3 fails against the saved
  checkpoint.
* Tenant B's entries presented as tenant A's log → fails.

## What it does not do

* It is **tamper-evident, not tamper-proof**: it detects rewriting after
  the fact; it does not prevent it, and it cannot detect an event that was
  never logged. Security-relevant reads by support are logged *before* data
  is returned and fail closed, which narrows that gap for the most sensitive
  path.
* **Split view:** a malicious server could show different customers (or the
  same customer at different times, if they do not keep state) different
  histories. Real transparency logs solve this with gossip or independent
  witnesses that co-sign checkpoints; not implemented here.
* The signing key is held by fleetd (env var from Secrets Manager). A KMS
  asymmetric key would keep it non-exportable.
* Proof generation recomputes the tree from all entries (O(n) per request).
  Fine at demo scale; a production log would store interior nodes or use a
  tiled layout.
* Some state-changing actions are applied before their audit append; if the
  append fails, the change stands and the error is logged. Making the
  append part of the same transaction would close this.
