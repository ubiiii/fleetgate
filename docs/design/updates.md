# Design note: signed firmware updates and staged rollout

## Problems

* **Unsigned updates:** a device that installs whatever the server sends is
  owned by whoever controls the server, its storage, or the network path.
* **Rollback:** an attacker replays an older, *validly signed* image with a
  known vulnerability.
* **Freeze:** an attacker keeps serving stale (validly signed) metadata so
  the device never learns about a security fix.
* **Single signing key:** if one key signs everything, stealing it is game
  over and rotating it is impossible without re-flashing devices.
* **Bad releases:** a correctly signed image that bricks or boot-loops a
  hardware variant, pushed to the whole fleet at once.

## Signed metadata (TUF-inspired)

Package `internal/tuf` implements a subset of The Update Framework.

| Role | Key(s) | Signs | Expiry |
|------|--------|-------|--------|
| root | 3 keys, threshold 2 (configurable) | trusted keys + thresholds for all roles | 1 year |
| targets | 1 key | image names, lengths, SHA-256, firmware version | 90 days |
| snapshot | 1 key | the current targets version | 7 days |
| timestamp | 1 key | the current snapshot version, length and SHA-256 | 24 hours |

Device-side workflow (`tuf.Client.Update`, then `Download`):

1. **Root chain.** Fetch `N+1.root.json`, `N+2.root.json`, ... Each new root
   must be signed by a threshold of the *previous* root's root keys and of
   its *own* root keys, and its version must be exactly N+1. If timestamp or
   snapshot keys changed, previously trusted metadata for those roles is
   discarded. The final root must not be expired.
2. **Timestamp.** Threshold signature by the timestamp key(s); version must
   not be lower than the trusted one; the snapshot version it pins must not
   go down; must not be expired (**freeze protection**).
3. **Snapshot.** Length and SHA-256 must match what timestamp pinned
   (checked before parsing); signature; version equals the pinned version;
   no rollback of itself or of the targets version it pins; not expired.
4. **Targets.** Signature; version equals what snapshot pinned (**no
   mix-and-match** of metadata from different releases); no rollback; not
   expired.
5. **Image.** Download at most the signed length; length and SHA-256 must
   match targets.
6. **Agent policy.** The firmware version comes from signed metadata, not
   from the update offer, and must be strictly newer than the running one
   (**anti-downgrade**).

Trusted state is committed only after every step succeeds.

Other details that matter:

* Signatures are over the exact received bytes of `signed`
  (`json.RawMessage`), prefixed with a domain-separation string, so there is
  no canonicalization step that could differ between signer and verifier.
* Each key ID is recomputed from the key, and each key counts at most once
  toward a threshold: repeating one valid signature does not satisfy 2-of-3
  (tested).
* Every metadata document's `_type` is checked, so a validly signed
  timestamp cannot be presented as targets (tested).
* Download size limits per role defeat endless-data attacks.

The server (`fleetd`) does not need to be trusted: it stores and serves
signed files. Tests replay old metadata and swap image bytes *through
fleetd's own store* to show the device rejects them.

### Key handling

`fleetctl tuf init` creates all keys in a local directory (`keys/keys.json`,
mode 0600) that represents the offline signing environment. In production
root keys would be on separate hardware tokens held by different people,
and the timestamp key online (KMS) with fleetd re-signing the timestamp on a
schedule. Here `fleetctl tuf timestamp` re-signs it manually.

## Staged rollout

* A tenant admin creates a rollout for a signed target with stages (e.g.
  `10,50,100`), a failure threshold (e.g. 0.2) and a minimum number of
  reports. One active rollout per tenant (enforced by a partial unique
  index in Postgres).
* **Deterministic bucketing:** `bucket = SHA-256(rolloutID || 0x00 ||
  deviceID)[:8] mod 10000`. A device is in the cohort when `bucket <
  percent × 100`. Raising the percentage only adds devices, every fleetd
  replica computes the same answer without coordination, and hashing the
  rollout ID in means the same devices are not always the canaries.
* Devices learn about updates in their heartbeat response. After installing
  they run a health check and report success or failure (the simulator
  rolls back to the previous version on failure, modelling A/B partitions).
* After each report fleetd evaluates the current stage over **online**
  cohort devices (heartbeat within 5 minutes, so one powered-off camera
  cannot stall a rollout):
  * failed / reported > threshold (once reports ≥ min(minReports, cohort))
    → **halt**; the update stops being offered.
  * everyone in the cohort reported and the rate is acceptable → advance, or
    complete after the last stage.
* State changes are compare-and-swap on `(stage, status)`, so concurrent
  reports on several replicas cannot double-advance.
* Only devices in the current cohort may report (others get `403`), so a
  device cannot skew another stage's statistics.

## Limitations

* No delegations, consistent snapshots or hashed bins from full TUF.
* The device's trusted metadata state is in memory; a real device must
  persist it, or rollback protection resets on reboot.
* Firmware version and health are self-reported by the device.
* Devices that were offline for the whole rollout are not offered the update
  after it completes (a fleet-wide "target version" would handle stragglers).
* Rollout evaluation scans the tenant's devices per report: O(devices).
  Fine at the sizes tested; at large scale cohort counters would be
  materialized.
