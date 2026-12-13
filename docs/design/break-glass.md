# Design note: break-glass support access and tenant isolation

## Problem

In a 2021 breach of a cloud camera vendor, attackers obtained a credential
for an internal support tool that had standing "super admin" access across
customers, and with it reached roughly 150,000 customer cameras across
tenants. The failure was not one bug but a design: support access was
permanent, unscoped, not approved by the customer, and not visible to them.

## Decisions

### One authorization layer, default deny

All operator API handlers call `authz.Authorizer.Authorize(principal,
action, resource)` before touching data, and nothing else makes access
decisions. Actions not listed for a role are denied.

| Role | Scope | Allowed |
|------|-------|---------|
| `operator` | global | create tenants, publish firmware metadata/images. **No** read access to any tenant's devices, configs or audit log. |
| `tenant_admin` | own tenant only | everything in the tenant, incl. approving break-glass |
| `tenant_viewer` | own tenant only | read-only |
| `support` | **none by default** | may *request* break-glass; with an active grant: read-only access to the specific devices in the grant |

### Tenant isolation is enforced twice

1. **Authorization:** tenant roles match only `principal.tenant ==
   resource.tenant`. Tokens for tenant roles must carry exactly one tenant;
   `support` and `operator` tokens must carry none.
2. **Data access:** every store method for tenant-owned data takes the
   tenant ID and filters on it (`WHERE tenant_id = $1 AND id = $2`). There is
   no "get device by ID" without a tenant. Postgres foreign keys are
   composite `(tenant_id, device_id)` so a row cannot link one tenant's
   record to another tenant's device.

So a tenant B admin who guesses tenant A's device ID and calls
`/v1/tenants/B/devices/<A's id>` gets `404`, and `/v1/tenants/A/...` gets
`403`. Both are tested (`internal/e2e`, `internal/store/storetest`). IDs are
128-bit random as defense in depth, but isolation does not depend on them.

### Just-in-time, customer-approved grants

```
support ──request {devices, reason ≥10 chars, duration ≤1h}──▶ grant: pending   (audited)
tenant_admin ──approve──▶ grant: approved, expires_at = approval time + duration (audited)
support ──GET device in scope──▶ authz finds active grant ──▶ audit "support.access" ──▶ data
time passes ──▶ expires_at reached ──▶ every further use: 403
tenant_admin ──revoke──▶ grant: revoked (audited)
```

* **Scoped:** a grant names specific device IDs (max 50) and unlocks only
  `device.read` and `config.read`. It never allows listing all devices,
  writing config, revoking, or reading the audit log.
* **Bound to the requester:** a colleague cannot use someone else's grant.
* **Time-bound:** the clock starts at approval, max 1 hour. Expiry is
  evaluated *at every use* (`Grant.ActiveAt(now)`), so it does not depend
  on a background job running. "Expired" is derived, never stored.
* **Separation of duties:** support cannot approve (approval needs
  `tenant_admin` of that tenant); another tenant's admin cannot approve.
  State transitions are compare-and-swap (`pending → approved/denied`,
  `approved → revoked`), so a grant cannot be approved twice or revived.
* **Logged before access, fail closed:** when a request is allowed via a
  grant, fleetd appends a `support.access` entry (actor, grant ID, device,
  permission, path) to the tenant's tamper-evident audit log *before*
  returning data. If the append fails, the request is refused.

## Limitations

* Operator API identity is a simple HMAC-signed bearer token minted by
  `fleetd token`. A real deployment would use an OIDC identity provider
  (with MFA for support staff) and keep this authorization layer.
* No notification to the customer when a request arrives (email/webhook).
* Pending requests do not expire on their own.
* The `operator` role can still create tenants and publish firmware; a
  malicious operator is mitigated for firmware by TUF threshold signing,
  not by authorization.
