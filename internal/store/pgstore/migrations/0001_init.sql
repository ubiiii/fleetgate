-- fleetgate initial schema.
--
-- Every tenant-owned table carries tenant_id and every query filters on it.
-- Foreign keys are composite (tenant_id, device_id) where possible so the
-- database itself refuses rows that would link one tenant's record to another
-- tenant's device.

CREATE TABLE tenants (
    id          TEXT PRIMARY KEY,
    name        TEXT NOT NULL,
    created_at  TIMESTAMPTZ NOT NULL,
    -- Number of audit entries; the row lock on this counter serializes
    -- appends to one tenant's log so indexes are dense and gap-free.
    audit_size  BIGINT NOT NULL DEFAULT 0
);

CREATE TABLE enrollment_tokens (
    token_hash  BYTEA PRIMARY KEY,           -- SHA-256 of the token; plaintext is never stored
    tenant_id   TEXT NOT NULL REFERENCES tenants(id),
    created_by  TEXT NOT NULL,
    created_at  TIMESTAMPTZ NOT NULL,
    expires_at  TIMESTAMPTZ NOT NULL,
    used_at     TIMESTAMPTZ
);

CREATE TABLE devices (
    id                TEXT PRIMARY KEY,
    tenant_id         TEXT NOT NULL REFERENCES tenants(id),
    name              TEXT NOT NULL,
    firmware_version  TEXT NOT NULL,
    created_at        TIMESTAMPTZ NOT NULL,
    last_seen_at      TIMESTAMPTZ,
    revoked_at        TIMESTAMPTZ,
    UNIQUE (tenant_id, id)
);
CREATE INDEX devices_tenant_idx ON devices (tenant_id, created_at, id);

CREATE TABLE device_certs (
    serial      TEXT PRIMARY KEY,
    tenant_id   TEXT NOT NULL,
    device_id   TEXT NOT NULL,
    not_before  TIMESTAMPTZ NOT NULL,
    not_after   TIMESTAMPTZ NOT NULL,
    revoked_at  TIMESTAMPTZ,
    FOREIGN KEY (tenant_id, device_id) REFERENCES devices (tenant_id, id)
);
CREATE INDEX device_certs_device_idx ON device_certs (tenant_id, device_id);

CREATE TABLE device_configs (
    tenant_id         TEXT NOT NULL,
    device_id         TEXT NOT NULL,
    desired_version   BIGINT NOT NULL DEFAULT 0,
    desired           JSONB,
    reported_version  BIGINT NOT NULL DEFAULT 0,
    reported          JSONB,
    updated_at        TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (tenant_id, device_id),
    FOREIGN KEY (tenant_id, device_id) REFERENCES devices (tenant_id, id)
);

-- Signed TUF metadata. Not tenant-owned: firmware is published by the vendor
-- for the whole fleet. Integrity comes from signatures verified on-device.
CREATE TABLE tuf_metadata (
    role     TEXT NOT NULL,
    version  BIGINT NOT NULL,
    data     BYTEA NOT NULL,
    PRIMARY KEY (role, version)
);

CREATE TABLE firmware_images (
    name    TEXT PRIMARY KEY,
    sha256  TEXT NOT NULL,
    data    BYTEA NOT NULL
);

CREATE TABLE rollouts (
    id                 TEXT PRIMARY KEY,
    tenant_id          TEXT NOT NULL REFERENCES tenants(id),
    target_name        TEXT NOT NULL,
    firmware_version   TEXT NOT NULL,
    stages             INTEGER[] NOT NULL,
    current_stage      INTEGER NOT NULL,
    failure_threshold  DOUBLE PRECISION NOT NULL,
    min_reports        INTEGER NOT NULL,
    status             TEXT NOT NULL,
    status_reason      TEXT NOT NULL DEFAULT '',
    created_by         TEXT NOT NULL,
    created_at         TIMESTAMPTZ NOT NULL,
    updated_at         TIMESTAMPTZ NOT NULL,
    UNIQUE (tenant_id, id)
);
-- At most one active rollout per tenant, enforced by the database.
CREATE UNIQUE INDEX rollouts_one_active ON rollouts (tenant_id) WHERE status = 'active';

CREATE TABLE rollout_reports (
    tenant_id         TEXT NOT NULL,
    rollout_id        TEXT NOT NULL,
    device_id         TEXT NOT NULL,
    stage             INTEGER NOT NULL,
    success           BOOLEAN NOT NULL,
    firmware_version  TEXT NOT NULL,
    detail            TEXT NOT NULL DEFAULT '',
    reported_at       TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (rollout_id, device_id),
    FOREIGN KEY (tenant_id, rollout_id) REFERENCES rollouts (tenant_id, id)
);

CREATE TABLE breakglass_grants (
    id            TEXT PRIMARY KEY,
    tenant_id     TEXT NOT NULL REFERENCES tenants(id),
    requester     TEXT NOT NULL,
    reason        TEXT NOT NULL,
    device_ids    TEXT[] NOT NULL,
    duration_ns   BIGINT NOT NULL,
    status        TEXT NOT NULL,
    requested_at  TIMESTAMPTZ NOT NULL,
    decided_by    TEXT NOT NULL DEFAULT '',
    decided_at    TIMESTAMPTZ,
    expires_at    TIMESTAMPTZ
);
CREATE INDEX breakglass_grants_tenant_idx ON breakglass_grants (tenant_id, requested_at);

CREATE TABLE audit_entries (
    tenant_id   TEXT NOT NULL REFERENCES tenants(id),
    idx         BIGINT NOT NULL,
    data        BYTEA NOT NULL,
    created_at  TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (tenant_id, idx)
);

CREATE TABLE audit_checkpoints (
    tenant_id  TEXT NOT NULL REFERENCES tenants(id),
    size       BIGINT NOT NULL,
    root_hash  BYTEA NOT NULL,
    ts         TIMESTAMPTZ NOT NULL,
    signature  BYTEA NOT NULL,
    PRIMARY KEY (tenant_id, size, ts)
);

-- Defense in depth: the application never updates or deletes audit entries,
-- so the database refuses to. (A superuser can still drop the trigger; that
-- is why clients verify signed checkpoints and consistency proofs instead of
-- trusting the database.)
CREATE FUNCTION audit_entries_append_only() RETURNS trigger AS $$
BEGIN
    RAISE EXCEPTION 'audit_entries is append-only';
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER audit_entries_no_update_delete
    BEFORE UPDATE OR DELETE ON audit_entries
    FOR EACH ROW EXECUTE FUNCTION audit_entries_append_only();
