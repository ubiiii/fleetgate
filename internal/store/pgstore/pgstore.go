// Package pgstore implements store.Store on PostgreSQL using pgx.
//
// Schema migrations are plain SQL files embedded in the binary and applied in
// order at startup under an advisory lock, so several fleetd replicas can
// start at once safely.
package pgstore

import (
	"context"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"sort"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/ubiiii/fleetgate/internal/store"
)

//go:embed migrations/*.sql
var migrationFS embed.FS

// Store is a Postgres-backed store.Store.
type Store struct {
	pool *pgxpool.Pool
}

var _ store.Store = (*Store)(nil)

// Open connects to Postgres and applies pending migrations.
func Open(ctx context.Context, dsn string) (*Store, error) {
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		return nil, fmt.Errorf("pgstore: connect: %w", err)
	}
	if err := pool.Ping(ctx); err != nil {
		pool.Close()
		return nil, fmt.Errorf("pgstore: ping: %w", err)
	}
	s := &Store{pool: pool}
	if err := s.migrate(ctx); err != nil {
		pool.Close()
		return nil, err
	}
	return s, nil
}

// Close releases the connection pool.
func (s *Store) Close() { s.pool.Close() }

// Pool exposes the pool for tests and health checks.
func (s *Store) Pool() *pgxpool.Pool { return s.pool }

const migrationLockID = 0x666c65657467 // "fleetg"

func (s *Store) migrate(ctx context.Context) error {
	names, err := fs.Glob(migrationFS, "migrations/*.sql")
	if err != nil {
		return err
	}
	sort.Strings(names)

	conn, err := s.pool.Acquire(ctx)
	if err != nil {
		return err
	}
	defer conn.Release()
	if _, err := conn.Exec(ctx, `SELECT pg_advisory_lock($1)`, migrationLockID); err != nil {
		return fmt.Errorf("pgstore: migration lock: %w", err)
	}
	defer conn.Exec(context.Background(), `SELECT pg_advisory_unlock($1)`, migrationLockID) //nolint:errcheck

	if _, err := conn.Exec(ctx, `CREATE TABLE IF NOT EXISTS schema_migrations (
		name TEXT PRIMARY KEY, applied_at TIMESTAMPTZ NOT NULL DEFAULT now())`); err != nil {
		return err
	}
	for _, name := range names {
		base := strings.TrimPrefix(name, "migrations/")
		var exists bool
		if err := conn.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM schema_migrations WHERE name=$1)`, base).Scan(&exists); err != nil {
			return err
		}
		if exists {
			continue
		}
		sqlBytes, err := migrationFS.ReadFile(name)
		if err != nil {
			return err
		}
		tx, err := conn.Begin(ctx)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, string(sqlBytes)); err != nil {
			_ = tx.Rollback(ctx)
			return fmt.Errorf("pgstore: migration %s: %w", base, err)
		}
		if _, err := tx.Exec(ctx, `INSERT INTO schema_migrations (name) VALUES ($1)`, base); err != nil {
			_ = tx.Rollback(ctx)
			return err
		}
		if err := tx.Commit(ctx); err != nil {
			return err
		}
	}
	return nil
}

// mapErr converts driver errors into store sentinel errors.
func mapErr(err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, pgx.ErrNoRows) {
		return store.ErrNotFound
	}
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) {
		switch pgErr.Code {
		case "23505": // unique_violation
			return store.ErrConflict
		case "23503": // foreign_key_violation: referenced tenant/device does not exist (in that tenant)
			return store.ErrNotFound
		}
	}
	return err
}

// rowsAffectedOrNotFound turns "0 rows updated" into ErrNotFound.
func rowsAffectedOrNotFound(tag pgconn.CommandTag, err error) error {
	if err != nil {
		return mapErr(err)
	}
	if tag.RowsAffected() == 0 {
		return store.ErrNotFound
	}
	return nil
}

// --- tenants ---

func (s *Store) CreateTenant(ctx context.Context, t store.Tenant) error {
	_, err := s.pool.Exec(ctx, `INSERT INTO tenants (id, name, created_at) VALUES ($1, $2, $3)`, t.ID, t.Name, t.CreatedAt)
	return mapErr(err)
}

func (s *Store) GetTenant(ctx context.Context, id string) (store.Tenant, error) {
	var t store.Tenant
	err := s.pool.QueryRow(ctx, `SELECT id, name, created_at FROM tenants WHERE id=$1`, id).Scan(&t.ID, &t.Name, &t.CreatedAt)
	return t, mapErr(err)
}

func (s *Store) ListTenants(ctx context.Context) ([]store.Tenant, error) {
	rows, err := s.pool.Query(ctx, `SELECT id, name, created_at FROM tenants ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []store.Tenant
	for rows.Next() {
		var t store.Tenant
		if err := rows.Scan(&t.ID, &t.Name, &t.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

// --- enrollment tokens ---

func (s *Store) CreateEnrollmentToken(ctx context.Context, t store.EnrollmentToken) error {
	_, err := s.pool.Exec(ctx, `INSERT INTO enrollment_tokens (token_hash, tenant_id, created_by, created_at, expires_at)
		VALUES ($1, $2, $3, $4, $5)`, t.Hash, t.TenantID, t.CreatedBy, t.CreatedAt, t.ExpiresAt)
	return mapErr(err)
}

func (s *Store) ConsumeEnrollmentToken(ctx context.Context, hash []byte, now time.Time) (store.EnrollmentToken, error) {
	// A single conditional UPDATE is atomic: of two concurrent enrollments
	// presenting the same token, only one sees used_at IS NULL.
	var t store.EnrollmentToken
	err := s.pool.QueryRow(ctx, `UPDATE enrollment_tokens SET used_at = $2
		WHERE token_hash = $1 AND used_at IS NULL AND expires_at > $2
		RETURNING token_hash, tenant_id, created_by, created_at, expires_at, used_at`, hash, now).
		Scan(&t.Hash, &t.TenantID, &t.CreatedBy, &t.CreatedAt, &t.ExpiresAt, &t.UsedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return store.EnrollmentToken{}, store.ErrTokenInvalid
	}
	return t, mapErr(err)
}

// --- devices ---

const deviceCols = `id, tenant_id, name, firmware_version, created_at, last_seen_at, revoked_at`

func scanDevice(row pgx.Row) (store.Device, error) {
	var d store.Device
	err := row.Scan(&d.ID, &d.TenantID, &d.Name, &d.FirmwareVersion, &d.CreatedAt, &d.LastSeenAt, &d.RevokedAt)
	return d, mapErr(err)
}

func (s *Store) CreateDevice(ctx context.Context, d store.Device) error {
	_, err := s.pool.Exec(ctx, `INSERT INTO devices (id, tenant_id, name, firmware_version, created_at)
		VALUES ($1, $2, $3, $4, $5)`, d.ID, d.TenantID, d.Name, d.FirmwareVersion, d.CreatedAt)
	return mapErr(err)
}

func (s *Store) GetDevice(ctx context.Context, tenantID, deviceID string) (store.Device, error) {
	return scanDevice(s.pool.QueryRow(ctx, `SELECT `+deviceCols+` FROM devices WHERE tenant_id=$1 AND id=$2`, tenantID, deviceID))
}

func (s *Store) ListDevices(ctx context.Context, tenantID string) ([]store.Device, error) {
	rows, err := s.pool.Query(ctx, `SELECT `+deviceCols+` FROM devices WHERE tenant_id=$1 ORDER BY created_at, id`, tenantID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []store.Device
	for rows.Next() {
		d, err := scanDevice(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

func (s *Store) RecordHeartbeat(ctx context.Context, tenantID, deviceID, fw string, at time.Time) error {
	return rowsAffectedOrNotFound(s.pool.Exec(ctx, `UPDATE devices SET firmware_version=$3, last_seen_at=$4
		WHERE tenant_id=$1 AND id=$2`, tenantID, deviceID, fw, at))
}

func (s *Store) RecordHeartbeats(ctx context.Context, hbs []store.Heartbeat) error {
	if len(hbs) == 0 {
		return nil
	}
	tenants := make([]string, len(hbs))
	ids := make([]string, len(hbs))
	fws := make([]string, len(hbs))
	ats := make([]time.Time, len(hbs))
	for i, hb := range hbs {
		tenants[i], ids[i], fws[i], ats[i] = hb.TenantID, hb.DeviceID, hb.FirmwareVersion, hb.At
	}
	// One statement (one commit, one fsync) for the whole batch.
	_, err := s.pool.Exec(ctx, `UPDATE devices d SET firmware_version = v.fw, last_seen_at = v.at
		FROM unnest($1::text[], $2::text[], $3::text[], $4::timestamptz[]) AS v(tenant_id, id, fw, at)
		WHERE d.tenant_id = v.tenant_id AND d.id = v.id`, tenants, ids, fws, ats)
	return mapErr(err)
}

func (s *Store) RevokeDevice(ctx context.Context, tenantID, deviceID string, at time.Time) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx) //nolint:errcheck
	if err := rowsAffectedOrNotFound(tx.Exec(ctx, `UPDATE devices SET revoked_at=COALESCE(revoked_at, $3)
		WHERE tenant_id=$1 AND id=$2`, tenantID, deviceID, at)); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `UPDATE device_certs SET revoked_at=$3
		WHERE tenant_id=$1 AND device_id=$2 AND revoked_at IS NULL`, tenantID, deviceID, at); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

// --- certs ---

const certCols = `serial, tenant_id, device_id, not_before, not_after, revoked_at`

func scanCert(row pgx.Row) (store.Cert, error) {
	var c store.Cert
	err := row.Scan(&c.Serial, &c.TenantID, &c.DeviceID, &c.NotBefore, &c.NotAfter, &c.RevokedAt)
	return c, mapErr(err)
}

func (s *Store) PutCert(ctx context.Context, c store.Cert) error {
	_, err := s.pool.Exec(ctx, `INSERT INTO device_certs (serial, tenant_id, device_id, not_before, not_after)
		VALUES ($1, $2, $3, $4, $5)`, c.Serial, c.TenantID, c.DeviceID, c.NotBefore, c.NotAfter)
	return mapErr(err)
}

func (s *Store) GetCert(ctx context.Context, serial string) (store.Cert, error) {
	return scanCert(s.pool.QueryRow(ctx, `SELECT `+certCols+` FROM device_certs WHERE serial=$1`, serial))
}

func (s *Store) ListCerts(ctx context.Context, tenantID, deviceID string) ([]store.Cert, error) {
	rows, err := s.pool.Query(ctx, `SELECT `+certCols+` FROM device_certs WHERE tenant_id=$1 AND device_id=$2 ORDER BY not_before`, tenantID, deviceID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []store.Cert
	for rows.Next() {
		c, err := scanCert(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

func (s *Store) RevokeCert(ctx context.Context, tenantID, serial string, at time.Time) error {
	return rowsAffectedOrNotFound(s.pool.Exec(ctx, `UPDATE device_certs SET revoked_at=COALESCE(revoked_at, $3)
		WHERE tenant_id=$1 AND serial=$2`, tenantID, serial, at))
}

// --- config shadow ---

func (s *Store) SetDesiredConfig(ctx context.Context, tenantID, deviceID string, desired json.RawMessage, at time.Time) (store.DeviceConfig, error) {
	c := store.DeviceConfig{TenantID: tenantID, DeviceID: deviceID}
	err := s.pool.QueryRow(ctx, `INSERT INTO device_configs (tenant_id, device_id, desired_version, desired, updated_at)
		VALUES ($1, $2, 1, $3, $4)
		ON CONFLICT (tenant_id, device_id) DO UPDATE
		SET desired_version = device_configs.desired_version + 1, desired = EXCLUDED.desired, updated_at = EXCLUDED.updated_at
		RETURNING desired_version, desired, reported_version, reported, updated_at`,
		tenantID, deviceID, []byte(desired), at).
		Scan(&c.DesiredVersion, &c.Desired, &c.ReportedVersion, &c.Reported, &c.UpdatedAt)
	return c, mapErr(err)
}

func (s *Store) GetDeviceConfig(ctx context.Context, tenantID, deviceID string) (store.DeviceConfig, error) {
	if _, err := s.GetDevice(ctx, tenantID, deviceID); err != nil {
		return store.DeviceConfig{}, err
	}
	c := store.DeviceConfig{TenantID: tenantID, DeviceID: deviceID}
	err := s.pool.QueryRow(ctx, `SELECT desired_version, desired, reported_version, reported, updated_at
		FROM device_configs WHERE tenant_id=$1 AND device_id=$2`, tenantID, deviceID).
		Scan(&c.DesiredVersion, &c.Desired, &c.ReportedVersion, &c.Reported, &c.UpdatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return c, nil
	}
	return c, mapErr(err)
}

func (s *Store) SetReportedConfig(ctx context.Context, tenantID, deviceID string, version int64, reported json.RawMessage, at time.Time) error {
	_, err := s.pool.Exec(ctx, `INSERT INTO device_configs (tenant_id, device_id, reported_version, reported, updated_at)
		VALUES ($1, $2, $3, $4, $5)
		ON CONFLICT (tenant_id, device_id) DO UPDATE
		SET reported_version = EXCLUDED.reported_version, reported = EXCLUDED.reported, updated_at = EXCLUDED.updated_at`,
		tenantID, deviceID, version, []byte(reported), at)
	return mapErr(err)
}

// --- TUF metadata and firmware ---

func (s *Store) PutTUFMetadata(ctx context.Context, role string, version int64, data []byte) error {
	_, err := s.pool.Exec(ctx, `INSERT INTO tuf_metadata (role, version, data) VALUES ($1, $2, $3)`, role, version, data)
	return mapErr(err)
}

func (s *Store) GetTUFMetadata(ctx context.Context, role string, version int64) ([]byte, error) {
	var b []byte
	var err error
	if version == 0 {
		err = s.pool.QueryRow(ctx, `SELECT data FROM tuf_metadata WHERE role=$1 ORDER BY version DESC LIMIT 1`, role).Scan(&b)
	} else {
		err = s.pool.QueryRow(ctx, `SELECT data FROM tuf_metadata WHERE role=$1 AND version=$2`, role, version).Scan(&b)
	}
	return b, mapErr(err)
}

func (s *Store) PutFirmwareImage(ctx context.Context, img store.FirmwareImage) error {
	_, err := s.pool.Exec(ctx, `INSERT INTO firmware_images (name, sha256, data) VALUES ($1, $2, $3)
		ON CONFLICT (name) DO UPDATE SET sha256=EXCLUDED.sha256, data=EXCLUDED.data`, img.Name, img.SHA256, img.Data)
	return mapErr(err)
}

func (s *Store) GetFirmwareImage(ctx context.Context, name string) (store.FirmwareImage, error) {
	img := store.FirmwareImage{Name: name}
	err := s.pool.QueryRow(ctx, `SELECT sha256, data FROM firmware_images WHERE name=$1`, name).Scan(&img.SHA256, &img.Data)
	return img, mapErr(err)
}

// --- rollouts ---

const rolloutCols = `id, tenant_id, target_name, firmware_version, stages, current_stage, failure_threshold,
	min_reports, status, status_reason, created_by, created_at, updated_at`

func scanRollout(row pgx.Row) (store.Rollout, error) {
	var r store.Rollout
	var stages []int32
	err := row.Scan(&r.ID, &r.TenantID, &r.TargetName, &r.FirmwareVersion, &stages, &r.CurrentStage,
		&r.FailureThreshold, &r.MinReports, &r.Status, &r.StatusReason, &r.CreatedBy, &r.CreatedAt, &r.UpdatedAt)
	for _, v := range stages {
		r.Stages = append(r.Stages, int(v))
	}
	return r, mapErr(err)
}

func (s *Store) CreateRollout(ctx context.Context, r store.Rollout) error {
	stages := make([]int32, len(r.Stages))
	for i, v := range r.Stages {
		stages[i] = int32(v)
	}
	_, err := s.pool.Exec(ctx, `INSERT INTO rollouts (`+rolloutCols+`)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)`,
		r.ID, r.TenantID, r.TargetName, r.FirmwareVersion, stages, r.CurrentStage, r.FailureThreshold,
		r.MinReports, r.Status, r.StatusReason, r.CreatedBy, r.CreatedAt, r.UpdatedAt)
	return mapErr(err)
}

func (s *Store) GetRollout(ctx context.Context, tenantID, id string) (store.Rollout, error) {
	return scanRollout(s.pool.QueryRow(ctx, `SELECT `+rolloutCols+` FROM rollouts WHERE tenant_id=$1 AND id=$2`, tenantID, id))
}

func (s *Store) ListRollouts(ctx context.Context, tenantID string) ([]store.Rollout, error) {
	rows, err := s.pool.Query(ctx, `SELECT `+rolloutCols+` FROM rollouts WHERE tenant_id=$1 ORDER BY created_at`, tenantID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []store.Rollout
	for rows.Next() {
		r, err := scanRollout(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (s *Store) GetActiveRollout(ctx context.Context, tenantID string) (store.Rollout, error) {
	return scanRollout(s.pool.QueryRow(ctx, `SELECT `+rolloutCols+` FROM rollouts WHERE tenant_id=$1 AND status='active'`, tenantID))
}

func (s *Store) UpdateRolloutState(ctx context.Context, tenantID, id string, fromStage int, fromStatus string, toStage int, toStatus, reason string, at time.Time) error {
	tag, err := s.pool.Exec(ctx, `UPDATE rollouts SET current_stage=$5, status=$6, status_reason=$7, updated_at=$8
		WHERE tenant_id=$1 AND id=$2 AND current_stage=$3 AND status=$4`,
		tenantID, id, fromStage, fromStatus, toStage, toStatus, reason, at)
	if err != nil {
		return mapErr(err)
	}
	if tag.RowsAffected() == 0 {
		if _, err := s.GetRollout(ctx, tenantID, id); err != nil {
			return err
		}
		return store.ErrConflict
	}
	return nil
}

func (s *Store) PutRolloutReport(ctx context.Context, r store.RolloutReport) error {
	_, err := s.pool.Exec(ctx, `INSERT INTO rollout_reports (tenant_id, rollout_id, device_id, stage, success, firmware_version, detail, reported_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
		ON CONFLICT (rollout_id, device_id) DO UPDATE SET stage=EXCLUDED.stage, success=EXCLUDED.success,
		firmware_version=EXCLUDED.firmware_version, detail=EXCLUDED.detail, reported_at=EXCLUDED.reported_at
		WHERE rollout_reports.tenant_id = EXCLUDED.tenant_id`,
		r.TenantID, r.RolloutID, r.DeviceID, r.Stage, r.Success, r.FirmwareVersion, r.Detail, r.ReportedAt)
	return mapErr(err)
}

const reportCols = `tenant_id, rollout_id, device_id, stage, success, firmware_version, detail, reported_at`

func scanReport(row pgx.Row) (store.RolloutReport, error) {
	var r store.RolloutReport
	err := row.Scan(&r.TenantID, &r.RolloutID, &r.DeviceID, &r.Stage, &r.Success, &r.FirmwareVersion, &r.Detail, &r.ReportedAt)
	return r, mapErr(err)
}

func (s *Store) GetRolloutReport(ctx context.Context, tenantID, rolloutID, deviceID string) (store.RolloutReport, error) {
	return scanReport(s.pool.QueryRow(ctx, `SELECT `+reportCols+` FROM rollout_reports
		WHERE tenant_id=$1 AND rollout_id=$2 AND device_id=$3`, tenantID, rolloutID, deviceID))
}

func (s *Store) ListRolloutReports(ctx context.Context, tenantID, rolloutID string) ([]store.RolloutReport, error) {
	rows, err := s.pool.Query(ctx, `SELECT `+reportCols+` FROM rollout_reports
		WHERE tenant_id=$1 AND rollout_id=$2 ORDER BY device_id`, tenantID, rolloutID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []store.RolloutReport
	for rows.Next() {
		r, err := scanReport(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// --- break-glass grants ---

const grantCols = `id, tenant_id, requester, reason, device_ids, duration_ns, status, requested_at, decided_by, decided_at, expires_at`

func scanGrant(row pgx.Row) (store.Grant, error) {
	var g store.Grant
	var durNS int64
	err := row.Scan(&g.ID, &g.TenantID, &g.Requester, &g.Reason, &g.DeviceIDs, &durNS, &g.Status,
		&g.RequestedAt, &g.DecidedBy, &g.DecidedAt, &g.ExpiresAt)
	g.Duration = time.Duration(durNS)
	return g, mapErr(err)
}

func (s *Store) CreateGrant(ctx context.Context, g store.Grant) error {
	_, err := s.pool.Exec(ctx, `INSERT INTO breakglass_grants (id, tenant_id, requester, reason, device_ids, duration_ns, status, requested_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8)`,
		g.ID, g.TenantID, g.Requester, g.Reason, g.DeviceIDs, int64(g.Duration), g.Status, g.RequestedAt)
	return mapErr(err)
}

func (s *Store) GetGrant(ctx context.Context, tenantID, id string) (store.Grant, error) {
	return scanGrant(s.pool.QueryRow(ctx, `SELECT `+grantCols+` FROM breakglass_grants WHERE tenant_id=$1 AND id=$2`, tenantID, id))
}

func (s *Store) ListGrants(ctx context.Context, tenantID string) ([]store.Grant, error) {
	rows, err := s.pool.Query(ctx, `SELECT `+grantCols+` FROM breakglass_grants WHERE tenant_id=$1 ORDER BY requested_at`, tenantID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []store.Grant
	for rows.Next() {
		g, err := scanGrant(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, g)
	}
	return out, rows.Err()
}

func (s *Store) DecideGrant(ctx context.Context, tenantID, id, fromStatus, toStatus, decidedBy string, at time.Time, expiresAt *time.Time) error {
	tag, err := s.pool.Exec(ctx, `UPDATE breakglass_grants
		SET status=$4, decided_by=$5, decided_at=$6, expires_at=COALESCE($7, expires_at)
		WHERE tenant_id=$1 AND id=$2 AND status=$3`, tenantID, id, fromStatus, toStatus, decidedBy, at, expiresAt)
	if err != nil {
		return mapErr(err)
	}
	if tag.RowsAffected() == 0 {
		if _, err := s.GetGrant(ctx, tenantID, id); err != nil {
			return err
		}
		return store.ErrConflict
	}
	return nil
}

// --- audit log ---

func (s *Store) AppendAudit(ctx context.Context, tenantID string, data []byte, at time.Time) (int64, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback(ctx) //nolint:errcheck
	// Incrementing the counter takes a row lock on the tenant, so concurrent
	// appends for the same tenant are serialized and get consecutive indexes.
	// Appends for different tenants do not contend.
	var idx int64
	err = tx.QueryRow(ctx, `UPDATE tenants SET audit_size = audit_size + 1 WHERE id=$1 RETURNING audit_size - 1`, tenantID).Scan(&idx)
	if err != nil {
		return 0, mapErr(err)
	}
	if _, err := tx.Exec(ctx, `INSERT INTO audit_entries (tenant_id, idx, data, created_at) VALUES ($1, $2, $3, $4)`,
		tenantID, idx, data, at); err != nil {
		return 0, mapErr(err)
	}
	if err := tx.Commit(ctx); err != nil {
		return 0, err
	}
	return idx, nil
}

func (s *Store) ListAuditEntries(ctx context.Context, tenantID string, start, end int64) ([]store.AuditEntry, error) {
	rows, err := s.pool.Query(ctx, `SELECT tenant_id, idx, data, created_at FROM audit_entries
		WHERE tenant_id=$1 AND idx >= $2 AND idx < $3 ORDER BY idx`, tenantID, start, end)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []store.AuditEntry
	for rows.Next() {
		var e store.AuditEntry
		if err := rows.Scan(&e.TenantID, &e.Index, &e.Data, &e.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

func (s *Store) AuditSize(ctx context.Context, tenantID string) (int64, error) {
	var n int64
	err := s.pool.QueryRow(ctx, `SELECT audit_size FROM tenants WHERE id=$1`, tenantID).Scan(&n)
	if errors.Is(err, pgx.ErrNoRows) {
		return 0, nil
	}
	return n, mapErr(err)
}

func (s *Store) PutCheckpoint(ctx context.Context, c store.Checkpoint) error {
	_, err := s.pool.Exec(ctx, `INSERT INTO audit_checkpoints (tenant_id, size, root_hash, ts, signature)
		VALUES ($1, $2, $3, $4, $5) ON CONFLICT DO NOTHING`, c.TenantID, c.Size, c.RootHash, c.Timestamp, c.Signature)
	return mapErr(err)
}

func (s *Store) LatestCheckpoint(ctx context.Context, tenantID string) (store.Checkpoint, error) {
	var c store.Checkpoint
	err := s.pool.QueryRow(ctx, `SELECT tenant_id, size, root_hash, ts, signature FROM audit_checkpoints
		WHERE tenant_id=$1 ORDER BY ts DESC, size DESC LIMIT 1`, tenantID).
		Scan(&c.TenantID, &c.Size, &c.RootHash, &c.Timestamp, &c.Signature)
	return c, mapErr(err)
}
