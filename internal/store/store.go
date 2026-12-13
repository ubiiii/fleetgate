// Package store defines the persistence interface for fleetd and the records
// it stores. There are two implementations: memstore (used by unit tests, the
// demo and loadsim) and pgstore (Postgres). Both are checked by the shared
// conformance suite in storetest.
//
// Tenant isolation rule: every method that reads or writes tenant-owned data
// takes the tenant ID as an explicit argument and filters on it. There is no
// "get device by ID" without a tenant. A caller that guesses another tenant's
// device ID therefore gets ErrNotFound, never the record.
package store

import (
	"context"
	"encoding/json"
	"errors"
	"time"
)

var (
	// ErrNotFound means the record does not exist *within the given tenant*.
	ErrNotFound = errors.New("store: not found")
	// ErrConflict means a uniqueness or compare-and-swap precondition failed.
	ErrConflict = errors.New("store: conflict")
	// ErrTokenInvalid is returned for an enrollment token that is unknown,
	// already used or expired. The three cases are deliberately not
	// distinguished to the caller.
	ErrTokenInvalid = errors.New("store: enrollment token invalid")
)

// Tenant is a customer organization.
type Tenant struct {
	ID        string    `json:"id"`
	Name      string    `json:"name"`
	CreatedAt time.Time `json:"created_at"`
}

// EnrollmentToken is a one-time credential that lets one device join one
// tenant. Only the SHA-256 hash of the token is stored.
type EnrollmentToken struct {
	Hash      []byte
	TenantID  string
	CreatedBy string
	CreatedAt time.Time
	ExpiresAt time.Time
	UsedAt    *time.Time
}

// Device is an enrolled device.
type Device struct {
	ID              string     `json:"id"`
	TenantID        string     `json:"tenant_id"`
	Name            string     `json:"name"`
	FirmwareVersion string     `json:"firmware_version"`
	CreatedAt       time.Time  `json:"created_at"`
	LastSeenAt      *time.Time `json:"last_seen_at,omitempty"`
	RevokedAt       *time.Time `json:"revoked_at,omitempty"`
}

// Heartbeat is one buffered device heartbeat.
type Heartbeat struct {
	TenantID        string
	DeviceID        string
	FirmwareVersion string
	At              time.Time
}

// Cert records a client certificate issued to a device. The device mTLS
// listener only accepts certificates whose serial is recorded here and not
// revoked.
type Cert struct {
	Serial    string     `json:"serial"`
	TenantID  string     `json:"tenant_id"`
	DeviceID  string     `json:"device_id"`
	NotBefore time.Time  `json:"not_before"`
	NotAfter  time.Time  `json:"not_after"`
	RevokedAt *time.Time `json:"revoked_at,omitempty"`
}

// DeviceConfig is the device "shadow": the desired configuration set by the
// operator and the configuration the device last reported as applied.
type DeviceConfig struct {
	TenantID        string          `json:"tenant_id"`
	DeviceID        string          `json:"device_id"`
	DesiredVersion  int64           `json:"desired_version"`
	Desired         json.RawMessage `json:"desired"`
	ReportedVersion int64           `json:"reported_version"`
	Reported        json.RawMessage `json:"reported"`
	UpdatedAt       time.Time       `json:"updated_at"`
}

// FirmwareImage is a firmware blob. Its integrity is established by signed
// TUF targets metadata, not by the store.
type FirmwareImage struct {
	Name   string
	Data   []byte
	SHA256 string
}

// Rollout statuses.
const (
	RolloutActive    = "active"
	RolloutHalted    = "halted"
	RolloutCompleted = "completed"
)

// Rollout is a staged firmware rollout within one tenant.
type Rollout struct {
	ID               string    `json:"id"`
	TenantID         string    `json:"tenant_id"`
	TargetName       string    `json:"target_name"`
	FirmwareVersion  string    `json:"firmware_version"`
	Stages           []int     `json:"stages"`
	CurrentStage     int       `json:"current_stage"`
	FailureThreshold float64   `json:"failure_threshold"`
	MinReports       int       `json:"min_reports"`
	Status           string    `json:"status"`
	StatusReason     string    `json:"status_reason,omitempty"`
	CreatedBy        string    `json:"created_by"`
	CreatedAt        time.Time `json:"created_at"`
	UpdatedAt        time.Time `json:"updated_at"`
}

// RolloutReport is a device's post-update health report.
type RolloutReport struct {
	RolloutID       string    `json:"rollout_id"`
	TenantID        string    `json:"tenant_id"`
	DeviceID        string    `json:"device_id"`
	Stage           int       `json:"stage"`
	Success         bool      `json:"success"`
	FirmwareVersion string    `json:"firmware_version"`
	Detail          string    `json:"detail,omitempty"`
	ReportedAt      time.Time `json:"reported_at"`
}

// Break-glass grant statuses. "expired" is never stored: a grant is expired
// when it is approved and the current time is past ExpiresAt.
const (
	GrantPending  = "pending"
	GrantApproved = "approved"
	GrantDenied   = "denied"
	GrantRevoked  = "revoked"
)

// Grant is a just-in-time, customer-approved support access grant.
type Grant struct {
	ID          string        `json:"id"`
	TenantID    string        `json:"tenant_id"`
	Requester   string        `json:"requester"`
	Reason      string        `json:"reason"`
	DeviceIDs   []string      `json:"device_ids"`
	Duration    time.Duration `json:"duration_ns"`
	Status      string        `json:"status"`
	RequestedAt time.Time     `json:"requested_at"`
	DecidedBy   string        `json:"decided_by,omitempty"`
	DecidedAt   *time.Time    `json:"decided_at,omitempty"`
	ExpiresAt   *time.Time    `json:"expires_at,omitempty"`
}

// ActiveAt reports whether the grant authorizes access at time now.
func (g Grant) ActiveAt(now time.Time) bool {
	return g.Status == GrantApproved && g.ExpiresAt != nil && now.Before(*g.ExpiresAt)
}

// AuditEntry is one leaf of a tenant's audit log.
type AuditEntry struct {
	TenantID  string    `json:"tenant_id"`
	Index     int64     `json:"index"`
	Data      []byte    `json:"data"`
	CreatedAt time.Time `json:"created_at"`
}

// Checkpoint is a signed tree head for a tenant's audit log.
type Checkpoint struct {
	TenantID  string    `json:"tenant_id"`
	Size      int64     `json:"size"`
	RootHash  []byte    `json:"root_hash"`
	Timestamp time.Time `json:"timestamp"`
	Signature []byte    `json:"signature"`
}

// Store is everything fleetd persists.
type Store interface {
	CreateTenant(ctx context.Context, t Tenant) error
	GetTenant(ctx context.Context, id string) (Tenant, error)
	// ListTenants is used only by platform-level jobs (audit checkpointing).
	ListTenants(ctx context.Context) ([]Tenant, error)

	CreateEnrollmentToken(ctx context.Context, t EnrollmentToken) error
	// ConsumeEnrollmentToken atomically marks an unused, unexpired token as
	// used and returns it. Two concurrent calls with the same token: exactly
	// one succeeds.
	ConsumeEnrollmentToken(ctx context.Context, hash []byte, now time.Time) (EnrollmentToken, error)

	CreateDevice(ctx context.Context, d Device) error
	GetDevice(ctx context.Context, tenantID, deviceID string) (Device, error)
	ListDevices(ctx context.Context, tenantID string) ([]Device, error)
	RecordHeartbeat(ctx context.Context, tenantID, deviceID, firmwareVersion string, at time.Time) error
	// RecordHeartbeats applies many heartbeats in one round trip. Unknown
	// devices are skipped.
	RecordHeartbeats(ctx context.Context, hbs []Heartbeat) error
	// RevokeDevice marks the device and all of its certificates revoked.
	RevokeDevice(ctx context.Context, tenantID, deviceID string, at time.Time) error

	PutCert(ctx context.Context, c Cert) error
	GetCert(ctx context.Context, serial string) (Cert, error)
	ListCerts(ctx context.Context, tenantID, deviceID string) ([]Cert, error)
	RevokeCert(ctx context.Context, tenantID, serial string, at time.Time) error

	// SetDesiredConfig stores a new desired config and increments its version.
	SetDesiredConfig(ctx context.Context, tenantID, deviceID string, desired json.RawMessage, at time.Time) (DeviceConfig, error)
	// GetDeviceConfig returns the shadow; a device with no config yet has
	// version 0 and null documents.
	GetDeviceConfig(ctx context.Context, tenantID, deviceID string) (DeviceConfig, error)
	SetReportedConfig(ctx context.Context, tenantID, deviceID string, version int64, reported json.RawMessage, at time.Time) error

	// PutTUFMetadata stores signed metadata for a role at a version. Root
	// versions are all retained (devices walk the root chain); for other
	// roles the highest version is served.
	PutTUFMetadata(ctx context.Context, role string, version int64, data []byte) error
	// GetTUFMetadata returns a specific version, or the latest if version==0.
	GetTUFMetadata(ctx context.Context, role string, version int64) ([]byte, error)
	PutFirmwareImage(ctx context.Context, img FirmwareImage) error
	GetFirmwareImage(ctx context.Context, name string) (FirmwareImage, error)

	// CreateRollout fails with ErrConflict if the tenant already has an
	// active rollout.
	CreateRollout(ctx context.Context, r Rollout) error
	GetRollout(ctx context.Context, tenantID, id string) (Rollout, error)
	ListRollouts(ctx context.Context, tenantID string) ([]Rollout, error)
	GetActiveRollout(ctx context.Context, tenantID string) (Rollout, error)
	// UpdateRolloutState is a compare-and-swap: it succeeds only if the
	// rollout is still at (fromStage, fromStatus).
	UpdateRolloutState(ctx context.Context, tenantID, id string, fromStage int, fromStatus string, toStage int, toStatus, reason string, at time.Time) error
	PutRolloutReport(ctx context.Context, r RolloutReport) error
	GetRolloutReport(ctx context.Context, tenantID, rolloutID, deviceID string) (RolloutReport, error)
	ListRolloutReports(ctx context.Context, tenantID, rolloutID string) ([]RolloutReport, error)

	CreateGrant(ctx context.Context, g Grant) error
	GetGrant(ctx context.Context, tenantID, id string) (Grant, error)
	ListGrants(ctx context.Context, tenantID string) ([]Grant, error)
	// DecideGrant is a compare-and-swap from fromStatus to toStatus.
	DecideGrant(ctx context.Context, tenantID, id, fromStatus, toStatus, decidedBy string, at time.Time, expiresAt *time.Time) error

	// AppendAudit appends one entry to the tenant's log and returns its
	// index. Appends for one tenant are serialized so indexes are dense.
	AppendAudit(ctx context.Context, tenantID string, data []byte, at time.Time) (int64, error)
	// ListAuditEntries returns entries with start <= index < end.
	ListAuditEntries(ctx context.Context, tenantID string, start, end int64) ([]AuditEntry, error)
	AuditSize(ctx context.Context, tenantID string) (int64, error)
	PutCheckpoint(ctx context.Context, c Checkpoint) error
	LatestCheckpoint(ctx context.Context, tenantID string) (Checkpoint, error)

	Close()
}
