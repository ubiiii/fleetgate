// Package api holds the JSON request and response types shared by fleetd,
// the device agent, fleetctl and loadsim.
package api

import (
	"encoding/json"
	"time"

	"github.com/ubiiii/fleetgate/internal/store"
)

// Error is the body of every non-2xx response.
type Error struct {
	Error string `json:"error"`
}

// --- operator API ---

type CreateTenantRequest struct {
	Name string `json:"name"`
}

type CreateEnrollmentTokenRequest struct {
	TTLSeconds int `json:"ttl_seconds"`
}

// EnrollmentToken is returned exactly once, when the token is created.
type EnrollmentToken struct {
	Token     string    `json:"token"`
	TenantID  string    `json:"tenant_id"`
	ExpiresAt time.Time `json:"expires_at"`
	// CACertPEM lets the device verify the device endpoint's TLS
	// certificate. It is public; it is bundled here for convenience.
	CACertPEM string `json:"ca_cert_pem"`
}

type DeviceDetail struct {
	Device store.Device `json:"device"`
	Certs  []store.Cert `json:"certs"`
}

type SetConfigRequest struct {
	Desired json.RawMessage `json:"desired"`
}

type DeviceConfigView struct {
	store.DeviceConfig
	InSync bool `json:"in_sync"`
}

type CreateRolloutRequest struct {
	TargetName       string  `json:"target_name"`
	Stages           []int   `json:"stages"`
	FailureThreshold float64 `json:"failure_threshold"`
	MinReports       int     `json:"min_reports"`
}

type RolloutView struct {
	store.Rollout
	StagePercent int `json:"stage_percent"`
	Cohort       int `json:"cohort"`
	Succeeded    int `json:"succeeded"`
	Failed       int `json:"failed"`
}

type BreakGlassRequest struct {
	DeviceIDs       []string `json:"device_ids"`
	Reason          string   `json:"reason"`
	DurationSeconds int      `json:"duration_seconds"`
}

// GrantView adds the effective state, which accounts for expiry.
type GrantView struct {
	store.Grant
	State string `json:"state"` // pending, active, expired, denied, revoked
}

type AuditEntry struct {
	Index int64  `json:"index"`
	Data  []byte `json:"data"` // exact stored bytes (base64 in JSON) so clients can hash them
}

type AuditEntries struct {
	Entries []AuditEntry `json:"entries"`
}

type Proof struct {
	Hashes [][]byte `json:"hashes"`
}

type PublicKey struct {
	PublicKey []byte `json:"public_key"`
}

// --- device API ---

type EnrollRequest struct {
	Token           string `json:"token"`
	Name            string `json:"name"`
	CSRPEM          string `json:"csr_pem"`
	FirmwareVersion string `json:"firmware_version"`
}

type EnrollResponse struct {
	TenantID string    `json:"tenant_id"`
	DeviceID string    `json:"device_id"`
	CertPEM  string    `json:"cert_pem"`
	NotAfter time.Time `json:"not_after"`
}

type RotateRequest struct {
	CSRPEM string `json:"csr_pem"`
}

type RotateResponse struct {
	CertPEM  string    `json:"cert_pem"`
	NotAfter time.Time `json:"not_after"`
}

type HeartbeatRequest struct {
	FirmwareVersion string `json:"firmware_version"`
}

type UpdateOffer struct {
	RolloutID       string `json:"rollout_id"`
	TargetName      string `json:"target_name"`
	FirmwareVersion string `json:"firmware_version"`
}

type HeartbeatResponse struct {
	ConfigVersion int64        `json:"config_version"`
	Update        *UpdateOffer `json:"update,omitempty"`
}

type DesiredConfig struct {
	Version int64           `json:"version"`
	Desired json.RawMessage `json:"desired"`
}

type ReportConfigRequest struct {
	Version  int64           `json:"version"`
	Reported json.RawMessage `json:"reported"`
}

type RolloutReportRequest struct {
	Success         bool   `json:"success"`
	FirmwareVersion string `json:"firmware_version"`
	Detail          string `json:"detail"`
}
