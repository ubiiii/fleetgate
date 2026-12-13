// Package memstore is an in-memory implementation of store.Store. It is used
// by unit tests, the end-to-end test, the local demo and loadsim. It holds a
// single mutex; it is correct, not fast.
package memstore

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"slices"
	"sort"
	"sync"
	"time"

	"github.com/ubiiii/fleetgate/internal/store"
)

// Store is an in-memory store.Store.
type Store struct {
	mu          sync.Mutex
	tenants     map[string]store.Tenant
	tokens      map[string]store.EnrollmentToken // key: hex(hash)
	devices     map[string]store.Device          // key: deviceID
	certs       map[string]store.Cert            // key: serial
	configs     map[string]store.DeviceConfig    // key: deviceID
	tuf         map[string]map[int64][]byte      // role -> version -> bytes
	images      map[string]store.FirmwareImage
	rollouts    map[string]store.Rollout
	reports     map[string]store.RolloutReport // key: rolloutID/deviceID
	grants      map[string]store.Grant
	audit       map[string][]store.AuditEntry // tenantID -> entries
	checkpoints map[string]store.Checkpoint
}

var _ store.Store = (*Store)(nil)

// New returns an empty store.
func New() *Store {
	return &Store{
		tenants:     map[string]store.Tenant{},
		tokens:      map[string]store.EnrollmentToken{},
		devices:     map[string]store.Device{},
		certs:       map[string]store.Cert{},
		configs:     map[string]store.DeviceConfig{},
		tuf:         map[string]map[int64][]byte{},
		images:      map[string]store.FirmwareImage{},
		rollouts:    map[string]store.Rollout{},
		reports:     map[string]store.RolloutReport{},
		grants:      map[string]store.Grant{},
		audit:       map[string][]store.AuditEntry{},
		checkpoints: map[string]store.Checkpoint{},
	}
}

// Close is a no-op.
func (s *Store) Close() {}

func cloneBytes(b []byte) []byte {
	if b == nil {
		return nil
	}
	return bytes.Clone(b)
}

func cloneTime(t *time.Time) *time.Time {
	if t == nil {
		return nil
	}
	v := *t
	return &v
}

// --- tenants ---

func (s *Store) CreateTenant(_ context.Context, t store.Tenant) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.tenants[t.ID]; ok {
		return store.ErrConflict
	}
	s.tenants[t.ID] = t
	return nil
}

func (s *Store) GetTenant(_ context.Context, id string) (store.Tenant, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	t, ok := s.tenants[id]
	if !ok {
		return store.Tenant{}, store.ErrNotFound
	}
	return t, nil
}

func (s *Store) ListTenants(_ context.Context) ([]store.Tenant, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]store.Tenant, 0, len(s.tenants))
	for _, t := range s.tenants {
		out = append(out, t)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}

// --- enrollment tokens ---

func (s *Store) CreateEnrollmentToken(_ context.Context, t store.EnrollmentToken) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	k := hex.EncodeToString(t.Hash)
	if _, ok := s.tokens[k]; ok {
		return store.ErrConflict
	}
	t.Hash = cloneBytes(t.Hash)
	s.tokens[k] = t
	return nil
}

func (s *Store) ConsumeEnrollmentToken(_ context.Context, hash []byte, now time.Time) (store.EnrollmentToken, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	k := hex.EncodeToString(hash)
	t, ok := s.tokens[k]
	if !ok || t.UsedAt != nil || !now.Before(t.ExpiresAt) {
		return store.EnrollmentToken{}, store.ErrTokenInvalid
	}
	t.UsedAt = &now
	s.tokens[k] = t
	return t, nil
}

// --- devices ---

func (s *Store) CreateDevice(_ context.Context, d store.Device) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.devices[d.ID]; ok {
		return store.ErrConflict
	}
	if _, ok := s.tenants[d.TenantID]; !ok {
		return store.ErrNotFound
	}
	s.devices[d.ID] = d
	return nil
}

// device returns the device only if it belongs to tenantID. Callers hold mu.
func (s *Store) device(tenantID, deviceID string) (store.Device, bool) {
	d, ok := s.devices[deviceID]
	if !ok || d.TenantID != tenantID {
		return store.Device{}, false
	}
	return d, true
}

func (s *Store) GetDevice(_ context.Context, tenantID, deviceID string) (store.Device, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	d, ok := s.device(tenantID, deviceID)
	if !ok {
		return store.Device{}, store.ErrNotFound
	}
	d.LastSeenAt = cloneTime(d.LastSeenAt)
	d.RevokedAt = cloneTime(d.RevokedAt)
	return d, nil
}

func (s *Store) ListDevices(_ context.Context, tenantID string) ([]store.Device, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []store.Device
	for _, d := range s.devices {
		if d.TenantID == tenantID {
			d.LastSeenAt = cloneTime(d.LastSeenAt)
			d.RevokedAt = cloneTime(d.RevokedAt)
			out = append(out, d)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].CreatedAt.Equal(out[j].CreatedAt) {
			return out[i].ID < out[j].ID
		}
		return out[i].CreatedAt.Before(out[j].CreatedAt)
	})
	return out, nil
}

func (s *Store) RecordHeartbeat(_ context.Context, tenantID, deviceID, fw string, at time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	d, ok := s.device(tenantID, deviceID)
	if !ok {
		return store.ErrNotFound
	}
	d.FirmwareVersion = fw
	d.LastSeenAt = &at
	s.devices[deviceID] = d
	return nil
}

func (s *Store) RecordHeartbeats(_ context.Context, hbs []store.Heartbeat) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, hb := range hbs {
		d, ok := s.device(hb.TenantID, hb.DeviceID)
		if !ok {
			continue
		}
		at := hb.At
		d.FirmwareVersion, d.LastSeenAt = hb.FirmwareVersion, &at
		s.devices[hb.DeviceID] = d
	}
	return nil
}

func (s *Store) RevokeDevice(_ context.Context, tenantID, deviceID string, at time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	d, ok := s.device(tenantID, deviceID)
	if !ok {
		return store.ErrNotFound
	}
	if d.RevokedAt == nil {
		d.RevokedAt = &at
		s.devices[deviceID] = d
	}
	for serial, c := range s.certs {
		if c.DeviceID == deviceID && c.TenantID == tenantID && c.RevokedAt == nil {
			c.RevokedAt = &at
			s.certs[serial] = c
		}
	}
	return nil
}

// --- certs ---

func (s *Store) PutCert(_ context.Context, c store.Cert) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.certs[c.Serial]; ok {
		return store.ErrConflict
	}
	if _, ok := s.device(c.TenantID, c.DeviceID); !ok {
		return store.ErrNotFound
	}
	s.certs[c.Serial] = c
	return nil
}

func (s *Store) GetCert(_ context.Context, serial string) (store.Cert, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	c, ok := s.certs[serial]
	if !ok {
		return store.Cert{}, store.ErrNotFound
	}
	c.RevokedAt = cloneTime(c.RevokedAt)
	return c, nil
}

func (s *Store) ListCerts(_ context.Context, tenantID, deviceID string) ([]store.Cert, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []store.Cert
	for _, c := range s.certs {
		if c.TenantID == tenantID && c.DeviceID == deviceID {
			c.RevokedAt = cloneTime(c.RevokedAt)
			out = append(out, c)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].NotBefore.Before(out[j].NotBefore) })
	return out, nil
}

func (s *Store) RevokeCert(_ context.Context, tenantID, serial string, at time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	c, ok := s.certs[serial]
	if !ok || c.TenantID != tenantID {
		return store.ErrNotFound
	}
	if c.RevokedAt == nil {
		c.RevokedAt = &at
		s.certs[serial] = c
	}
	return nil
}

// --- config shadow ---

func (s *Store) SetDesiredConfig(_ context.Context, tenantID, deviceID string, desired json.RawMessage, at time.Time) (store.DeviceConfig, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.device(tenantID, deviceID); !ok {
		return store.DeviceConfig{}, store.ErrNotFound
	}
	c := s.configs[deviceID]
	c.TenantID, c.DeviceID = tenantID, deviceID
	c.DesiredVersion++
	c.Desired = cloneBytes(desired)
	c.UpdatedAt = at
	s.configs[deviceID] = c
	return copyConfig(c), nil
}

func (s *Store) GetDeviceConfig(_ context.Context, tenantID, deviceID string) (store.DeviceConfig, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.device(tenantID, deviceID); !ok {
		return store.DeviceConfig{}, store.ErrNotFound
	}
	c, ok := s.configs[deviceID]
	if !ok {
		return store.DeviceConfig{TenantID: tenantID, DeviceID: deviceID}, nil
	}
	return copyConfig(c), nil
}

func (s *Store) SetReportedConfig(_ context.Context, tenantID, deviceID string, version int64, reported json.RawMessage, at time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.device(tenantID, deviceID); !ok {
		return store.ErrNotFound
	}
	c := s.configs[deviceID]
	c.TenantID, c.DeviceID = tenantID, deviceID
	c.ReportedVersion = version
	c.Reported = cloneBytes(reported)
	c.UpdatedAt = at
	s.configs[deviceID] = c
	return nil
}

func copyConfig(c store.DeviceConfig) store.DeviceConfig {
	c.Desired = cloneBytes(c.Desired)
	c.Reported = cloneBytes(c.Reported)
	return c
}

// --- TUF metadata and firmware ---

func (s *Store) PutTUFMetadata(_ context.Context, role string, version int64, data []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	m := s.tuf[role]
	if m == nil {
		m = map[int64][]byte{}
		s.tuf[role] = m
	}
	if _, ok := m[version]; ok {
		return store.ErrConflict
	}
	m[version] = cloneBytes(data)
	return nil
}

func (s *Store) GetTUFMetadata(_ context.Context, role string, version int64) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	m := s.tuf[role]
	if version == 0 {
		for v := range m {
			version = max(version, v)
		}
	}
	b, ok := m[version]
	if !ok {
		return nil, store.ErrNotFound
	}
	return cloneBytes(b), nil
}

func (s *Store) PutFirmwareImage(_ context.Context, img store.FirmwareImage) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	img.Data = cloneBytes(img.Data)
	s.images[img.Name] = img
	return nil
}

func (s *Store) GetFirmwareImage(_ context.Context, name string) (store.FirmwareImage, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	img, ok := s.images[name]
	if !ok {
		return store.FirmwareImage{}, store.ErrNotFound
	}
	img.Data = cloneBytes(img.Data)
	return img, nil
}

// --- rollouts ---

func (s *Store) CreateRollout(_ context.Context, r store.Rollout) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.rollouts[r.ID]; ok {
		return store.ErrConflict
	}
	for _, existing := range s.rollouts {
		if existing.TenantID == r.TenantID && existing.Status == store.RolloutActive {
			return store.ErrConflict
		}
	}
	r.Stages = slices.Clone(r.Stages)
	s.rollouts[r.ID] = r
	return nil
}

func (s *Store) GetRollout(_ context.Context, tenantID, id string) (store.Rollout, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, ok := s.rollouts[id]
	if !ok || r.TenantID != tenantID {
		return store.Rollout{}, store.ErrNotFound
	}
	r.Stages = slices.Clone(r.Stages)
	return r, nil
}

func (s *Store) ListRollouts(_ context.Context, tenantID string) ([]store.Rollout, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []store.Rollout
	for _, r := range s.rollouts {
		if r.TenantID == tenantID {
			r.Stages = slices.Clone(r.Stages)
			out = append(out, r)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.Before(out[j].CreatedAt) })
	return out, nil
}

func (s *Store) GetActiveRollout(_ context.Context, tenantID string) (store.Rollout, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, r := range s.rollouts {
		if r.TenantID == tenantID && r.Status == store.RolloutActive {
			r.Stages = slices.Clone(r.Stages)
			return r, nil
		}
	}
	return store.Rollout{}, store.ErrNotFound
}

func (s *Store) UpdateRolloutState(_ context.Context, tenantID, id string, fromStage int, fromStatus string, toStage int, toStatus, reason string, at time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, ok := s.rollouts[id]
	if !ok || r.TenantID != tenantID {
		return store.ErrNotFound
	}
	if r.CurrentStage != fromStage || r.Status != fromStatus {
		return store.ErrConflict
	}
	r.CurrentStage, r.Status, r.StatusReason, r.UpdatedAt = toStage, toStatus, reason, at
	s.rollouts[id] = r
	return nil
}

func (s *Store) PutRolloutReport(_ context.Context, rep store.RolloutReport) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, ok := s.rollouts[rep.RolloutID]
	if !ok || r.TenantID != rep.TenantID {
		return store.ErrNotFound
	}
	s.reports[rep.RolloutID+"/"+rep.DeviceID] = rep
	return nil
}

func (s *Store) GetRolloutReport(_ context.Context, tenantID, rolloutID, deviceID string) (store.RolloutReport, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	rep, ok := s.reports[rolloutID+"/"+deviceID]
	if !ok || rep.TenantID != tenantID {
		return store.RolloutReport{}, store.ErrNotFound
	}
	return rep, nil
}

func (s *Store) ListRolloutReports(_ context.Context, tenantID, rolloutID string) ([]store.RolloutReport, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []store.RolloutReport
	for _, rep := range s.reports {
		if rep.TenantID == tenantID && rep.RolloutID == rolloutID {
			out = append(out, rep)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].DeviceID < out[j].DeviceID })
	return out, nil
}

// --- break-glass grants ---

func copyGrant(g store.Grant) store.Grant {
	g.DeviceIDs = slices.Clone(g.DeviceIDs)
	g.DecidedAt = cloneTime(g.DecidedAt)
	g.ExpiresAt = cloneTime(g.ExpiresAt)
	return g
}

func (s *Store) CreateGrant(_ context.Context, g store.Grant) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.grants[g.ID]; ok {
		return store.ErrConflict
	}
	s.grants[g.ID] = copyGrant(g)
	return nil
}

func (s *Store) GetGrant(_ context.Context, tenantID, id string) (store.Grant, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	g, ok := s.grants[id]
	if !ok || g.TenantID != tenantID {
		return store.Grant{}, store.ErrNotFound
	}
	return copyGrant(g), nil
}

func (s *Store) ListGrants(_ context.Context, tenantID string) ([]store.Grant, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []store.Grant
	for _, g := range s.grants {
		if g.TenantID == tenantID {
			out = append(out, copyGrant(g))
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].RequestedAt.Before(out[j].RequestedAt) })
	return out, nil
}

func (s *Store) DecideGrant(_ context.Context, tenantID, id, fromStatus, toStatus, decidedBy string, at time.Time, expiresAt *time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	g, ok := s.grants[id]
	if !ok || g.TenantID != tenantID {
		return store.ErrNotFound
	}
	if g.Status != fromStatus {
		return store.ErrConflict
	}
	g.Status, g.DecidedBy, g.DecidedAt = toStatus, decidedBy, &at
	if expiresAt != nil {
		g.ExpiresAt = cloneTime(expiresAt)
	}
	s.grants[id] = g
	return nil
}

// --- audit log ---

func (s *Store) AppendAudit(_ context.Context, tenantID string, data []byte, at time.Time) (int64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.tenants[tenantID]; !ok {
		return 0, store.ErrNotFound
	}
	idx := int64(len(s.audit[tenantID]))
	s.audit[tenantID] = append(s.audit[tenantID], store.AuditEntry{
		TenantID: tenantID, Index: idx, Data: cloneBytes(data), CreatedAt: at,
	})
	return idx, nil
}

func (s *Store) ListAuditEntries(_ context.Context, tenantID string, start, end int64) ([]store.AuditEntry, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	all := s.audit[tenantID]
	start = max(start, 0)
	end = min(end, int64(len(all)))
	if start >= end {
		return nil, nil
	}
	out := make([]store.AuditEntry, 0, end-start)
	for _, e := range all[start:end] {
		e.Data = cloneBytes(e.Data)
		out = append(out, e)
	}
	return out, nil
}

func (s *Store) AuditSize(_ context.Context, tenantID string) (int64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return int64(len(s.audit[tenantID])), nil
}

func (s *Store) PutCheckpoint(_ context.Context, c store.Checkpoint) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	c.RootHash = cloneBytes(c.RootHash)
	c.Signature = cloneBytes(c.Signature)
	s.checkpoints[c.TenantID] = c
	return nil
}

func (s *Store) LatestCheckpoint(_ context.Context, tenantID string) (store.Checkpoint, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	c, ok := s.checkpoints[tenantID]
	if !ok {
		return store.Checkpoint{}, store.ErrNotFound
	}
	c.RootHash = cloneBytes(c.RootHash)
	c.Signature = cloneBytes(c.Signature)
	return c, nil
}

// TamperAuditEntry overwrites the data of an existing audit entry. It exists
// only so tests can simulate an attacker with write access to the database
// rewriting history; nothing in fleetd calls it.
func (s *Store) TamperAuditEntry(tenantID string, index int64, data []byte) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.audit[tenantID][index].Data = cloneBytes(data)
}
