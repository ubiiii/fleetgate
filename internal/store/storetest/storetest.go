// Package storetest is a conformance suite run against every store.Store
// implementation, so the in-memory store used in fast tests cannot drift from
// the Postgres store used in deployment.
package storetest

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ubiiii/fleetgate/internal/store"
)

// Factory returns a fresh, empty store for one subtest.
type Factory func(t *testing.T) store.Store

func id(prefix string) string {
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	return prefix + "_" + hex.EncodeToString(b)
}

// base time truncated to microseconds: Postgres timestamptz precision.
var t0 = time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)

type fixture struct {
	s        store.Store
	tenantA  string
	tenantB  string
	deviceA  string
	deviceB  string
	ctx      context.Context
	tb       testing.TB
	deviceA2 string
}

func setup(t *testing.T, f Factory) *fixture {
	t.Helper()
	s := f(t)
	t.Cleanup(s.Close)
	fx := &fixture{s: s, ctx: context.Background(), tb: t,
		tenantA: id("ten"), tenantB: id("ten"),
		deviceA: id("dev"), deviceA2: id("dev"), deviceB: id("dev")}
	for _, ten := range []string{fx.tenantA, fx.tenantB} {
		if err := s.CreateTenant(fx.ctx, store.Tenant{ID: ten, Name: ten, CreatedAt: t0}); err != nil {
			t.Fatal(err)
		}
	}
	mk := func(ten, dev string, at time.Time) {
		if err := s.CreateDevice(fx.ctx, store.Device{ID: dev, TenantID: ten, Name: dev, FirmwareVersion: "1.0.0", CreatedAt: at}); err != nil {
			t.Fatal(err)
		}
	}
	mk(fx.tenantA, fx.deviceA, t0)
	mk(fx.tenantA, fx.deviceA2, t0.Add(time.Second))
	mk(fx.tenantB, fx.deviceB, t0)
	return fx
}

// Run runs the full conformance suite.
func Run(t *testing.T, f Factory) {
	t.Run("TenantIsolation", func(t *testing.T) { testTenantIsolation(t, f) })
	t.Run("EnrollmentTokens", func(t *testing.T) { testEnrollmentTokens(t, f) })
	t.Run("EnrollmentTokenRace", func(t *testing.T) { testEnrollmentTokenRace(t, f) })
	t.Run("CertsAndRevocation", func(t *testing.T) { testCerts(t, f) })
	t.Run("ConfigShadow", func(t *testing.T) { testConfig(t, f) })
	t.Run("TUFMetadata", func(t *testing.T) { testTUF(t, f) })
	t.Run("Rollouts", func(t *testing.T) { testRollouts(t, f) })
	t.Run("Grants", func(t *testing.T) { testGrants(t, f) })
	t.Run("AuditAppend", func(t *testing.T) { testAudit(t, f) })
	t.Run("AuditConcurrentAppend", func(t *testing.T) { testAuditConcurrent(t, f) })
}

func testTenantIsolation(t *testing.T, f Factory) {
	fx := setup(t, f)
	s, ctx := fx.s, fx.ctx

	tenants, err := s.ListTenants(ctx)
	if err != nil || len(tenants) != 2 {
		t.Fatalf("ListTenants = %d, %v", len(tenants), err)
	}

	// Correct tenant works.
	if _, err := s.GetDevice(ctx, fx.tenantA, fx.deviceA); err != nil {
		t.Fatalf("own device: %v", err)
	}
	// Another tenant's device ID, even if known/guessed, is "not found".
	checks := map[string]error{}
	_, checks["GetDevice"] = s.GetDevice(ctx, fx.tenantA, fx.deviceB)
	_, checks["GetDeviceConfig"] = s.GetDeviceConfig(ctx, fx.tenantA, fx.deviceB)
	_, checks["SetDesiredConfig"] = s.SetDesiredConfig(ctx, fx.tenantA, fx.deviceB, json.RawMessage(`{}`), t0)
	checks["SetReportedConfig"] = s.SetReportedConfig(ctx, fx.tenantA, fx.deviceB, 1, json.RawMessage(`{}`), t0)
	checks["RecordHeartbeat"] = s.RecordHeartbeat(ctx, fx.tenantA, fx.deviceB, "x", t0)
	checks["RevokeDevice"] = s.RevokeDevice(ctx, fx.tenantA, fx.deviceB, t0)
	checks["PutCert"] = s.PutCert(ctx, store.Cert{Serial: id("s"), TenantID: fx.tenantA, DeviceID: fx.deviceB, NotBefore: t0, NotAfter: t0.Add(time.Hour)})
	for name, err := range checks {
		if !errors.Is(err, store.ErrNotFound) {
			t.Errorf("%s across tenants: got %v, want ErrNotFound", name, err)
		}
	}

	devs, err := s.ListDevices(ctx, fx.tenantA)
	if err != nil {
		t.Fatal(err)
	}
	if len(devs) != 2 || devs[0].ID != fx.deviceA || devs[1].ID != fx.deviceA2 {
		t.Fatalf("ListDevices(A) = %+v", devs)
	}
	for _, d := range devs {
		if d.TenantID != fx.tenantA {
			t.Fatalf("ListDevices leaked device of tenant %s", d.TenantID)
		}
	}
	// Batched heartbeats: applied for matching (tenant, device) pairs only.
	hbAt := t0.Add(time.Hour)
	if err := s.RecordHeartbeats(ctx, []store.Heartbeat{
		{TenantID: fx.tenantA, DeviceID: fx.deviceA, FirmwareVersion: "1.1.0", At: hbAt},
		{TenantID: fx.tenantA, DeviceID: fx.deviceB, FirmwareVersion: "6.6.6", At: hbAt}, // wrong tenant: skipped
	}); err != nil {
		t.Fatal(err)
	}
	if d, _ := s.GetDevice(ctx, fx.tenantA, fx.deviceA); d.FirmwareVersion != "1.1.0" || d.LastSeenAt == nil || !d.LastSeenAt.Equal(hbAt) {
		t.Fatalf("batched heartbeat not applied: %+v", d)
	}
	if d, _ := s.GetDevice(ctx, fx.tenantB, fx.deviceB); d.FirmwareVersion != "1.0.0" || d.LastSeenAt != nil {
		t.Fatalf("cross-tenant batched heartbeat applied: %+v", d)
	}

	// Tenant B's device was untouched by the cross-tenant revoke attempt.
	d, _ := s.GetDevice(ctx, fx.tenantB, fx.deviceB)
	if d.RevokedAt != nil {
		t.Fatal("cross-tenant revoke took effect")
	}
}

func hash(s string) []byte {
	h := sha256.Sum256([]byte(s))
	return h[:]
}

func testEnrollmentTokens(t *testing.T, f Factory) {
	fx := setup(t, f)
	s, ctx := fx.s, fx.ctx
	tok := store.EnrollmentToken{Hash: hash("tok1"), TenantID: fx.tenantA, CreatedBy: "alice", CreatedAt: t0, ExpiresAt: t0.Add(10 * time.Minute)}
	if err := s.CreateEnrollmentToken(ctx, tok); err != nil {
		t.Fatal(err)
	}
	expired := store.EnrollmentToken{Hash: hash("tok2"), TenantID: fx.tenantA, CreatedBy: "alice", CreatedAt: t0, ExpiresAt: t0.Add(time.Minute)}
	if err := s.CreateEnrollmentToken(ctx, expired); err != nil {
		t.Fatal(err)
	}

	got, err := s.ConsumeEnrollmentToken(ctx, hash("tok1"), t0.Add(time.Minute))
	if err != nil {
		t.Fatalf("first use: %v", err)
	}
	if got.TenantID != fx.tenantA {
		t.Fatalf("token bound to %s, want %s", got.TenantID, fx.tenantA)
	}
	if _, err := s.ConsumeEnrollmentToken(ctx, hash("tok1"), t0.Add(2*time.Minute)); !errors.Is(err, store.ErrTokenInvalid) {
		t.Fatalf("reuse: got %v", err)
	}
	if _, err := s.ConsumeEnrollmentToken(ctx, hash("tok2"), t0.Add(time.Minute)); !errors.Is(err, store.ErrTokenInvalid) {
		t.Fatalf("expired (at exact expiry): got %v", err)
	}
	if _, err := s.ConsumeEnrollmentToken(ctx, hash("never-issued"), t0); !errors.Is(err, store.ErrTokenInvalid) {
		t.Fatalf("unknown: got %v", err)
	}
}

func testEnrollmentTokenRace(t *testing.T, f Factory) {
	fx := setup(t, f)
	s, ctx := fx.s, fx.ctx
	if err := s.CreateEnrollmentToken(ctx, store.EnrollmentToken{Hash: hash("race"), TenantID: fx.tenantA, CreatedAt: t0, ExpiresAt: t0.Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	var wins atomic.Int32
	var wg sync.WaitGroup
	for range 16 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := s.ConsumeEnrollmentToken(ctx, hash("race"), t0.Add(time.Second)); err == nil {
				wins.Add(1)
			}
		}()
	}
	wg.Wait()
	if wins.Load() != 1 {
		t.Fatalf("token consumed %d times, want exactly 1", wins.Load())
	}
}

func testCerts(t *testing.T, f Factory) {
	fx := setup(t, f)
	s, ctx := fx.s, fx.ctx
	c1 := store.Cert{Serial: id("s"), TenantID: fx.tenantA, DeviceID: fx.deviceA, NotBefore: t0, NotAfter: t0.Add(24 * time.Hour)}
	c2 := store.Cert{Serial: id("s"), TenantID: fx.tenantA, DeviceID: fx.deviceA, NotBefore: t0.Add(time.Hour), NotAfter: t0.Add(25 * time.Hour)}
	for _, c := range []store.Cert{c1, c2} {
		if err := s.PutCert(ctx, c); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.PutCert(ctx, c1); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("duplicate serial: %v", err)
	}
	if err := s.RevokeCert(ctx, fx.tenantB, c1.Serial, t0); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("cross-tenant cert revoke: %v", err)
	}
	if err := s.RevokeCert(ctx, fx.tenantA, c1.Serial, t0.Add(2*time.Hour)); err != nil {
		t.Fatal(err)
	}
	got, err := s.GetCert(ctx, c1.Serial)
	if err != nil || got.RevokedAt == nil {
		t.Fatalf("c1 should be revoked: %+v %v", got, err)
	}
	got, _ = s.GetCert(ctx, c2.Serial)
	if got.RevokedAt != nil {
		t.Fatal("c2 should not be revoked yet")
	}
	// Revoking the device revokes every cert it holds.
	if err := s.RevokeDevice(ctx, fx.tenantA, fx.deviceA, t0.Add(3*time.Hour)); err != nil {
		t.Fatal(err)
	}
	got, _ = s.GetCert(ctx, c2.Serial)
	if got.RevokedAt == nil {
		t.Fatal("device revocation did not revoke c2")
	}
	d, _ := s.GetDevice(ctx, fx.tenantA, fx.deviceA)
	if d.RevokedAt == nil {
		t.Fatal("device not marked revoked")
	}
	certs, _ := s.ListCerts(ctx, fx.tenantA, fx.deviceA)
	if len(certs) != 2 {
		t.Fatalf("ListCerts = %d", len(certs))
	}
	if _, err := s.GetCert(ctx, "no-such-serial"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("unknown serial: %v", err)
	}
}

func testConfig(t *testing.T, f Factory) {
	fx := setup(t, f)
	s, ctx := fx.s, fx.ctx
	c, err := s.GetDeviceConfig(ctx, fx.tenantA, fx.deviceA)
	if err != nil || c.DesiredVersion != 0 {
		t.Fatalf("empty config: %+v %v", c, err)
	}
	c, err = s.SetDesiredConfig(ctx, fx.tenantA, fx.deviceA, json.RawMessage(`{"fps":15}`), t0)
	if err != nil || c.DesiredVersion != 1 {
		t.Fatalf("v1: %+v %v", c, err)
	}
	c, _ = s.SetDesiredConfig(ctx, fx.tenantA, fx.deviceA, json.RawMessage(`{"fps":30}`), t0)
	if c.DesiredVersion != 2 {
		t.Fatalf("v2: %+v", c)
	}
	if err := s.SetReportedConfig(ctx, fx.tenantA, fx.deviceA, 2, json.RawMessage(`{"fps":30}`), t0); err != nil {
		t.Fatal(err)
	}
	c, _ = s.GetDeviceConfig(ctx, fx.tenantA, fx.deviceA)
	var d struct{ FPS int }
	_ = json.Unmarshal(c.Desired, &d)
	if c.DesiredVersion != 2 || c.ReportedVersion != 2 || d.FPS != 30 {
		t.Fatalf("shadow: %+v", c)
	}
	// Other device unaffected.
	c, _ = s.GetDeviceConfig(ctx, fx.tenantA, fx.deviceA2)
	if c.DesiredVersion != 0 {
		t.Fatalf("config leaked to sibling device: %+v", c)
	}
}

func testTUF(t *testing.T, f Factory) {
	fx := setup(t, f)
	s, ctx := fx.s, fx.ctx
	for v := int64(1); v <= 3; v++ {
		if err := s.PutTUFMetadata(ctx, "timestamp", v, []byte{byte(v)}); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.PutTUFMetadata(ctx, "timestamp", 2, []byte{9}); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("overwrite existing version: %v", err)
	}
	b, err := s.GetTUFMetadata(ctx, "timestamp", 0)
	if err != nil || !bytes.Equal(b, []byte{3}) {
		t.Fatalf("latest: %v %v", b, err)
	}
	b, _ = s.GetTUFMetadata(ctx, "timestamp", 1)
	if !bytes.Equal(b, []byte{1}) {
		t.Fatalf("v1: %v", b)
	}
	if _, err := s.GetTUFMetadata(ctx, "root", 0); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("missing role: %v", err)
	}
	img := store.FirmwareImage{Name: "cam-2.0.0.bin", Data: []byte("firmware"), SHA256: "abc"}
	if err := s.PutFirmwareImage(ctx, img); err != nil {
		t.Fatal(err)
	}
	got, err := s.GetFirmwareImage(ctx, img.Name)
	if err != nil || !bytes.Equal(got.Data, img.Data) {
		t.Fatalf("image: %v", err)
	}
}

func testRollouts(t *testing.T, f Factory) {
	fx := setup(t, f)
	s, ctx := fx.s, fx.ctx
	r := store.Rollout{ID: id("ro"), TenantID: fx.tenantA, TargetName: "fw.bin", FirmwareVersion: "2.0.0",
		Stages: []int{10, 50, 100}, FailureThreshold: 0.2, MinReports: 1, Status: store.RolloutActive,
		CreatedBy: "alice", CreatedAt: t0, UpdatedAt: t0}
	if err := s.CreateRollout(ctx, r); err != nil {
		t.Fatal(err)
	}
	r2 := r
	r2.ID = id("ro")
	if err := s.CreateRollout(ctx, r2); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("second active rollout: %v", err)
	}
	if _, err := s.GetRollout(ctx, fx.tenantB, r.ID); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("cross-tenant rollout read: %v", err)
	}
	if _, err := s.GetActiveRollout(ctx, fx.tenantB); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("tenant B active rollout: %v", err)
	}
	if err := s.UpdateRolloutState(ctx, fx.tenantA, r.ID, 0, store.RolloutActive, 1, store.RolloutActive, "", t0); err != nil {
		t.Fatal(err)
	}
	// Stale CAS loses.
	if err := s.UpdateRolloutState(ctx, fx.tenantA, r.ID, 0, store.RolloutActive, 1, store.RolloutHalted, "x", t0); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("stale CAS: %v", err)
	}
	got, _ := s.GetActiveRollout(ctx, fx.tenantA)
	if got.CurrentStage != 1 || len(got.Stages) != 3 || got.Stages[2] != 100 {
		t.Fatalf("rollout: %+v", got)
	}
	rep := store.RolloutReport{RolloutID: r.ID, TenantID: fx.tenantA, DeviceID: fx.deviceA, Stage: 1, Success: false, FirmwareVersion: "1.0.0", Detail: "boot loop", ReportedAt: t0}
	if err := s.PutRolloutReport(ctx, rep); err != nil {
		t.Fatal(err)
	}
	rep.Success = true // upsert
	if err := s.PutRolloutReport(ctx, rep); err != nil {
		t.Fatal(err)
	}
	reps, _ := s.ListRolloutReports(ctx, fx.tenantA, r.ID)
	if len(reps) != 1 || !reps[0].Success {
		t.Fatalf("reports: %+v", reps)
	}
	if _, err := s.GetRolloutReport(ctx, fx.tenantB, r.ID, fx.deviceA); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("cross-tenant report read: %v", err)
	}
	if err := s.UpdateRolloutState(ctx, fx.tenantA, r.ID, 1, store.RolloutActive, 1, store.RolloutHalted, "too many failures", t0); err != nil {
		t.Fatal(err)
	}
	// Once halted, a new rollout may be created.
	if err := s.CreateRollout(ctx, r2); err != nil {
		t.Fatalf("new rollout after halt: %v", err)
	}
	all, _ := s.ListRollouts(ctx, fx.tenantA)
	if len(all) != 2 {
		t.Fatalf("ListRollouts = %d", len(all))
	}
}

func testGrants(t *testing.T, f Factory) {
	fx := setup(t, f)
	s, ctx := fx.s, fx.ctx
	g := store.Grant{ID: id("bg"), TenantID: fx.tenantA, Requester: "sam@support", Reason: "camera offline ticket 42",
		DeviceIDs: []string{fx.deviceA}, Duration: 30 * time.Minute, Status: store.GrantPending, RequestedAt: t0}
	if err := s.CreateGrant(ctx, g); err != nil {
		t.Fatal(err)
	}
	if _, err := s.GetGrant(ctx, fx.tenantB, g.ID); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("cross-tenant grant read: %v", err)
	}
	if err := s.DecideGrant(ctx, fx.tenantB, g.ID, store.GrantPending, store.GrantApproved, "mallory", t0, nil); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("cross-tenant approve: %v", err)
	}
	exp := t0.Add(31 * time.Minute)
	if err := s.DecideGrant(ctx, fx.tenantA, g.ID, store.GrantPending, store.GrantApproved, "alice", t0.Add(time.Minute), &exp); err != nil {
		t.Fatal(err)
	}
	if err := s.DecideGrant(ctx, fx.tenantA, g.ID, store.GrantPending, store.GrantDenied, "alice", t0, nil); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("double decision: %v", err)
	}
	got, _ := s.GetGrant(ctx, fx.tenantA, g.ID)
	if !got.ActiveAt(t0.Add(10*time.Minute)) || got.ActiveAt(exp) || got.DecidedBy != "alice" {
		t.Fatalf("grant: %+v", got)
	}
	if len(got.DeviceIDs) != 1 || got.DeviceIDs[0] != fx.deviceA || got.Duration != 30*time.Minute {
		t.Fatalf("grant scope: %+v", got)
	}
	list, _ := s.ListGrants(ctx, fx.tenantA)
	if len(list) != 1 {
		t.Fatalf("ListGrants = %d", len(list))
	}
	list, _ = s.ListGrants(ctx, fx.tenantB)
	if len(list) != 0 {
		t.Fatalf("tenant B sees %d grants", len(list))
	}
}

func testAudit(t *testing.T, f Factory) {
	fx := setup(t, f)
	s, ctx := fx.s, fx.ctx
	for i := range 5 {
		idx, err := s.AppendAudit(ctx, fx.tenantA, []byte{byte(i)}, t0)
		if err != nil || idx != int64(i) {
			t.Fatalf("append %d: idx=%d err=%v", i, idx, err)
		}
	}
	if idx, _ := s.AppendAudit(ctx, fx.tenantB, []byte("b"), t0); idx != 0 {
		t.Fatalf("tenant B log should start at 0, got %d", idx)
	}
	n, _ := s.AuditSize(ctx, fx.tenantA)
	if n != 5 {
		t.Fatalf("size = %d", n)
	}
	es, _ := s.ListAuditEntries(ctx, fx.tenantA, 1, 4)
	if len(es) != 3 || es[0].Index != 1 || !bytes.Equal(es[2].Data, []byte{3}) {
		t.Fatalf("range: %+v", es)
	}
	es, _ = s.ListAuditEntries(ctx, fx.tenantA, 3, 100)
	if len(es) != 2 {
		t.Fatalf("clamped range: %d", len(es))
	}
	if _, err := s.LatestCheckpoint(ctx, fx.tenantA); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("no checkpoint yet: %v", err)
	}
	cp := store.Checkpoint{TenantID: fx.tenantA, Size: 5, RootHash: []byte("root"), Timestamp: t0, Signature: []byte("sig")}
	if err := s.PutCheckpoint(ctx, cp); err != nil {
		t.Fatal(err)
	}
	cp.Size = 6
	cp.Timestamp = t0.Add(time.Minute)
	if err := s.PutCheckpoint(ctx, cp); err != nil {
		t.Fatal(err)
	}
	got, err := s.LatestCheckpoint(ctx, fx.tenantA)
	if err != nil || got.Size != 6 || !bytes.Equal(got.Signature, []byte("sig")) {
		t.Fatalf("checkpoint: %+v %v", got, err)
	}
}

func testAuditConcurrent(t *testing.T, f Factory) {
	fx := setup(t, f)
	s, ctx := fx.s, fx.ctx
	const n = 40
	var wg sync.WaitGroup
	errs := make(chan error, n)
	for i := range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := s.AppendAudit(ctx, fx.tenantA, []byte{byte(i)}, t0); err != nil {
				errs <- err
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}
	es, _ := s.ListAuditEntries(ctx, fx.tenantA, 0, n)
	if len(es) != n {
		t.Fatalf("got %d entries", len(es))
	}
	for i, e := range es {
		if e.Index != int64(i) {
			t.Fatalf("entry %d has index %d: indexes must be dense", i, e.Index)
		}
	}
}
