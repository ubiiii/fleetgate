// Package e2e runs the whole fleetgate story against an in-process fleetd:
// enroll -> rotate -> config -> signed update -> canary rollout halt on bad
// firmware -> break-glass request/approve/expire -> audit verify, plus the
// negative security cases.
package e2e

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/ubiiii/fleetgate/internal/agent"
	"github.com/ubiiii/fleetgate/internal/api"
	"github.com/ubiiii/fleetgate/internal/audit"
	"github.com/ubiiii/fleetgate/internal/authn"
	"github.com/ubiiii/fleetgate/internal/client"
	"github.com/ubiiii/fleetgate/internal/identity"
	"github.com/ubiiii/fleetgate/internal/store"
	"github.com/ubiiii/fleetgate/internal/store/memstore"
	"github.com/ubiiii/fleetgate/internal/testenv"
	"github.com/ubiiii/fleetgate/internal/tuf"
)

// replayStore lets a test act as an attacker who controls what fleetd
// serves for TUF metadata (e.g. a compromised server or storage bucket).
type replayStore struct {
	store.Store
	mu       sync.Mutex
	override map[string][]byte // role -> bytes served as "latest"
}

func (r *replayStore) GetTUFMetadata(ctx context.Context, role string, version int64) ([]byte, error) {
	r.mu.Lock()
	b, ok := r.override[role]
	r.mu.Unlock()
	if ok && version == 0 {
		return b, nil
	}
	return r.Store.GetTUFMetadata(ctx, role, version)
}

func (r *replayStore) set(role string, b []byte) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if b == nil {
		delete(r.override, role)
		return
	}
	r.override[role] = b
}

func must[T any](t *testing.T) func(T, error) T {
	return func(v T, err error) T {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
}

func wantStatus(t *testing.T, err error, status int, what string) {
	t.Helper()
	got := client.StatusOf(err)
	if got == 0 {
		got = agent.StatusOf(err)
	}
	if got != status {
		t.Fatalf("%s: got status %d (err=%v), want %d", what, got, err, status)
	}
}

// publish uploads the repository's current signed metadata.
func publish(t *testing.T, ctx context.Context, op *client.Client, repo *tuf.Repository, rootVersions ...int64) {
	t.Helper()
	for _, v := range rootVersions {
		if err := op.PublishMetadata(ctx, repo.SignedRoots[v]); err != nil {
			t.Fatalf("publish root v%d: %v", v, err)
		}
	}
	for _, b := range [][]byte{repo.SignedTargets, repo.SignedSnapshot, repo.SignedTimestamp} {
		if err := op.PublishMetadata(ctx, b); err != nil {
			t.Fatalf("publish metadata: %v", err)
		}
	}
}

func enroll(t *testing.T, ctx context.Context, env *testenv.Env, admin *client.Client, tenant, name, fw string, root []byte, bad ...string) *agent.Agent {
	t.Helper()
	tok := must[api.EnrollmentToken](t)(admin.CreateEnrollmentToken(ctx, tenant, 10*time.Minute))
	a := env.NewAgent(name, fw, root, bad...)
	if err := a.Enroll(ctx, tok.Token); err != nil {
		t.Fatalf("enroll %s: %v", name, err)
	}
	return a
}

// driveRollout heartbeats every agent (applying any offered update) until
// the rollout leaves the active state or rounds run out.
func driveRollout(t *testing.T, ctx context.Context, admin *client.Client, tenant, rolloutID string, agents []*agent.Agent) api.RolloutView {
	t.Helper()
	for range 10 {
		for _, a := range agents {
			hb, err := a.Heartbeat(ctx)
			if err != nil {
				t.Fatalf("heartbeat: %v", err)
			}
			if hb.Update != nil {
				if err := a.ApplyUpdate(ctx, *hb.Update); err != nil {
					t.Fatalf("apply update on %s: %v", a.DeviceID(), err)
				}
			}
		}
		ro := must[api.RolloutView](t)(admin.GetRollout(ctx, tenant, rolloutID))
		if ro.Status != store.RolloutActive {
			return ro
		}
	}
	t.Fatal("rollout did not finish")
	return api.RolloutView{}
}

func TestEndToEnd(t *testing.T) {
	rs := &replayStore{override: map[string][]byte{}}
	env := testenv.Start(t, testenv.Options{WrapStore: func(m *memstore.Store) store.Store { rs.Store = m; return rs }})
	ctx := context.Background()

	op := env.Client("ops", authn.RoleOperator, "")
	tenantA := must[store.Tenant](t)(op.CreateTenant(ctx, "Acme Retail"))
	tenantB := must[store.Tenant](t)(op.CreateTenant(ctx, "Globex Clinics"))
	adminA := env.Client("alice@acme", authn.RoleTenantAdmin, tenantA.ID)
	viewerA := env.Client("victor@acme", authn.RoleTenantViewer, tenantA.ID)
	adminB := env.Client("bob@globex", authn.RoleTenantAdmin, tenantB.ID)
	support := env.Client("sam@vendor-support", authn.RoleSupport, "")
	support2 := env.Client("sue@vendor-support", authn.RoleSupport, "")

	// Vendor's offline TUF repository: 2-of-3 root keys.
	keys := must[*tuf.KeySet](t)(tuf.GenerateKeySet(3))
	repo := must[*tuf.Repository](t)(tuf.NewRepository(keys, 2, env.Clock.Now()))
	trustedRoot := repo.SignedRoots[1] // baked into the device at the factory

	var agentsA []*agent.Agent
	var agentB *agent.Agent

	t.Run("1 enrollment: per-device identity from one-time tokens", func(t *testing.T) {
		for i := range 30 {
			agentsA = append(agentsA, enroll(t, ctx, env, adminA, tenantA.ID, fmt.Sprintf("cam-%02d", i), "1.0.0", trustedRoot, "2.0.0"))
		}
		agentB = enroll(t, ctx, env, adminB, tenantB.ID, "door-01", "1.0.0", trustedRoot)

		ids := map[string]bool{}
		for _, a := range agentsA {
			if a.TenantID() != tenantA.ID || ids[a.DeviceID()] {
				t.Fatalf("bad identity %s/%s", a.TenantID(), a.DeviceID())
			}
			ids[a.DeviceID()] = true
			cert := a.Certificate()
			if life := cert.NotAfter.Sub(env.Clock.Now()); life != 24*time.Hour {
				t.Fatalf("cert lifetime %s, want 24h", life)
			}
			if _, err := a.Heartbeat(ctx); err != nil {
				t.Fatalf("heartbeat over mTLS: %v", err)
			}
		}
		devs := must[[]store.Device](t)(adminA.ListDevices(ctx, tenantA.ID))
		if len(devs) != 30 {
			t.Fatalf("tenant A has %d devices", len(devs))
		}
	})

	t.Run("1b negative: reused, expired and forged enrollment tokens", func(t *testing.T) {
		tok := must[api.EnrollmentToken](t)(adminA.CreateEnrollmentToken(ctx, tenantA.ID, time.Minute))
		if err := env.NewAgent("first", "1.0.0", nil).Enroll(ctx, tok.Token); err != nil {
			t.Fatal(err)
		}
		wantStatus(t, env.NewAgent("replayer", "1.0.0", nil).Enroll(ctx, tok.Token), 401, "reused token")

		exp := must[api.EnrollmentToken](t)(adminA.CreateEnrollmentToken(ctx, tenantA.ID, time.Minute))
		env.Clock.Advance(61 * time.Second)
		wantStatus(t, env.NewAgent("late", "1.0.0", nil).Enroll(ctx, exp.Token), 401, "expired token")

		forged, _, _ := identity.NewEnrollmentToken()
		wantStatus(t, env.NewAgent("guesser", "1.0.0", nil).Enroll(ctx, forged), 401, "never-issued token")

		// A viewer cannot mint tokens; tenant B's admin cannot mint for A.
		_, err := viewerA.CreateEnrollmentToken(ctx, tenantA.ID, time.Minute)
		wantStatus(t, err, 403, "viewer mints token")
		_, err = adminB.CreateEnrollmentToken(ctx, tenantA.ID, time.Minute)
		wantStatus(t, err, 403, "cross-tenant token mint")
	})

	// An agent that will never rotate, to show expiry is enforced.
	stale := enroll(t, ctx, env, adminA, tenantA.ID, "stale-cam", "1.0.0", nil)

	t.Run("2 certificate rotation at 2/3 lifetime", func(t *testing.T) {
		if agentsA[0].RotationDue() {
			t.Fatal("rotation due immediately after enrollment")
		}
		env.Clock.Advance(17 * time.Hour) // > 2/3 of 24h
		for _, a := range append(slices.Clone(agentsA), agentB) {
			old := a.Certificate().SerialNumber
			rotated, err := a.RotateIfDue(ctx)
			if err != nil || !rotated {
				t.Fatalf("rotate: rotated=%v err=%v", rotated, err)
			}
			if a.Certificate().SerialNumber.Cmp(old) == 0 {
				t.Fatal("serial unchanged after rotation")
			}
			if _, err := a.Heartbeat(ctx); err != nil {
				t.Fatalf("heartbeat with rotated cert: %v", err)
			}
		}
		d := must[api.DeviceDetail](t)(adminA.GetDevice(ctx, tenantA.ID, agentsA[0].DeviceID()))
		if len(d.Certs) != 2 {
			t.Fatalf("device has %d certs recorded, want 2", len(d.Certs))
		}
	})

	t.Run("2b negative: expired certificate rejected", func(t *testing.T) {
		env.Clock.Advance(8 * time.Hour) // stale cert is now 25h old
		stale.Close()                    // force a fresh handshake
		if _, err := stale.Heartbeat(ctx); err == nil {
			t.Fatal("expired certificate accepted")
		}
		if err := stale.Rotate(ctx); err == nil {
			t.Fatal("expired certificate allowed to rotate itself")
		}
	})

	t.Run("2c negative: revoked device rejected on open and new connections", func(t *testing.T) {
		victim := agentsA[len(agentsA)-1]
		agentsA = agentsA[:len(agentsA)-1]
		if _, err := victim.Heartbeat(ctx); err != nil {
			t.Fatal(err)
		}
		if err := adminA.RevokeDevice(ctx, tenantA.ID, victim.DeviceID()); err != nil {
			t.Fatal(err)
		}
		// Reused keep-alive connection: rejected by the per-request check.
		_, err := victim.Heartbeat(ctx)
		wantStatus(t, err, 401, "revoked device on existing connection")
		// New connection: rejected during the TLS handshake.
		victim.Close()
		if _, err := victim.Heartbeat(ctx); err == nil || agent.StatusOf(err) != 0 {
			t.Fatalf("revoked device on new connection: want TLS failure, got %v", err)
		}
		if err := victim.Rotate(ctx); err == nil {
			t.Fatal("revoked device rotated its certificate")
		}
		// Viewers cannot revoke.
		wantStatus(t, viewerA.RevokeDevice(ctx, tenantA.ID, agentsA[0].DeviceID()), 403, "viewer revoke")
	})

	t.Run("3 remote config via long-poll", func(t *testing.T) {
		a := agentsA[0]
		got := make(chan error, 1)
		go func() {
			changed, err := a.PollConfig(ctx, 5*time.Second)
			if err == nil && !changed {
				err = errors.New("long-poll returned without a change")
			}
			got <- err
		}()
		time.Sleep(100 * time.Millisecond) // let the poll start waiting
		desired := json.RawMessage(`{"resolution":"1080p","retention_days":30,"motion_zones":["door"]}`)
		v := must[api.DeviceConfigView](t)(adminA.SetConfig(ctx, tenantA.ID, a.DeviceID(), desired))
		if v.DesiredVersion != 1 {
			t.Fatalf("desired version %d", v.DesiredVersion)
		}
		select {
		case err := <-got:
			if err != nil {
				t.Fatal(err)
			}
		case <-time.After(4 * time.Second):
			t.Fatal("long-poll was not woken by the config change")
		}
		cfg := must[api.DeviceConfigView](t)(adminA.GetConfig(ctx, tenantA.ID, a.DeviceID()))
		if !cfg.InSync || cfg.ReportedVersion != 1 {
			t.Fatalf("shadow not in sync: %+v", cfg)
		}
		hb := must[api.HeartbeatResponse](t)(a.Heartbeat(ctx))
		if hb.ConfigVersion != 1 {
			t.Fatalf("heartbeat config version %d", hb.ConfigVersion)
		}
		_, err := viewerA.SetConfig(ctx, tenantA.ID, a.DeviceID(), desired)
		wantStatus(t, err, 403, "viewer writes config")
	})

	t.Run("3b negative: tenant isolation including ID guessing", func(t *testing.T) {
		devA := agentsA[0].DeviceID()
		devB := agentB.DeviceID()
		// Tenant B's admin naming tenant A in the URL: denied by authz.
		_, err := adminB.GetDevice(ctx, tenantA.ID, devA)
		wantStatus(t, err, 403, "B reads A's device")
		_, err = adminB.ListDevices(ctx, tenantA.ID)
		wantStatus(t, err, 403, "B lists A's devices")
		_, err = adminB.GetConfig(ctx, tenantA.ID, devA)
		wantStatus(t, err, 403, "B reads A's config")
		_, err = adminB.AuditCheckpoint(ctx, tenantA.ID)
		wantStatus(t, err, 403, "B reads A's audit")
		// Tenant B's admin with B's tenant ID but A's (guessed) device ID:
		// the tenant-scoped lookup finds nothing.
		_, err = adminB.GetDevice(ctx, tenantB.ID, devA)
		wantStatus(t, err, 404, "B guesses A's device ID")
		_, err = adminB.SetConfig(ctx, tenantB.ID, devA, json.RawMessage(`{"x":1}`))
		wantStatus(t, err, 404, "B writes config to A's device ID")
		wantStatus(t, adminB.RevokeDevice(ctx, tenantB.ID, devA), 404, "B revokes A's device ID")
		// And the reverse.
		_, err = adminA.GetDevice(ctx, tenantA.ID, devB)
		wantStatus(t, err, 404, "A guesses B's device ID")
		// Operator role has no tenant data access at all.
		_, err = op.GetDevice(ctx, tenantA.ID, devA)
		wantStatus(t, err, 403, "operator reads device")
		// No token / garbage token.
		_, err = client.New(env.AdminURL, "").GetDevice(ctx, tenantA.ID, devA)
		wantStatus(t, err, 401, "anonymous")
		_, err = client.New(env.AdminURL, "fgt1.e30.AAAA").GetDevice(ctx, tenantA.ID, devA)
		wantStatus(t, err, 401, "forged token")
	})

	t.Run("4 signed update rolls out in stages", func(t *testing.T) {
		good := []byte("cam firmware 1.1.0 build 7731")
		if err := op.UploadFirmware(ctx, "cam-1.1.0.bin", good); err != nil {
			t.Fatal(err)
		}
		if err := repo.AddTarget("cam-1.1.0.bin", good, "1.1.0", env.Clock.Now()); err != nil {
			t.Fatal(err)
		}
		publish(t, ctx, op, repo, 1)

		// Only tenant admins start rollouts.
		_, err := viewerA.CreateRollout(ctx, tenantA.ID, api.CreateRolloutRequest{TargetName: "cam-1.1.0.bin"})
		wantStatus(t, err, 403, "viewer creates rollout")

		// Rollout stages count online devices; bring the fleet online.
		for _, a := range agentsA {
			must[api.HeartbeatResponse](t)(a.Heartbeat(ctx))
		}
		ro := must[api.RolloutView](t)(adminA.CreateRollout(ctx, tenantA.ID, api.CreateRolloutRequest{
			TargetName: "cam-1.1.0.bin", Stages: []int{10, 50, 100}, FailureThreshold: 0.2, MinReports: 2}))
		final := driveRollout(t, ctx, adminA, tenantA.ID, ro.ID, agentsA)
		if final.Status != store.RolloutCompleted {
			t.Fatalf("rollout %s: %s", final.Status, final.StatusReason)
		}
		for _, a := range agentsA {
			if a.FirmwareVersion() != "1.1.0" {
				t.Fatalf("%s runs %s", a.DeviceID(), a.FirmwareVersion())
			}
		}
		// Tenant B was not part of tenant A's rollout.
		if hb := must[api.HeartbeatResponse](t)(agentB.Heartbeat(ctx)); hb.Update != nil {
			t.Fatal("tenant B device offered tenant A's rollout")
		}
	})

	t.Run("5 canary halts on bad firmware", func(t *testing.T) {
		bad := []byte("cam firmware 2.0.0 build 8001 (boot loops on this hardware)")
		if err := op.UploadFirmware(ctx, "cam-2.0.0.bin", bad); err != nil {
			t.Fatal(err)
		}
		if err := repo.AddTarget("cam-2.0.0.bin", bad, "2.0.0", env.Clock.Now()); err != nil {
			t.Fatal(err)
		}
		publish(t, ctx, op, repo)

		ro := must[api.RolloutView](t)(adminA.CreateRollout(ctx, tenantA.ID, api.CreateRolloutRequest{
			TargetName: "cam-2.0.0.bin", Stages: []int{10, 50, 100}, FailureThreshold: 0.2, MinReports: 1}))
		final := driveRollout(t, ctx, adminA, tenantA.ID, ro.ID, agentsA)
		if final.Status != store.RolloutHalted {
			t.Fatalf("rollout status %s, want halted", final.Status)
		}
		if final.Failed == 0 || final.CurrentStage == len(final.Stages)-1 {
			t.Fatalf("halt details: %+v", final)
		}
		// Every device is still on 1.1.0: canaries rolled back, the rest
		// were never offered 2.0.0.
		for _, a := range agentsA {
			if a.FirmwareVersion() != "1.1.0" {
				t.Fatalf("%s runs %s after halt", a.DeviceID(), a.FirmwareVersion())
			}
		}
		if final.Failed >= len(agentsA) {
			t.Fatalf("bad firmware reached all %d devices before halting", final.Failed)
		}
		t.Logf("halted at stage %d (%d%%): %s", final.CurrentStage, final.StagePercent, final.StatusReason)
		// Halted rollouts stop offering the update.
		for _, a := range agentsA {
			if hb := must[api.HeartbeatResponse](t)(a.Heartbeat(ctx)); hb.Update != nil {
				t.Fatal("update still offered after halt")
			}
		}
	})

	t.Run("5b negative: tampered firmware, rollback, freeze, downgrade", func(t *testing.T) {
		probe := enroll(t, ctx, env, adminA, tenantA.ID, "probe-cam", "1.0.0", trustedRoot)

		// Tampered image: the store now serves different bytes for a
		// signed target. Hash check fails; nothing is installed.
		if err := env.Mem.PutFirmwareImage(ctx, store.FirmwareImage{Name: "cam-1.1.0.bin", Data: []byte("cam firmware 1.1.0 build 7731 + implant")}); err != nil {
			t.Fatal(err)
		}
		err := probe.ApplyUpdate(ctx, api.UpdateOffer{RolloutID: "x", TargetName: "cam-1.1.0.bin"})
		if !errors.Is(err, tuf.ErrHashMismatch) || probe.FirmwareVersion() != "1.0.0" {
			t.Fatalf("tampered firmware: err=%v fw=%s", err, probe.FirmwareVersion())
		}
		_ = env.Mem.PutFirmwareImage(ctx, store.FirmwareImage{Name: "cam-1.1.0.bin", Data: []byte("cam firmware 1.1.0 build 7731")})

		// Unsigned target: an image fleetd has, but signed metadata lacks.
		_ = op.UploadFirmware(ctx, "cam-evil.bin", []byte("evil"))
		err = probe.ApplyUpdate(ctx, api.UpdateOffer{RolloutID: "x", TargetName: "cam-evil.bin"})
		if !errors.Is(err, tuf.ErrUnknownTarget) {
			t.Fatalf("unsigned target: %v", err)
		}

		// Rollback: after the device has seen the latest metadata, the
		// server replays an older, validly signed timestamp.
		old := repo.SignedTimestamp
		if err := repo.RefreshTimestamp(env.Clock.Now()); err != nil {
			t.Fatal(err)
		}
		if err := op.PublishMetadata(ctx, repo.SignedTimestamp); err != nil {
			t.Fatal(err)
		}
		if err := probe.TUF().Update(ctx); err != nil {
			t.Fatal(err)
		}
		rs.set(tuf.RoleTimestamp, old)
		err = probe.ApplyUpdate(ctx, api.UpdateOffer{RolloutID: "x", TargetName: "cam-1.1.0.bin"})
		if !errors.Is(err, tuf.ErrRollback) {
			t.Fatalf("replayed timestamp: %v", err)
		}
		rs.set(tuf.RoleTimestamp, nil)

		// The server refuses to publish non-increasing versions too.
		wantStatus(t, op.PublishMetadata(ctx, old), 409, "publish older timestamp")
		// Only the operator publishes firmware metadata.
		wantStatus(t, adminA.PublishMetadata(ctx, repo.SignedTimestamp), 403, "tenant admin publishes metadata")

		// Downgrade: signed metadata is fine, but the target is older than
		// what the device runs.
		newer := enroll(t, ctx, env, adminA, tenantA.ID, "new-cam", "1.5.0", trustedRoot)
		err = newer.ApplyUpdate(ctx, api.UpdateOffer{RolloutID: "x", TargetName: "cam-1.1.0.bin"})
		if !errors.Is(err, agent.ErrDowngrade) {
			t.Fatalf("downgrade: %v", err)
		}

		// Freeze: nobody refreshes the 24h timestamp. A fresh device (new
		// 24h cert) sees an expired timestamp and refuses to update.
		env.Clock.Advance(25 * time.Hour)
		frozen := enroll(t, ctx, env, adminA, tenantA.ID, "frozen-cam", "1.0.0", trustedRoot)
		err = frozen.ApplyUpdate(ctx, api.UpdateOffer{RolloutID: "x", TargetName: "cam-1.1.0.bin"})
		if !errors.Is(err, tuf.ErrExpired) {
			t.Fatalf("expired timestamp: %v", err)
		}
		// Re-signing the timestamp recovers.
		_ = repo.RefreshTimestamp(env.Clock.Now())
		_ = op.PublishMetadata(ctx, repo.SignedTimestamp)
		if err := frozen.ApplyUpdate(ctx, api.UpdateOffer{RolloutID: "x", TargetName: "cam-1.1.0.bin"}); err != nil && agent.StatusOf(err) != 404 {
			// The report fails (rollout "x" does not exist) but the
			// verified install itself succeeded.
			t.Fatalf("after refresh: %v", err)
		}
		if frozen.FirmwareVersion() != "1.1.0" {
			t.Fatalf("frozen-cam runs %s after refreshed timestamp", frozen.FirmwareVersion())
		}

		// The earlier fleet's certificates expired during the 25h jump;
		// re-enroll a working set for the remaining steps.
		agentsA = nil
		for i := range 3 {
			agentsA = append(agentsA, enroll(t, ctx, env, adminA, tenantA.ID, fmt.Sprintf("cam-new-%d", i), "1.1.0", trustedRoot))
		}
	})

	t.Run("6 break-glass: request, approve, use, expire", func(t *testing.T) {
		target := agentsA[0].DeviceID()
		other := agentsA[1].DeviceID()

		// Default deny: support has no standing access.
		_, err := support.GetDevice(ctx, tenantA.ID, target)
		wantStatus(t, err, 403, "support without grant")

		_, err = support.RequestBreakGlass(ctx, tenantA.ID, api.BreakGlassRequest{DeviceIDs: []string{target}, Reason: "ticket 4411: camera offline", DurationSeconds: 7200})
		wantStatus(t, err, 400, "grant longer than 1h")
		_, err = support.RequestBreakGlass(ctx, tenantA.ID, api.BreakGlassRequest{DeviceIDs: []string{target}, Reason: "pls", DurationSeconds: 600})
		wantStatus(t, err, 400, "reason too short")

		g := must[api.GrantView](t)(support.RequestBreakGlass(ctx, tenantA.ID, api.BreakGlassRequest{
			DeviceIDs: []string{target}, Reason: "ticket 4411: camera offline since firmware update", DurationSeconds: 1800}))
		if g.State != "pending" {
			t.Fatalf("state %s", g.State)
		}
		_, err = support.GetDevice(ctx, tenantA.ID, target)
		wantStatus(t, err, 403, "support with pending grant")

		// Support cannot approve its own request; another tenant cannot
		// approve; a viewer cannot approve.
		_, err = support.DecideBreakGlass(ctx, tenantA.ID, g.ID, "approve")
		wantStatus(t, err, 403, "support self-approves")
		_, err = adminB.DecideBreakGlass(ctx, tenantA.ID, g.ID, "approve")
		wantStatus(t, err, 403, "other tenant approves")
		_, err = adminB.DecideBreakGlass(ctx, tenantB.ID, g.ID, "approve")
		wantStatus(t, err, 404, "other tenant approves via own tenant path")
		_, err = viewerA.DecideBreakGlass(ctx, tenantA.ID, g.ID, "approve")
		wantStatus(t, err, 403, "viewer approves")

		// The customer approves. The 30-minute clock starts now.
		g = must[api.GrantView](t)(adminA.DecideBreakGlass(ctx, tenantA.ID, g.ID, "approve"))
		if g.State != "active" {
			t.Fatalf("state %s", g.State)
		}
		if got := must[api.GrantView](t)(support.GetBreakGlass(ctx, tenantA.ID, g.ID)); got.State != "active" {
			t.Fatalf("support sees state %s", got.State)
		}

		// Scoped access works...
		d := must[api.DeviceDetail](t)(support.GetDevice(ctx, tenantA.ID, target))
		if d.Device.ID != target {
			t.Fatal("wrong device")
		}
		must[api.DeviceConfigView](t)(support.GetConfig(ctx, tenantA.ID, target))
		// ...and nothing else.
		_, err = support.GetDevice(ctx, tenantA.ID, other)
		wantStatus(t, err, 403, "device outside grant scope")
		_, err = support.ListDevices(ctx, tenantA.ID)
		wantStatus(t, err, 403, "support lists devices")
		_, err = support.SetConfig(ctx, tenantA.ID, target, json.RawMessage(`{"debug":true}`))
		wantStatus(t, err, 403, "support writes config")
		wantStatus(t, support.RevokeDevice(ctx, tenantA.ID, target), 403, "support revokes")
		_, err = support.AuditCheckpoint(ctx, tenantA.ID)
		wantStatus(t, err, 403, "support reads audit log")
		_, err = support2.GetDevice(ctx, tenantA.ID, target)
		wantStatus(t, err, 403, "colleague uses grant")
		_, err = support.GetDevice(ctx, tenantB.ID, agentB.DeviceID())
		wantStatus(t, err, 403, "grant used in another tenant")

		// Expiry.
		env.Clock.Advance(30*time.Minute + time.Second)
		_, err = support.GetDevice(ctx, tenantA.ID, target)
		wantStatus(t, err, 403, "support after grant expiry")
		if got := must[api.GrantView](t)(adminA.GetBreakGlass(ctx, tenantA.ID, g.ID)); got.State != "expired" {
			t.Fatalf("state after expiry %s", got.State)
		}

		// Early revocation.
		g2 := must[api.GrantView](t)(support.RequestBreakGlass(ctx, tenantA.ID, api.BreakGlassRequest{
			DeviceIDs: []string{target}, Reason: "ticket 4412: follow-up check", DurationSeconds: 600}))
		must[api.GrantView](t)(adminA.DecideBreakGlass(ctx, tenantA.ID, g2.ID, "approve"))
		must[api.DeviceDetail](t)(support.GetDevice(ctx, tenantA.ID, target))
		must[api.GrantView](t)(adminA.DecideBreakGlass(ctx, tenantA.ID, g2.ID, "revoke"))
		_, err = support.GetDevice(ctx, tenantA.ID, target)
		wantStatus(t, err, 403, "support after revocation")
	})

	t.Run("7 audit log verifies and records every support access", func(t *testing.T) {
		// A customer would pin this key out of band; here we fetch it once.
		pub := must[ed25519.PublicKey](t)(adminA.AuditPublicKey(ctx))
		v1, err := viewerA.VerifyAudit(ctx, tenantA.ID, pub, nil)
		if err != nil {
			t.Fatal(err)
		}
		actions := map[string]int{}
		supportAccess := 0
		for _, e := range v1.Entries {
			actions[e.Action]++
			if e.Action == "support.access" {
				supportAccess++
				if e.GrantID == "" || e.Actor != "sam@vendor-support" {
					t.Fatalf("support access entry without grant/actor: %+v", e)
				}
			}
			if e.TenantID != tenantA.ID {
				t.Fatalf("tenant B entry in tenant A's log: %+v", e)
			}
		}
		for _, want := range []string{"tenant.created", "enrollment_token.created", "device.enrolled", "device.cert_rotated",
			"device.revoked", "config.updated", "rollout.created", "rollout.advance", "rollout.complete", "rollout.halt",
			"breakglass.requested", "breakglass.approved", "breakglass.revoked", "support.access"} {
			if actions[want] == 0 {
				t.Errorf("audit log has no %q entry", want)
			}
		}
		// 2 reads (device + config) on grant 1, 1 read on grant 2.
		if supportAccess != 3 {
			t.Fatalf("support.access entries = %d, want 3", supportAccess)
		}

		// More activity, then verify the log is an append-only extension of
		// the checkpoint the customer saved.
		_, _ = adminA.SetConfig(ctx, tenantA.ID, agentsA[0].DeviceID(), json.RawMessage(`{"resolution":"4k"}`))
		v2, err := viewerA.VerifyAudit(ctx, tenantA.ID, pub, &v1.Checkpoint)
		if err != nil || !v2.ConsistentWithPrevious || v2.Checkpoint.Size <= v1.Checkpoint.Size {
			t.Fatalf("consistency: %v %+v", err, v2.Checkpoint)
		}

		// Inclusion proof for one entry.
		proof := must[[][]byte](t)(adminA.InclusionProof(ctx, tenantA.ID, 3, v2.Checkpoint.Size))
		entries := must[[]api.AuditEntry](t)(adminA.AuditEntries(ctx, tenantA.ID, 3, 4))
		if err := audit.VerifyInclusion(v2.Checkpoint, pub, 3, entries[0].Data, proof); err != nil {
			t.Fatal(err)
		}

		// Tenant B's log is separate and verifies on its own.
		vb, err := adminB.VerifyAudit(ctx, tenantB.ID, pub, nil)
		if err != nil {
			t.Fatal(err)
		}
		for _, e := range vb.Entries {
			if e.Action == "support.access" || e.TenantID != tenantB.ID {
				t.Fatalf("unexpected entry in tenant B's log: %+v", e)
			}
		}

		// Tampering: someone with database access rewrites who accessed
		// the camera. Verification against the saved checkpoint fails.
		for i, e := range v2.Entries {
			if e.Action == "support.access" {
				e.Actor = "nobody"
				b, _ := e.Encode()
				env.Mem.TamperAuditEntry(tenantA.ID, int64(i), b)
				break
			}
		}
		if _, err := viewerA.VerifyAudit(ctx, tenantA.ID, pub, &v2.Checkpoint); err == nil {
			t.Fatal("tampered audit log verified")
		}
	})
}
