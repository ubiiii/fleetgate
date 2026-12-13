package pgstore

import (
	"context"
	"errors"
	"os"
	"testing"
	"time"

	"github.com/ubiiii/fleetgate/internal/store"
	"github.com/ubiiii/fleetgate/internal/store/storetest"
)

// These tests need a real Postgres. They are skipped unless
// FLEETGATE_TEST_PG_DSN is set (CI runs them against a postgres service
// container). The database is truncated before every subtest.
func TestConformance(t *testing.T) {
	dsn := os.Getenv("FLEETGATE_TEST_PG_DSN")
	if dsn == "" {
		t.Skip("FLEETGATE_TEST_PG_DSN not set; skipping Postgres store tests")
	}
	storetest.Run(t, func(t *testing.T) store.Store {
		ctx := context.Background()
		s, err := Open(ctx, dsn)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := s.pool.Exec(ctx, `TRUNCATE tenants, enrollment_tokens, devices, device_certs, device_configs,
			tuf_metadata, firmware_images, rollouts, rollout_reports, breakglass_grants, audit_entries,
			audit_checkpoints CASCADE`); err != nil {
			t.Fatal(err)
		}
		return s
	})
}

func TestMigrationsIdempotent(t *testing.T) {
	dsn := os.Getenv("FLEETGATE_TEST_PG_DSN")
	if dsn == "" {
		t.Skip("FLEETGATE_TEST_PG_DSN not set")
	}
	for range 2 {
		s, err := Open(context.Background(), dsn)
		if err != nil {
			t.Fatal(err)
		}
		s.Close()
	}
}

func TestAuditEntriesAppendOnlyTrigger(t *testing.T) {
	dsn := os.Getenv("FLEETGATE_TEST_PG_DSN")
	if dsn == "" {
		t.Skip("FLEETGATE_TEST_PG_DSN not set")
	}
	ctx := context.Background()
	s, err := Open(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if err := s.CreateTenant(ctx, store.Tenant{ID: "trigger-test-" + t.Name(), Name: "x", CreatedAt: time.Now()}); err != nil && !errors.Is(err, store.ErrConflict) {
		t.Fatal(err)
	}
	if _, err := s.AppendAudit(ctx, "trigger-test-"+t.Name(), []byte("e"), time.Now()); err != nil {
		t.Fatal(err)
	}
	if _, err := s.pool.Exec(ctx, `UPDATE audit_entries SET data='x' WHERE tenant_id=$1`, "trigger-test-"+t.Name()); err == nil {
		t.Fatal("UPDATE on audit_entries succeeded; want append-only trigger to reject it")
	}
	if _, err := s.pool.Exec(ctx, `DELETE FROM audit_entries WHERE tenant_id=$1`, "trigger-test-"+t.Name()); err == nil {
		t.Fatal("DELETE on audit_entries succeeded; want append-only trigger to reject it")
	}
}
