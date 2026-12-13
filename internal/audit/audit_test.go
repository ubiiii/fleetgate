package audit

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"fmt"
	"testing"
	"time"

	"github.com/ubiiii/fleetgate/internal/store"
	"github.com/ubiiii/fleetgate/internal/store/memstore"
)

func newLog(t *testing.T) (*Log, *memstore.Store, ed25519.PublicKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	st := memstore.New()
	for _, id := range []string{"tenant-a", "tenant-b"} {
		if err := st.CreateTenant(context.Background(), store.Tenant{ID: id}); err != nil {
			t.Fatal(err)
		}
	}
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	return NewLog(st, priv, func() time.Time { return now }), st, pub
}

func appendN(t *testing.T, l *Log, tenant string, n int) {
	t.Helper()
	for i := range n {
		if _, err := l.Append(context.Background(), Entry{TenantID: tenant, Actor: "alice", ActorRole: "tenant_admin", Action: fmt.Sprintf("action.%d", i)}); err != nil {
			t.Fatal(err)
		}
	}
}

func entriesData(t *testing.T, st store.Store, tenant string, n int64) [][]byte {
	t.Helper()
	es, err := st.ListAuditEntries(context.Background(), tenant, 0, n)
	if err != nil {
		t.Fatal(err)
	}
	out := make([][]byte, len(es))
	for i, e := range es {
		out[i] = e.Data
	}
	return out
}

func TestCheckpointRoundTrip(t *testing.T) {
	l, st, pub := newLog(t)
	ctx := context.Background()
	appendN(t, l, "tenant-a", 5)
	cp, err := l.Checkpoint(ctx, "tenant-a")
	if err != nil {
		t.Fatal(err)
	}
	if cp.Size != 5 {
		t.Fatalf("size = %d", cp.Size)
	}
	if _, err := VerifyEntries(cp, pub, entriesData(t, st, "tenant-a", 5)); err != nil {
		t.Fatal(err)
	}
	parsed, err := ParseCheckpointBody(cp.SignedBody())
	if err != nil || parsed.Size != 5 || parsed.TenantID != "tenant-a" {
		t.Fatalf("parse: %+v %v", parsed, err)
	}
}

func TestCheckpointSignatureTampering(t *testing.T) {
	l, _, pub := newLog(t)
	appendN(t, l, "tenant-a", 3)
	cp, _ := l.Checkpoint(context.Background(), "tenant-a")
	otherPub, _, _ := ed25519.GenerateKey(rand.Reader)

	tests := []struct {
		name   string
		mutate func(*Checkpoint)
		pub    ed25519.PublicKey
	}{
		{"size changed", func(c *Checkpoint) { c.Size = 2 }, pub},
		{"root changed", func(c *Checkpoint) { c.RootHash = append([]byte{}, c.RootHash...); c.RootHash[0] ^= 1 }, pub},
		{"tenant changed", func(c *Checkpoint) { c.TenantID = "tenant-b" }, pub},
		{"timestamp changed", func(c *Checkpoint) { c.Timestamp = c.Timestamp.Add(time.Hour) }, pub},
		{"wrong key", func(*Checkpoint) {}, otherPub},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			c := cp
			tc.mutate(&c)
			if err := c.Verify(tc.pub); err == nil {
				t.Fatal("tampered checkpoint verified")
			}
		})
	}
}

// TestTamperedEntryDetected simulates an attacker with database write access
// editing a past entry (e.g. erasing who viewed a camera).
func TestTamperedEntryDetected(t *testing.T) {
	l, st, pub := newLog(t)
	ctx := context.Background()
	appendN(t, l, "tenant-a", 6)
	cp, _ := l.Checkpoint(ctx, "tenant-a")

	st.TamperAuditEntry("tenant-a", 2, []byte(`{"tenant_id":"tenant-a","action":"nothing to see here"}`))
	if _, err := VerifyEntries(cp, pub, entriesData(t, st, "tenant-a", 6)); err == nil {
		t.Fatal("tampered log verified against old checkpoint")
	}
}

// TestRewrittenHistoryDetected: the attacker rewrites an entry *and* signs a
// fresh checkpoint (e.g. stole the signing key or controls the server). A
// customer who saved the earlier checkpoint still detects it via the
// consistency proof.
func TestRewrittenHistoryDetected(t *testing.T) {
	l, st, pub := newLog(t)
	ctx := context.Background()
	appendN(t, l, "tenant-a", 4)
	saved, _ := l.Checkpoint(ctx, "tenant-a")

	appendN(t, l, "tenant-a", 3)
	honest, _ := l.Checkpoint(ctx, "tenant-a")
	proof, err := l.ConsistencyProof(ctx, "tenant-a", saved.Size, honest.Size)
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyConsistency(saved, honest, pub, proof); err != nil {
		t.Fatalf("honest extension rejected: %v", err)
	}

	st.TamperAuditEntry("tenant-a", 1, []byte(`{"tenant_id":"tenant-a","action":"rewritten"}`))
	forged, _ := l.Checkpoint(ctx, "tenant-a") // validly signed, but over rewritten history
	proof, _ = l.ConsistencyProof(ctx, "tenant-a", saved.Size, forged.Size)
	if err := VerifyConsistency(saved, forged, pub, proof); err == nil {
		t.Fatal("rewritten history passed consistency check")
	}
	// The forged checkpoint is self-consistent with the rewritten entries;
	// only the saved checkpoint exposes the rewrite.
	if _, err := VerifyEntries(forged, pub, entriesData(t, st, "tenant-a", forged.Size)); err != nil {
		t.Fatalf("expected forged log to be self-consistent: %v", err)
	}
}

func TestInclusionProof(t *testing.T) {
	l, st, pub := newLog(t)
	ctx := context.Background()
	appendN(t, l, "tenant-a", 9)
	cp, _ := l.Checkpoint(ctx, "tenant-a")
	data := entriesData(t, st, "tenant-a", 9)
	for i := range int64(9) {
		proof, err := l.InclusionProof(ctx, "tenant-a", i, cp.Size)
		if err != nil {
			t.Fatal(err)
		}
		if err := VerifyInclusion(cp, pub, i, data[i], proof); err != nil {
			t.Fatalf("index %d: %v", i, err)
		}
		if err := VerifyInclusion(cp, pub, i, []byte("forged"), proof); err == nil {
			t.Fatalf("forged entry %d verified", i)
		}
	}
	if _, err := l.InclusionProof(ctx, "tenant-a", 0, 100); err == nil {
		t.Fatal("proof for size beyond log accepted")
	}
}

func TestTenantLogsAreSeparate(t *testing.T) {
	l, st, pub := newLog(t)
	ctx := context.Background()
	appendN(t, l, "tenant-a", 3)
	appendN(t, l, "tenant-b", 2)
	cpA, _ := l.Checkpoint(ctx, "tenant-a")
	cpB, _ := l.Checkpoint(ctx, "tenant-b")
	if cpA.Size != 3 || cpB.Size != 2 {
		t.Fatalf("sizes %d %d", cpA.Size, cpB.Size)
	}
	// Tenant B's entries cannot be passed off as tenant A's log.
	if _, err := VerifyEntries(cpA, pub, entriesData(t, st, "tenant-b", 2)); err == nil {
		t.Fatal("tenant B entries verified against tenant A checkpoint")
	}
	if err := VerifyConsistency(cpB, cpA, pub, nil); err == nil {
		t.Fatal("cross-tenant consistency accepted")
	}
}

func TestAppendRequiresTenant(t *testing.T) {
	l, _, _ := newLog(t)
	if _, err := l.Append(context.Background(), Entry{Action: "x"}); err == nil {
		t.Fatal("entry without tenant accepted")
	}
}
