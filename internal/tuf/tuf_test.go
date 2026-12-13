package tuf

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
)

var t0 = time.Date(2026, 5, 1, 0, 0, 0, 0, time.UTC)

// mapFetcher serves files from a map, honoring maxLen like the real HTTP
// fetcher does.
type mapFetcher map[string][]byte

func (m mapFetcher) Fetch(_ context.Context, name string, maxLen int64) ([]byte, error) {
	b, ok := m[name]
	if !ok {
		return nil, fmt.Errorf("%s: %w", name, ErrNotFound)
	}
	if int64(len(b)) > maxLen {
		return nil, fmt.Errorf("%s: response exceeds %d bytes", name, maxLen)
	}
	return b, nil
}

// serve publishes the repository's current metadata into the fetcher.
func serve(r *Repository, f mapFetcher) {
	for v, b := range r.SignedRoots {
		f[fmt.Sprintf("%d.root.json", v)] = b
	}
	f["targets.json"] = r.SignedTargets
	f["snapshot.json"] = r.SignedSnapshot
	f["timestamp.json"] = r.SignedTimestamp
}

type fixture struct {
	repo  *Repository
	files mapFetcher
	now   time.Time
	c     *Client
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	ks, err := GenerateKeySet(3)
	if err != nil {
		t.Fatal(err)
	}
	repo, err := NewRepository(ks, 2, t0)
	if err != nil {
		t.Fatal(err)
	}
	f := &fixture{repo: repo, files: mapFetcher{}, now: t0}
	if err := repo.AddTarget("cam-1.1.0.bin", []byte("firmware 1.1.0"), "1.1.0", t0); err != nil {
		t.Fatal(err)
	}
	serve(repo, f.files)
	f.files["cam-1.1.0.bin"] = []byte("firmware 1.1.0")
	c, err := NewClient(repo.SignedRoots[1], f.files, func() time.Time { return f.now })
	if err != nil {
		t.Fatal(err)
	}
	f.c = c
	return f
}

func TestHappyPath(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	if err := f.c.Update(ctx); err != nil {
		t.Fatal(err)
	}
	img, tf, err := f.c.Download(ctx, "cam-1.1.0.bin")
	if err != nil {
		t.Fatal(err)
	}
	if string(img) != "firmware 1.1.0" || tf.Custom.FirmwareVersion != "1.1.0" {
		t.Fatalf("got %q %+v", img, tf)
	}
	_, ts, snap, tg := f.c.TrustedVersions()
	if ts != 2 || snap != 2 || tg != 2 {
		t.Fatalf("trusted versions ts=%d snap=%d targets=%d", ts, snap, tg)
	}
}

func TestTamperedFirmwareRejected(t *testing.T) {
	tests := []struct {
		name  string
		image []byte
	}{
		{"same length, different bytes", []byte("firmware 6.6.6")},
		{"appended payload", []byte("firmware 1.1.0 + backdoor")},
		{"truncated", []byte("firmware")},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t)
			if err := f.c.Update(context.Background()); err != nil {
				t.Fatal(err)
			}
			f.files["cam-1.1.0.bin"] = tc.image
			if _, _, err := f.c.Download(context.Background(), "cam-1.1.0.bin"); err == nil {
				t.Fatal("tampered image accepted")
			}
		})
	}
}

func TestUnknownTargetRejected(t *testing.T) {
	f := newFixture(t)
	_ = f.c.Update(context.Background())
	f.files["evil.bin"] = []byte("evil")
	if _, _, err := f.c.Download(context.Background(), "evil.bin"); !errors.Is(err, ErrUnknownTarget) {
		t.Fatalf("got %v", err)
	}
}

func TestRollbackRejected(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	old := mapFetcher{}
	serve(f.repo, old) // metadata v2 set: lists only 1.1.0

	if err := f.repo.AddTarget("cam-1.2.0.bin", []byte("firmware 1.2.0"), "1.2.0", t0); err != nil {
		t.Fatal(err)
	}
	serve(f.repo, f.files)
	if err := f.c.Update(ctx); err != nil {
		t.Fatal(err)
	}

	// An attacker (or compromised server) replays the older, validly signed
	// metadata set to keep the device off the newer firmware.
	for _, name := range []string{"timestamp.json", "snapshot.json", "targets.json"} {
		f.files[name] = old[name]
	}
	if err := f.c.Update(ctx); !errors.Is(err, ErrRollback) {
		t.Fatalf("replayed old timestamp: got %v, want ErrRollback", err)
	}

	// Newer timestamp but pointing at an older snapshot: also rollback.
	f.repo.Snapshot.Version -= 2
	f.repo.Snapshot.Meta["targets.json"] = MetaFile{Version: f.repo.Targets.Version - 1}
	f.repo.SignedSnapshot, _ = Sign(f.repo.Snapshot, f.repo.Keys.Snapshot)
	_ = f.repo.RefreshTimestamp(t0)
	serve(f.repo, f.files)
	if err := f.c.Update(ctx); !errors.Is(err, ErrRollback) {
		t.Fatalf("old snapshot behind new timestamp: got %v, want ErrRollback", err)
	}
	// Trusted state was not modified by the failed updates.
	_, _, _, tg := f.c.TrustedVersions()
	if tg != 3 {
		t.Fatalf("trusted targets version = %d, want 3", tg)
	}
}

func TestFreezeAttackExpiredTimestamp(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	if err := f.c.Update(ctx); err != nil {
		t.Fatal(err)
	}
	// The server stops refreshing the timestamp (or an attacker keeps
	// replaying it). Once it expires the device refuses to proceed.
	f.now = t0.Add(TimestampExpiry)
	if err := f.c.Update(ctx); !errors.Is(err, ErrExpired) {
		t.Fatalf("got %v, want ErrExpired", err)
	}
	// A fresh timestamp fixes it.
	_ = f.repo.RefreshTimestamp(f.now)
	serve(f.repo, f.files)
	if err := f.c.Update(ctx); err != nil {
		t.Fatal(err)
	}
	// Snapshot expires after 7 days even if timestamp is fresh.
	f.now = t0.Add(SnapshotExpiry + time.Hour)
	_ = f.repo.RefreshTimestamp(f.now)
	serve(f.repo, f.files)
	if err := f.c.Update(ctx); !errors.Is(err, ErrExpired) || !strings.Contains(err.Error(), "snapshot") {
		t.Fatalf("got %v, want snapshot ErrExpired", err)
	}
}

func TestForgedSignaturesRejected(t *testing.T) {
	attacker, err := GenerateKeySet(3)
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name string
		do   func(f *fixture)
	}{
		{"targets signed by attacker key", func(f *fixture) {
			f.repo.Targets.Targets["evil.bin"] = TargetFile{Length: 4, Hashes: map[string]string{"sha256": SHA256Hex([]byte("evil"))}}
			f.files["targets.json"], _ = Sign(f.repo.Targets, attacker.Targets)
		}},
		{"timestamp signed by targets key (wrong role key)", func(f *fixture) {
			f.files["timestamp.json"], _ = Sign(f.repo.Timestamp, f.repo.Keys.Targets)
		}},
		{"unsigned timestamp", func(f *fixture) {
			f.files["timestamp.json"], _ = Sign(f.repo.Timestamp)
		}},
		{"signature over different body", func(f *fixture) {
			var env Envelope
			_ = json.Unmarshal(f.repo.SignedTargets, &env)
			env.Signed = []byte(strings.Replace(string(env.Signed), `"firmware_version":"1.1.0"`, `"firmware_version":"9.9.9"`, 1))
			f.files["targets.json"], _ = json.Marshal(env)
		}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t)
			tc.do(f)
			if err := f.c.Update(context.Background()); !errors.Is(err, ErrThreshold) {
				t.Fatalf("got %v, want ErrThreshold", err)
			}
		})
	}
}

func TestWrongRoleTypeRejected(t *testing.T) {
	f := newFixture(t)
	f.files["targets.json"] = f.repo.SignedSnapshot
	if err := f.c.Update(context.Background()); !errors.Is(err, ErrWrongType) {
		t.Fatalf("got %v, want ErrWrongType", err)
	}
}

func TestMixAndMatchRejected(t *testing.T) {
	f := newFixture(t)
	// targets.json v3 exists, but the signed snapshot still pins v2.
	f.repo.Targets.Version++
	f.files["targets.json"], _ = Sign(f.repo.Targets, f.repo.Keys.Targets)
	if err := f.c.Update(context.Background()); !errors.Is(err, ErrVersionPinned) {
		t.Fatalf("got %v, want ErrVersionPinned", err)
	}
}

func TestSnapshotHashPinnedByTimestamp(t *testing.T) {
	f := newFixture(t)
	// Re-sign a different snapshot with the real snapshot key but leave the
	// timestamp pointing at the original bytes.
	f.repo.Snapshot.Expires = f.repo.Snapshot.Expires.Add(time.Hour)
	f.files["snapshot.json"], _ = Sign(f.repo.Snapshot, f.repo.Keys.Snapshot)
	if err := f.c.Update(context.Background()); !errors.Is(err, ErrHashMismatch) && !strings.Contains(fmt.Sprint(err), "exceeds") {
		t.Fatalf("got %v, want hash/length mismatch", err)
	}
}

func TestDuplicateSignaturesDoNotMeetThreshold(t *testing.T) {
	f := newFixture(t)
	newKeys, _ := GenerateKeySet(3)
	// Root v2 signed by one old root key, with the signature repeated: a
	// threshold of 2 must not be satisfied by counting it twice.
	next := buildRoot(newKeys, 2, 2, t0)
	b, _ := Sign(next, f.repo.Keys.Root[0], newKeys.Root[0], newKeys.Root[1])
	var env Envelope
	_ = json.Unmarshal(b, &env)
	env.Signatures = append(env.Signatures, env.Signatures[0])
	f.files["2.root.json"], _ = json.Marshal(env)
	if err := f.c.Update(context.Background()); !errors.Is(err, ErrThreshold) {
		t.Fatalf("got %v, want ErrThreshold", err)
	}
	if f.c.RootVersion() != 1 {
		t.Fatal("untrusted root was adopted")
	}
}

func TestRootRotation(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	if err := f.c.Update(ctx); err != nil {
		t.Fatal(err)
	}
	oldTargetsKey := f.repo.Keys.Targets
	newKeys, _ := GenerateKeySet(3)
	if err := f.repo.RotateKeys(newKeys, 2, t0); err != nil {
		t.Fatal(err)
	}
	if err := f.repo.AddTarget("cam-2.0.0.bin", []byte("firmware 2.0.0"), "2.0.0", t0); err != nil {
		t.Fatal(err)
	}
	serve(f.repo, f.files)
	f.files["cam-2.0.0.bin"] = []byte("firmware 2.0.0")
	if err := f.c.Update(ctx); err != nil {
		t.Fatalf("rotation not followed: %v", err)
	}
	if f.c.RootVersion() != 2 {
		t.Fatalf("root version %d", f.c.RootVersion())
	}
	if _, _, err := f.c.Download(ctx, "cam-2.0.0.bin"); err != nil {
		t.Fatal(err)
	}
	// The old (rotated-out) targets key can no longer sign targets.
	f.files["targets.json"], _ = Sign(f.repo.Targets, oldTargetsKey)
	if err := f.c.Update(ctx); !errors.Is(err, ErrThreshold) {
		t.Fatalf("metadata signed by rotated-out key: got %v, want ErrThreshold", err)
	}
}

func TestRootRotationNeedsOldThreshold(t *testing.T) {
	f := newFixture(t)
	newKeys, _ := GenerateKeySet(3)
	next := buildRoot(newKeys, 2, 2, t0)
	// Only one old root key (threshold is 2): an attacker who stole a single
	// root key cannot take over the repository.
	f.files["2.root.json"], _ = Sign(next, f.repo.Keys.Root[0], newKeys.Root[0], newKeys.Root[1])
	if err := f.c.Update(context.Background()); !errors.Is(err, ErrThreshold) {
		t.Fatalf("got %v, want ErrThreshold", err)
	}
}

func TestRepositorySaveLoad(t *testing.T) {
	f := newFixture(t)
	dir := t.TempDir()
	if err := f.repo.Save(dir); err != nil {
		t.Fatal(err)
	}
	r2, err := LoadRepository(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := r2.AddTarget("cam-1.2.0.bin", []byte("x"), "1.2.0", t0); err != nil {
		t.Fatal(err)
	}
	if r2.Targets.Version != f.repo.Targets.Version+1 || len(r2.Targets.Targets) != 2 {
		t.Fatalf("loaded repo state wrong: v%d %d targets", r2.Targets.Version, len(r2.Targets.Targets))
	}
	serve(r2, f.files)
	if err := f.c.Update(context.Background()); err != nil {
		t.Fatal(err)
	}
}
