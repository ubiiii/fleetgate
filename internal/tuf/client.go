package tuf

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"time"
)

// Size limits for downloaded metadata. Without a limit an attacker could
// serve an endless response (endless-data attack).
const (
	MaxRootSize      = 256 << 10
	MaxTimestampSize = 16 << 10
	MaxSnapshotSize  = 64 << 10
	MaxTargetsSize   = 1 << 20
	// maxRootRotations bounds the root chain walk per update.
	maxRootRotations = 32
)

// Fetcher downloads a metadata file or target by name. It must return an
// error wrapping ErrNotFound when the file does not exist, and must not
// return more than maxLen bytes.
//
// Names: "<N>.root.json", "timestamp.json", "snapshot.json", "targets.json"
// and target names.
type Fetcher interface {
	Fetch(ctx context.Context, name string, maxLen int64) ([]byte, error)
}

// Client is the device-side verifier. It holds the trusted state (the
// latest verified metadata of each role) across updates; a real device
// persists this state to flash so rollback protection survives reboots.
type Client struct {
	fetch Fetcher
	now   func() time.Time

	root      *Root
	timestamp *Timestamp
	snapshot  *Snapshot
	targets   *Targets
}

// NewClient creates a client from the initial trusted root, which is
// shipped with the device (e.g. baked into the factory image). The root
// must be signed by its own root keys.
func NewClient(trustedRoot []byte, fetch Fetcher, now func() time.Time) (*Client, error) {
	var root Root
	env, err := parseEnvelope(trustedRoot, RoleRoot, &root)
	if err != nil {
		return nil, err
	}
	if err := verifySignatures(env, &root, RoleRoot); err != nil {
		return nil, err
	}
	return &Client{fetch: fetch, now: now, root: &root}, nil
}

// RootVersion returns the version of the currently trusted root.
func (c *Client) RootVersion() int64 { return c.root.Version }

// TrustedVersions returns the versions of the trusted metadata (0 if none).
func (c *Client) TrustedVersions() (root, timestamp, snapshot, targets int64) {
	root = c.root.Version
	if c.timestamp != nil {
		timestamp = c.timestamp.Version
	}
	if c.snapshot != nil {
		snapshot = c.snapshot.Version
	}
	if c.targets != nil {
		targets = c.targets.Version
	}
	return
}

// Update runs the full verification workflow: root chain, timestamp,
// snapshot, targets. On any error the previously trusted state is kept.
func (c *Client) Update(ctx context.Context) error {
	if err := c.updateRoot(ctx); err != nil {
		return err
	}
	now := c.now()
	// A root that has expired is not trusted for anything (freeze attack on
	// the root itself, or a device that has been offline far too long).
	if !now.Before(c.root.Expires) {
		return fmt.Errorf("%w: root v%d expired at %s", ErrExpired, c.root.Version, c.root.Expires)
	}

	ts, err := c.updateTimestamp(ctx, now)
	if err != nil {
		return err
	}
	snap, err := c.updateSnapshot(ctx, now, ts)
	if err != nil {
		return err
	}
	tg, err := c.updateTargets(ctx, now, snap)
	if err != nil {
		return err
	}
	// Commit only after every step succeeded.
	c.timestamp, c.snapshot, c.targets = ts, snap, tg
	return nil
}

// updateRoot walks root versions N+1, N+2, ... Each new root must be signed
// by a threshold of the *previous* root's root keys (so an attacker cannot
// introduce their own keys) and by a threshold of its *own* root keys (so
// the new key holders accept the role).
func (c *Client) updateRoot(ctx context.Context) error {
	for range maxRootRotations {
		next := c.root.Version + 1
		b, err := c.fetch.Fetch(ctx, strconv.FormatInt(next, 10)+".root.json", MaxRootSize)
		if errors.Is(err, ErrNotFound) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("tuf: fetch root v%d: %w", next, err)
		}
		var newRoot Root
		env, err := parseEnvelope(b, RoleRoot, &newRoot)
		if err != nil {
			return err
		}
		if err := verifySignatures(env, c.root, RoleRoot); err != nil {
			return fmt.Errorf("root v%d not signed by trusted root v%d: %w", next, c.root.Version, err)
		}
		if err := verifySignatures(env, &newRoot, RoleRoot); err != nil {
			return fmt.Errorf("root v%d not self-signed: %w", next, err)
		}
		if newRoot.Version != next {
			return fmt.Errorf("%w: asked for root v%d, got v%d", ErrVersionPinned, next, newRoot.Version)
		}
		// If timestamp or snapshot keys rotated, forget the old trusted
		// metadata for those roles: it was signed by keys no longer trusted.
		// (Fast-forward attack recovery, TUF spec 5.3.11.)
		if !sameKeys(c.root, &newRoot, RoleTimestamp) {
			c.timestamp = nil
		}
		if !sameKeys(c.root, &newRoot, RoleSnapshot) {
			c.snapshot = nil
		}
		c.root = &newRoot
	}
	return fmt.Errorf("tuf: more than %d root rotations in one update", maxRootRotations)
}

func sameKeys(a, b *Root, role string) bool {
	ka, kb := a.Roles[role], b.Roles[role]
	if ka.Threshold != kb.Threshold || len(ka.KeyIDs) != len(kb.KeyIDs) {
		return false
	}
	for i := range ka.KeyIDs {
		if ka.KeyIDs[i] != kb.KeyIDs[i] {
			return false
		}
	}
	return true
}

func (c *Client) updateTimestamp(ctx context.Context, now time.Time) (*Timestamp, error) {
	b, err := c.fetch.Fetch(ctx, "timestamp.json", MaxTimestampSize)
	if err != nil {
		return nil, fmt.Errorf("tuf: fetch timestamp: %w", err)
	}
	var ts Timestamp
	env, err := parseEnvelope(b, RoleTimestamp, &ts)
	if err != nil {
		return nil, err
	}
	if err := verifySignatures(env, c.root, RoleTimestamp); err != nil {
		return nil, err
	}
	if c.timestamp != nil {
		if ts.Version < c.timestamp.Version {
			return nil, fmt.Errorf("%w: timestamp v%d < trusted v%d", ErrRollback, ts.Version, c.timestamp.Version)
		}
		if ts.Meta["snapshot.json"].Version < c.timestamp.Meta["snapshot.json"].Version {
			return nil, fmt.Errorf("%w: timestamp pins snapshot v%d < trusted v%d", ErrRollback,
				ts.Meta["snapshot.json"].Version, c.timestamp.Meta["snapshot.json"].Version)
		}
	}
	// Timestamp has the shortest expiry. If the server (or a network
	// attacker) keeps replaying an old-but-validly-signed timestamp, the
	// device notices once it expires: freeze-attack protection.
	if !now.Before(ts.Expires) {
		return nil, fmt.Errorf("%w: timestamp v%d expired at %s", ErrExpired, ts.Version, ts.Expires)
	}
	if _, ok := ts.Meta["snapshot.json"]; !ok {
		return nil, errors.New("tuf: timestamp does not reference snapshot.json")
	}
	return &ts, nil
}

func (c *Client) updateSnapshot(ctx context.Context, now time.Time, ts *Timestamp) (*Snapshot, error) {
	pin := ts.Meta["snapshot.json"]
	maxLen := int64(MaxSnapshotSize)
	if pin.Length > 0 {
		maxLen = pin.Length
	}
	b, err := c.fetch.Fetch(ctx, "snapshot.json", maxLen)
	if err != nil {
		return nil, fmt.Errorf("tuf: fetch snapshot: %w", err)
	}
	// Timestamp pins snapshot by hash and length, checked before parsing.
	if pin.Length > 0 && int64(len(b)) != pin.Length {
		return nil, fmt.Errorf("%w: snapshot length %d, timestamp says %d", ErrHashMismatch, len(b), pin.Length)
	}
	if want := pin.Hashes["sha256"]; want != "" && SHA256Hex(b) != want {
		return nil, fmt.Errorf("%w: snapshot sha256", ErrHashMismatch)
	}
	var snap Snapshot
	env, err := parseEnvelope(b, RoleSnapshot, &snap)
	if err != nil {
		return nil, err
	}
	if err := verifySignatures(env, c.root, RoleSnapshot); err != nil {
		return nil, err
	}
	if snap.Version != pin.Version {
		return nil, fmt.Errorf("%w: snapshot v%d, timestamp pins v%d", ErrVersionPinned, snap.Version, pin.Version)
	}
	if c.snapshot != nil {
		if snap.Version < c.snapshot.Version {
			return nil, fmt.Errorf("%w: snapshot v%d < trusted v%d", ErrRollback, snap.Version, c.snapshot.Version)
		}
		if snap.Meta["targets.json"].Version < c.snapshot.Meta["targets.json"].Version {
			return nil, fmt.Errorf("%w: snapshot pins targets v%d < trusted v%d", ErrRollback,
				snap.Meta["targets.json"].Version, c.snapshot.Meta["targets.json"].Version)
		}
	}
	if !now.Before(snap.Expires) {
		return nil, fmt.Errorf("%w: snapshot v%d expired at %s", ErrExpired, snap.Version, snap.Expires)
	}
	if _, ok := snap.Meta["targets.json"]; !ok {
		return nil, errors.New("tuf: snapshot does not reference targets.json")
	}
	return &snap, nil
}

func (c *Client) updateTargets(ctx context.Context, now time.Time, snap *Snapshot) (*Targets, error) {
	pin := snap.Meta["targets.json"]
	b, err := c.fetch.Fetch(ctx, "targets.json", MaxTargetsSize)
	if err != nil {
		return nil, fmt.Errorf("tuf: fetch targets: %w", err)
	}
	var tg Targets
	env, err := parseEnvelope(b, RoleTargets, &tg)
	if err != nil {
		return nil, err
	}
	if err := verifySignatures(env, c.root, RoleTargets); err != nil {
		return nil, err
	}
	if tg.Version != pin.Version {
		return nil, fmt.Errorf("%w: targets v%d, snapshot pins v%d", ErrVersionPinned, tg.Version, pin.Version)
	}
	if c.targets != nil && tg.Version < c.targets.Version {
		return nil, fmt.Errorf("%w: targets v%d < trusted v%d", ErrRollback, tg.Version, c.targets.Version)
	}
	if !now.Before(tg.Expires) {
		return nil, fmt.Errorf("%w: targets v%d expired at %s", ErrExpired, tg.Version, tg.Expires)
	}
	return &tg, nil
}

// Target returns the trusted description of a target. Update must have
// succeeded first.
func (c *Client) Target(name string) (TargetFile, error) {
	if c.targets == nil {
		return TargetFile{}, errors.New("tuf: no trusted targets metadata; call Update first")
	}
	t, ok := c.targets.Targets[name]
	if !ok {
		return TargetFile{}, fmt.Errorf("%w: %q", ErrUnknownTarget, name)
	}
	return t, nil
}

// Download fetches a target and verifies its length and SHA-256 against the
// trusted targets metadata. The returned bytes are safe to install.
func (c *Client) Download(ctx context.Context, name string) ([]byte, TargetFile, error) {
	t, err := c.Target(name)
	if err != nil {
		return nil, TargetFile{}, err
	}
	want := t.Hashes["sha256"]
	if want == "" || t.Length <= 0 {
		return nil, TargetFile{}, fmt.Errorf("tuf: target %q has no sha256/length", name)
	}
	// Never read more than the signed length.
	b, err := c.fetch.Fetch(ctx, name, t.Length)
	if err != nil {
		return nil, TargetFile{}, fmt.Errorf("tuf: fetch target %q: %w", name, err)
	}
	if int64(len(b)) != t.Length {
		return nil, TargetFile{}, fmt.Errorf("%w: target %q length %d, signed length %d", ErrHashMismatch, name, len(b), t.Length)
	}
	if SHA256Hex(b) != want {
		return nil, TargetFile{}, fmt.Errorf("%w: target %q sha256", ErrHashMismatch, name)
	}
	return b, t, nil
}
