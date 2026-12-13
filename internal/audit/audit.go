// Package audit implements fleetgate's tamper-evident, per-tenant audit log.
//
// Each tenant has its own append-only log. Entries are JSON documents; the
// log is a Merkle tree over their leaf hashes (RFC 6962 hashing, see package
// merkle). The server periodically signs a checkpoint (tree size + root hash
// + timestamp) with an Ed25519 key.
//
// What this buys a customer: once they have seen and saved a signed
// checkpoint, the operator cannot later rewrite, reorder or delete any entry
// covered by it without the customer detecting it, because no valid
// consistency proof from the old checkpoint to a new one will exist. It does
// not stop an operator from refusing to log something in the first place;
// see docs/design/audit-log.md for the limits.
package audit

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/ubiiii/fleetgate/internal/merkle"
	"github.com/ubiiii/fleetgate/internal/store"
)

// Entry is one audit record.
type Entry struct {
	Time      time.Time         `json:"time"`
	TenantID  string            `json:"tenant_id"`
	Actor     string            `json:"actor"`
	ActorRole string            `json:"actor_role"`
	Action    string            `json:"action"`
	Resource  string            `json:"resource,omitempty"`
	GrantID   string            `json:"grant_id,omitempty"`
	Details   map[string]string `json:"details,omitempty"`
}

// Encode returns the exact bytes stored and hashed for the entry. Go's
// encoding/json writes struct fields in declaration order and sorts map
// keys, so encoding is deterministic.
func (e Entry) Encode() ([]byte, error) { return json.Marshal(e) }

// --- checkpoints ---

// checkpointHeader provides domain separation: a checkpoint signature cannot
// be confused with a signature over any other fleetgate message.
const checkpointHeader = "fleetgate audit checkpoint v1"

// Checkpoint is a signed tree head.
type Checkpoint struct {
	TenantID  string    `json:"tenant_id"`
	Size      int64     `json:"size"`
	RootHash  []byte    `json:"root_hash"`
	Timestamp time.Time `json:"timestamp"`
	Signature []byte    `json:"signature"`
}

// SignedBody is the byte string covered by the signature. It is a small
// line-oriented text format so a human can read it and so there is exactly
// one encoding.
func (c Checkpoint) SignedBody() []byte {
	return fmt.Appendf(nil, "%s\n%s\n%d\n%s\n%d\n",
		checkpointHeader, c.TenantID, c.Size,
		base64.StdEncoding.EncodeToString(c.RootHash), c.Timestamp.UTC().Unix())
}

// Sign fills in c.Signature.
func (c *Checkpoint) Sign(key ed25519.PrivateKey) {
	c.Signature = ed25519.Sign(key, c.SignedBody())
}

// ErrBadSignature is returned when a checkpoint signature does not verify.
var ErrBadSignature = errors.New("audit: checkpoint signature invalid")

// Verify checks the checkpoint's signature.
func (c Checkpoint) Verify(pub ed25519.PublicKey) error {
	if len(pub) != ed25519.PublicKeySize || !ed25519.Verify(pub, c.SignedBody(), c.Signature) {
		return ErrBadSignature
	}
	if len(c.RootHash) != merkle.HashSize || c.Size < 0 {
		return errors.New("audit: malformed checkpoint")
	}
	return nil
}

// ParseCheckpointBody parses a SignedBody back into fields (used in tests and
// for debugging output).
func ParseCheckpointBody(b []byte) (Checkpoint, error) {
	lines := strings.Split(strings.TrimSuffix(string(b), "\n"), "\n")
	if len(lines) != 5 || lines[0] != checkpointHeader {
		return Checkpoint{}, errors.New("audit: malformed checkpoint body")
	}
	size, err := strconv.ParseInt(lines[2], 10, 64)
	if err != nil {
		return Checkpoint{}, err
	}
	root, err := base64.StdEncoding.DecodeString(lines[3])
	if err != nil {
		return Checkpoint{}, err
	}
	ts, err := strconv.ParseInt(lines[4], 10, 64)
	if err != nil {
		return Checkpoint{}, err
	}
	return Checkpoint{TenantID: lines[1], Size: size, RootHash: root, Timestamp: time.Unix(ts, 0).UTC()}, nil
}

// --- server-side log ---

// Log appends entries and produces checkpoints and proofs for one store.
type Log struct {
	st  store.Store
	key ed25519.PrivateKey
	now func() time.Time
}

// NewLog returns a Log that signs checkpoints with key.
func NewLog(st store.Store, key ed25519.PrivateKey, now func() time.Time) *Log {
	return &Log{st: st, key: key, now: now}
}

// PublicKey returns the checkpoint verification key.
func (l *Log) PublicKey() ed25519.PublicKey { return l.key.Public().(ed25519.PublicKey) }

// Append records an entry in its tenant's log and returns its index.
func (l *Log) Append(ctx context.Context, e Entry) (int64, error) {
	if e.TenantID == "" {
		return 0, errors.New("audit: entry has no tenant")
	}
	if e.Time.IsZero() {
		e.Time = l.now().UTC()
	}
	data, err := e.Encode()
	if err != nil {
		return 0, err
	}
	return l.st.AppendAudit(ctx, e.TenantID, data, e.Time)
}

// leafHashes loads the first `size` leaf hashes of a tenant's log.
//
// This recomputes the tree from stored entries on every call, which is
// O(n) and fine at demo scale. A production log would persist interior
// node hashes (or use a tile-based log) instead.
func (l *Log) leafHashes(ctx context.Context, tenantID string, size int64) ([][]byte, error) {
	entries, err := l.st.ListAuditEntries(ctx, tenantID, 0, size)
	if err != nil {
		return nil, err
	}
	if int64(len(entries)) != size {
		return nil, fmt.Errorf("audit: expected %d entries, store returned %d", size, len(entries))
	}
	hashes := make([][]byte, len(entries))
	for i, e := range entries {
		hashes[i] = merkle.LeafHash(e.Data)
	}
	return hashes, nil
}

// Checkpoint signs and stores a checkpoint over the tenant's current log.
func (l *Log) Checkpoint(ctx context.Context, tenantID string) (Checkpoint, error) {
	size, err := l.st.AuditSize(ctx, tenantID)
	if err != nil {
		return Checkpoint{}, err
	}
	hashes, err := l.leafHashes(ctx, tenantID, size)
	if err != nil {
		return Checkpoint{}, err
	}
	cp := Checkpoint{TenantID: tenantID, Size: size, RootHash: merkle.Root(hashes), Timestamp: l.now().UTC().Truncate(time.Second)}
	cp.Sign(l.key)
	err = l.st.PutCheckpoint(ctx, store.Checkpoint{
		TenantID: cp.TenantID, Size: cp.Size, RootHash: cp.RootHash, Timestamp: cp.Timestamp, Signature: cp.Signature,
	})
	return cp, err
}

// InclusionProof proves entry index is in the tree of the given size.
func (l *Log) InclusionProof(ctx context.Context, tenantID string, index, size int64) ([][]byte, error) {
	if size <= 0 || index < 0 || index >= size {
		return nil, fmt.Errorf("audit: invalid index %d for size %d", index, size)
	}
	if err := l.checkSize(ctx, tenantID, size); err != nil {
		return nil, err
	}
	hashes, err := l.leafHashes(ctx, tenantID, size)
	if err != nil {
		return nil, err
	}
	return merkle.InclusionProof(hashes, int(index))
}

// ConsistencyProof proves the tree of size `from` is a prefix of the tree of
// size `to`.
func (l *Log) ConsistencyProof(ctx context.Context, tenantID string, from, to int64) ([][]byte, error) {
	if from < 0 || from > to {
		return nil, fmt.Errorf("audit: invalid consistency range %d..%d", from, to)
	}
	if err := l.checkSize(ctx, tenantID, to); err != nil {
		return nil, err
	}
	hashes, err := l.leafHashes(ctx, tenantID, to)
	if err != nil {
		return nil, err
	}
	return merkle.ConsistencyProof(hashes, int(from))
}

func (l *Log) checkSize(ctx context.Context, tenantID string, size int64) error {
	cur, err := l.st.AuditSize(ctx, tenantID)
	if err != nil {
		return err
	}
	if size > cur {
		return fmt.Errorf("audit: size %d exceeds log size %d", size, cur)
	}
	return nil
}

// --- client-side verification ---

// VerifyEntries checks that the given entries (in order, starting at index
// 0) hash to the checkpoint's root, i.e. the full log the server returned is
// exactly the log it signed. It returns the decoded entries.
func VerifyEntries(cp Checkpoint, pub ed25519.PublicKey, entries [][]byte) ([]Entry, error) {
	if err := cp.Verify(pub); err != nil {
		return nil, err
	}
	if int64(len(entries)) != cp.Size {
		return nil, fmt.Errorf("audit: checkpoint covers %d entries, got %d", cp.Size, len(entries))
	}
	hashes := make([][]byte, len(entries))
	out := make([]Entry, len(entries))
	for i, data := range entries {
		hashes[i] = merkle.LeafHash(data)
		if err := json.Unmarshal(data, &out[i]); err != nil {
			return nil, fmt.Errorf("audit: entry %d: %w", i, err)
		}
		if out[i].TenantID != cp.TenantID {
			return nil, fmt.Errorf("audit: entry %d belongs to tenant %q, not %q", i, out[i].TenantID, cp.TenantID)
		}
	}
	if root := merkle.Root(hashes); !bytes.Equal(root, cp.RootHash) {
		return nil, errors.New("audit: entries do not match signed checkpoint root (log was modified)")
	}
	return out, nil
}

// VerifyConsistency checks that newer extends older: both checkpoints are
// validly signed, for the same tenant, and the consistency proof links them.
func VerifyConsistency(older, newer Checkpoint, pub ed25519.PublicKey, proof [][]byte) error {
	if err := older.Verify(pub); err != nil {
		return fmt.Errorf("older checkpoint: %w", err)
	}
	if err := newer.Verify(pub); err != nil {
		return fmt.Errorf("newer checkpoint: %w", err)
	}
	if older.TenantID != newer.TenantID {
		return errors.New("audit: checkpoints are for different tenants")
	}
	if newer.Size < older.Size {
		return fmt.Errorf("audit: log shrank from %d to %d entries", older.Size, newer.Size)
	}
	if err := merkle.VerifyConsistency(uint64(older.Size), uint64(newer.Size), proof, older.RootHash, newer.RootHash); err != nil {
		return fmt.Errorf("audit: log is not an append-only extension of the saved checkpoint: %w", err)
	}
	return nil
}

// VerifyInclusion checks that entry data is at index in the log signed by cp.
func VerifyInclusion(cp Checkpoint, pub ed25519.PublicKey, index int64, data []byte, proof [][]byte) error {
	if err := cp.Verify(pub); err != nil {
		return err
	}
	return merkle.VerifyInclusion(merkle.LeafHash(data), uint64(index), uint64(cp.Size), proof, cp.RootHash)
}
