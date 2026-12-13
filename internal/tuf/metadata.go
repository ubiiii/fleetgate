// Package tuf implements a small, TUF-inspired (The Update Framework) signed
// update metadata scheme for firmware.
//
// Problem addressed: devices that install any image the server hands them
// (unsigned updates), or that accept an older, signed-but-vulnerable image
// (rollback), or that keep trusting stale metadata forever (freeze attack).
// Signing images with one key also makes that key a single point of
// failure.
//
// Four roles, each with its own key(s):
//
//	root       - lists the trusted keys for every role; threshold-signed
//	             (e.g. 2-of-3). Kept offline. Can rotate all other keys.
//	targets    - lists firmware images with their length and SHA-256.
//	snapshot   - pins the current targets version (prevents mix-and-match).
//	timestamp  - pins the current snapshot version; short expiry, so a
//	             device notices when it is being fed stale metadata.
//
// Every role carries a version number; a device remembers the highest
// version it has accepted and rejects anything lower (rollback protection).
//
// This is deliberately a subset of the TUF specification: no delegations,
// no consistent snapshots, no hashed bins. See docs/design/updates.md.
package tuf

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"time"
)

// Role names.
const (
	RoleRoot      = "root"
	RoleTargets   = "targets"
	RoleSnapshot  = "snapshot"
	RoleTimestamp = "timestamp"
)

// Errors returned by verification. Tests match on these.
var (
	ErrThreshold     = errors.New("tuf: signature threshold not met")
	ErrRollback      = errors.New("tuf: rollback detected (version lower than trusted)")
	ErrExpired       = errors.New("tuf: metadata expired")
	ErrWrongType     = errors.New("tuf: metadata has wrong role type")
	ErrVersionPinned = errors.New("tuf: version does not match the version pinned by the parent role")
	ErrHashMismatch  = errors.New("tuf: hash or length mismatch")
	ErrNotFound      = errors.New("tuf: not found")
	ErrUnknownTarget = errors.New("tuf: target not listed in signed targets metadata")
)

// Key is a public key entry in root metadata.
type Key struct {
	Type   string `json:"keytype"` // "ed25519"
	Public string `json:"public"`  // hex
}

// KeyFromPublic wraps an Ed25519 public key.
func KeyFromPublic(pub ed25519.PublicKey) Key {
	return Key{Type: "ed25519", Public: hex.EncodeToString(pub)}
}

// ID is the key's identifier: SHA-256 over its JSON encoding.
func (k Key) ID() string {
	b, _ := json.Marshal(k)
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

func (k Key) ed25519() (ed25519.PublicKey, error) {
	if k.Type != "ed25519" {
		return nil, fmt.Errorf("tuf: unsupported key type %q", k.Type)
	}
	b, err := hex.DecodeString(k.Public)
	if err != nil || len(b) != ed25519.PublicKeySize {
		return nil, errors.New("tuf: malformed ed25519 public key")
	}
	return ed25519.PublicKey(b), nil
}

// RoleKeys says which keys may sign a role and how many must.
type RoleKeys struct {
	KeyIDs    []string `json:"keyids"`
	Threshold int      `json:"threshold"`
}

// Common is the header shared by every role's signed body.
type Common struct {
	Type    string    `json:"_type"`
	Version int64     `json:"version"`
	Expires time.Time `json:"expires"`
}

// Root metadata.
type Root struct {
	Common
	Keys  map[string]Key      `json:"keys"`
	Roles map[string]RoleKeys `json:"roles"`
}

// TargetFile describes one firmware image.
type TargetFile struct {
	Length int64             `json:"length"`
	Hashes map[string]string `json:"hashes"` // "sha256" -> hex
	Custom TargetCustom      `json:"custom"`
}

// TargetCustom carries fleetgate-specific target attributes.
type TargetCustom struct {
	FirmwareVersion string `json:"firmware_version"`
	HardwareModel   string `json:"hardware_model,omitempty"`
}

// Targets metadata.
type Targets struct {
	Common
	Targets map[string]TargetFile `json:"targets"`
}

// MetaFile pins another metadata file by version (and, for snapshot.json in
// timestamp, by length and hash).
type MetaFile struct {
	Version int64             `json:"version"`
	Length  int64             `json:"length,omitempty"`
	Hashes  map[string]string `json:"hashes,omitempty"`
}

// Snapshot metadata.
type Snapshot struct {
	Common
	Meta map[string]MetaFile `json:"meta"` // "targets.json"
}

// Timestamp metadata.
type Timestamp struct {
	Common
	Meta map[string]MetaFile `json:"meta"` // "snapshot.json"
}

// Signature is one signature over the signed body.
type Signature struct {
	KeyID string `json:"keyid"`
	Sig   string `json:"sig"` // hex
}

// Envelope is the on-the-wire metadata document. Signed is kept as raw
// bytes: signatures are verified over exactly the bytes received, so there
// is no re-encoding step that could differ between signer and verifier.
type Envelope struct {
	Signed     json.RawMessage `json:"signed"`
	Signatures []Signature     `json:"signatures"`
}

// signingPrefix provides domain separation so a metadata signature can
// never be valid for any other message signed with the same key.
const signingPrefix = "fleetgate-tuf-v1:"

func signingInput(signed []byte) []byte {
	return append([]byte(signingPrefix), signed...)
}

// Sign marshals body and signs it with each key.
func Sign(body any, keys ...ed25519.PrivateKey) ([]byte, error) {
	signed, err := json.Marshal(body)
	if err != nil {
		return nil, err
	}
	env := Envelope{Signed: signed}
	for _, k := range keys {
		pub := k.Public().(ed25519.PublicKey)
		env.Signatures = append(env.Signatures, Signature{
			KeyID: KeyFromPublic(pub).ID(),
			Sig:   hex.EncodeToString(ed25519.Sign(k, signingInput(signed))),
		})
	}
	// Plain Marshal, not MarshalIndent: indenting would rewrite the bytes
	// inside Signed and invalidate the signatures. (Marshal compacts a
	// RawMessage, which is a no-op for json.Marshal output.)
	return json.Marshal(env)
}

// verifySignatures checks that env carries at least threshold valid
// signatures from distinct keys authorized for role in root.
func verifySignatures(env *Envelope, root *Root, role string) error {
	rk, ok := root.Roles[role]
	if !ok {
		return fmt.Errorf("tuf: root does not define role %q", role)
	}
	if rk.Threshold < 1 {
		return fmt.Errorf("tuf: role %q has threshold %d", role, rk.Threshold)
	}
	authorized := make(map[string]bool, len(rk.KeyIDs))
	for _, id := range rk.KeyIDs {
		authorized[id] = true
	}
	// Count each key at most once: repeating one valid signature N times
	// must not satisfy an N-of-M threshold.
	valid := map[string]bool{}
	for _, s := range env.Signatures {
		if !authorized[s.KeyID] || valid[s.KeyID] {
			continue
		}
		key, ok := root.Keys[s.KeyID]
		if !ok {
			continue
		}
		// Recompute the key ID from the key itself so a root that maps an
		// ID to a different key cannot confuse the count.
		if key.ID() != s.KeyID {
			continue
		}
		pub, err := key.ed25519()
		if err != nil {
			continue
		}
		sig, err := hex.DecodeString(s.Sig)
		if err != nil {
			continue
		}
		if ed25519.Verify(pub, signingInput(env.Signed), sig) {
			valid[s.KeyID] = true
		}
	}
	if len(valid) < rk.Threshold {
		return fmt.Errorf("%w: role %s has %d valid signatures, needs %d", ErrThreshold, role, len(valid), rk.Threshold)
	}
	return nil
}

// parseEnvelope decodes an envelope and the common header of its body.
func parseEnvelope(b []byte, wantType string, body any) (*Envelope, error) {
	var env Envelope
	if err := json.Unmarshal(b, &env); err != nil {
		return nil, fmt.Errorf("tuf: decode %s envelope: %w", wantType, err)
	}
	var c Common
	if err := json.Unmarshal(env.Signed, &c); err != nil {
		return nil, fmt.Errorf("tuf: decode %s body: %w", wantType, err)
	}
	// Checking _type stops an attacker from presenting, say, a validly
	// signed timestamp file where targets metadata is expected.
	if c.Type != wantType {
		return nil, fmt.Errorf("%w: got %q, want %q", ErrWrongType, c.Type, wantType)
	}
	if err := json.Unmarshal(env.Signed, body); err != nil {
		return nil, fmt.Errorf("tuf: decode %s body: %w", wantType, err)
	}
	return &env, nil
}

// SHA256Hex returns the hex SHA-256 of b.
func SHA256Hex(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

// PeekVersion returns the role type and version of a metadata document
// without verifying it. fleetd uses it only to file uploads; devices never
// trust it.
func PeekVersion(b []byte) (role string, version int64, err error) {
	var env Envelope
	if err := json.Unmarshal(b, &env); err != nil {
		return "", 0, err
	}
	var c Common
	if err := json.Unmarshal(env.Signed, &c); err != nil {
		return "", 0, err
	}
	return c.Type, c.Version, nil
}
