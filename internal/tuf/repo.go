package tuf

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

// Default expiry periods. Root changes rarely and its keys are offline, so it
// lives long; timestamp is re-signed often, so a short expiry bounds how
// long a freeze attack can go unnoticed.
const (
	RootExpiry      = 365 * 24 * time.Hour
	TargetsExpiry   = 90 * 24 * time.Hour
	SnapshotExpiry  = 7 * 24 * time.Hour
	TimestampExpiry = 24 * time.Hour
)

// KeySet holds the private keys of a repository. In a real deployment these
// would live in separate places: root keys on offline hardware tokens held
// by different people, the timestamp key online in a KMS.
type KeySet struct {
	Root      []ed25519.PrivateKey
	Targets   ed25519.PrivateKey
	Snapshot  ed25519.PrivateKey
	Timestamp ed25519.PrivateKey
}

// GenerateKeySet creates nRoot root keys and one key for every other role.
func GenerateKeySet(nRoot int) (*KeySet, error) {
	gen := func() (ed25519.PrivateKey, error) {
		_, k, err := ed25519.GenerateKey(rand.Reader)
		return k, err
	}
	ks := &KeySet{}
	for range nRoot {
		k, err := gen()
		if err != nil {
			return nil, err
		}
		ks.Root = append(ks.Root, k)
	}
	var err error
	if ks.Targets, err = gen(); err != nil {
		return nil, err
	}
	if ks.Snapshot, err = gen(); err != nil {
		return nil, err
	}
	if ks.Timestamp, err = gen(); err != nil {
		return nil, err
	}
	return ks, nil
}

func pubKey(k ed25519.PrivateKey) Key { return KeyFromPublic(k.Public().(ed25519.PublicKey)) }

// Repository is the publisher side: it builds and signs metadata. fleetctl
// keeps it in a local directory (the "offline" signing environment) and
// uploads signed files to fleetd.
type Repository struct {
	Keys          *KeySet
	RootThreshold int

	Root      Root
	Targets   Targets
	Snapshot  Snapshot
	Timestamp Timestamp

	// Signed bytes of each role's current version. Roots are kept for every
	// version because devices walk the chain.
	SignedRoots     map[int64][]byte
	SignedTargets   []byte
	SignedSnapshot  []byte
	SignedTimestamp []byte
}

// NewRepository creates version 1 of every role with no targets.
func NewRepository(ks *KeySet, rootThreshold int, now time.Time) (*Repository, error) {
	if rootThreshold < 1 || rootThreshold > len(ks.Root) {
		return nil, fmt.Errorf("tuf: root threshold %d invalid for %d keys", rootThreshold, len(ks.Root))
	}
	r := &Repository{Keys: ks, RootThreshold: rootThreshold, SignedRoots: map[int64][]byte{}}
	r.Root = buildRoot(ks, rootThreshold, 1, now)
	if err := r.signRoot(ks.Root); err != nil {
		return nil, err
	}
	r.Targets = Targets{Common: Common{Type: RoleTargets, Version: 0}, Targets: map[string]TargetFile{}}
	if err := r.publish(now); err != nil {
		return nil, err
	}
	return r, nil
}

func buildRoot(ks *KeySet, threshold int, version int64, now time.Time) Root {
	root := Root{
		Common: Common{Type: RoleRoot, Version: version, Expires: now.Add(RootExpiry).UTC().Truncate(time.Second)},
		Keys:   map[string]Key{},
		Roles:  map[string]RoleKeys{},
	}
	add := func(role string, threshold int, keys ...ed25519.PrivateKey) {
		rk := RoleKeys{Threshold: threshold}
		for _, k := range keys {
			pk := pubKey(k)
			root.Keys[pk.ID()] = pk
			rk.KeyIDs = append(rk.KeyIDs, pk.ID())
		}
		root.Roles[role] = rk
	}
	add(RoleRoot, threshold, ks.Root...)
	add(RoleTargets, 1, ks.Targets)
	add(RoleSnapshot, 1, ks.Snapshot)
	add(RoleTimestamp, 1, ks.Timestamp)
	return root
}

func (r *Repository) signRoot(signers []ed25519.PrivateKey) error {
	b, err := Sign(r.Root, signers...)
	if err != nil {
		return err
	}
	r.SignedRoots[r.Root.Version] = b
	return nil
}

// AddTarget adds (or replaces) a firmware image and re-signs targets,
// snapshot and timestamp with bumped versions.
func (r *Repository) AddTarget(name string, image []byte, firmwareVersion string, now time.Time) error {
	if name == "" || firmwareVersion == "" {
		return errors.New("tuf: target name and firmware version are required")
	}
	r.Targets.Targets[name] = TargetFile{
		Length: int64(len(image)),
		Hashes: map[string]string{"sha256": SHA256Hex(image)},
		Custom: TargetCustom{FirmwareVersion: firmwareVersion},
	}
	return r.publish(now)
}

// publish bumps and re-signs targets, snapshot and timestamp.
func (r *Repository) publish(now time.Time) error {
	r.Targets.Type = RoleTargets
	r.Targets.Version++
	r.Targets.Expires = now.Add(TargetsExpiry).UTC().Truncate(time.Second)
	var err error
	if r.SignedTargets, err = Sign(r.Targets, r.Keys.Targets); err != nil {
		return err
	}
	r.Snapshot = Snapshot{
		Common: Common{Type: RoleSnapshot, Version: r.Snapshot.Version + 1, Expires: now.Add(SnapshotExpiry).UTC().Truncate(time.Second)},
		Meta:   map[string]MetaFile{"targets.json": {Version: r.Targets.Version}},
	}
	if r.SignedSnapshot, err = Sign(r.Snapshot, r.Keys.Snapshot); err != nil {
		return err
	}
	return r.RefreshTimestamp(now)
}

// RefreshTimestamp re-signs the timestamp with a new version and expiry.
// In production this runs on a schedule with an online key.
func (r *Repository) RefreshTimestamp(now time.Time) error {
	r.Timestamp = Timestamp{
		Common: Common{Type: RoleTimestamp, Version: r.Timestamp.Version + 1, Expires: now.Add(TimestampExpiry).UTC().Truncate(time.Second)},
		Meta: map[string]MetaFile{"snapshot.json": {
			Version: r.Snapshot.Version,
			Length:  int64(len(r.SignedSnapshot)),
			Hashes:  map[string]string{"sha256": SHA256Hex(r.SignedSnapshot)},
		}},
	}
	var err error
	r.SignedTimestamp, err = Sign(r.Timestamp, r.Keys.Timestamp)
	return err
}

// RotateKeys replaces the non-root role keys (e.g. after a suspected
// compromise of the online timestamp key) and, optionally, the root keys.
// The new root is signed by a threshold of the old root keys and the new
// root keys, which is what lets devices follow the rotation.
func (r *Repository) RotateKeys(newKeys *KeySet, newThreshold int, now time.Time) error {
	old := r.Keys
	r.Keys = newKeys
	r.RootThreshold = newThreshold
	r.Root = buildRoot(newKeys, newThreshold, r.Root.Version+1, now)
	signers := append(append([]ed25519.PrivateKey{}, old.Root[:len(old.Root)]...), newKeys.Root...)
	if err := r.signRoot(dedupeKeys(signers)); err != nil {
		return err
	}
	return r.publish(now)
}

func dedupeKeys(keys []ed25519.PrivateKey) []ed25519.PrivateKey {
	seen := map[string]bool{}
	var out []ed25519.PrivateKey
	for _, k := range keys {
		id := hex.EncodeToString(k.Public().(ed25519.PublicKey))
		if !seen[id] {
			seen[id] = true
			out = append(out, k)
		}
	}
	return out
}

// --- on-disk format for fleetctl ---

type keyFile struct {
	Root          []string `json:"root"`
	Targets       string   `json:"targets"`
	Snapshot      string   `json:"snapshot"`
	Timestamp     string   `json:"timestamp"`
	RootThreshold int      `json:"root_threshold"`
}

type stateFile struct {
	Root      Root      `json:"root"`
	Targets   Targets   `json:"targets"`
	Snapshot  Snapshot  `json:"snapshot"`
	Timestamp Timestamp `json:"timestamp"`
}

// Save writes the repository to dir: keys/keys.json (0600) and the signed
// metadata under metadata/.
func (r *Repository) Save(dir string) error {
	if err := os.MkdirAll(filepath.Join(dir, "keys"), 0o700); err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Join(dir, "metadata"), 0o755); err != nil {
		return err
	}
	kf := keyFile{RootThreshold: r.RootThreshold,
		Targets: hex.EncodeToString(r.Keys.Targets), Snapshot: hex.EncodeToString(r.Keys.Snapshot), Timestamp: hex.EncodeToString(r.Keys.Timestamp)}
	for _, k := range r.Keys.Root {
		kf.Root = append(kf.Root, hex.EncodeToString(k))
	}
	if err := writeJSON(filepath.Join(dir, "keys", "keys.json"), kf, 0o600); err != nil {
		return err
	}
	if err := writeJSON(filepath.Join(dir, "state.json"), stateFile{r.Root, r.Targets, r.Snapshot, r.Timestamp}, 0o644); err != nil {
		return err
	}
	for v, b := range r.SignedRoots {
		if err := os.WriteFile(filepath.Join(dir, "metadata", fmt.Sprintf("%d.root.json", v)), b, 0o644); err != nil {
			return err
		}
	}
	for name, b := range map[string][]byte{"targets.json": r.SignedTargets, "snapshot.json": r.SignedSnapshot, "timestamp.json": r.SignedTimestamp} {
		if err := os.WriteFile(filepath.Join(dir, "metadata", name), b, 0o644); err != nil {
			return err
		}
	}
	return nil
}

// LoadRepository reads a repository written by Save.
func LoadRepository(dir string) (*Repository, error) {
	var kf keyFile
	if err := readJSON(filepath.Join(dir, "keys", "keys.json"), &kf); err != nil {
		return nil, err
	}
	dec := func(s string) (ed25519.PrivateKey, error) {
		b, err := hex.DecodeString(s)
		if err != nil || len(b) != ed25519.PrivateKeySize {
			return nil, errors.New("tuf: malformed private key in keys.json")
		}
		return ed25519.PrivateKey(b), nil
	}
	ks := &KeySet{}
	for _, s := range kf.Root {
		k, err := dec(s)
		if err != nil {
			return nil, err
		}
		ks.Root = append(ks.Root, k)
	}
	var err error
	if ks.Targets, err = dec(kf.Targets); err != nil {
		return nil, err
	}
	if ks.Snapshot, err = dec(kf.Snapshot); err != nil {
		return nil, err
	}
	if ks.Timestamp, err = dec(kf.Timestamp); err != nil {
		return nil, err
	}
	var st stateFile
	if err := readJSON(filepath.Join(dir, "state.json"), &st); err != nil {
		return nil, err
	}
	r := &Repository{Keys: ks, RootThreshold: kf.RootThreshold, Root: st.Root, Targets: st.Targets, Snapshot: st.Snapshot,
		Timestamp: st.Timestamp, SignedRoots: map[int64][]byte{}}
	if r.Targets.Targets == nil {
		r.Targets.Targets = map[string]TargetFile{}
	}
	for v := int64(1); v <= r.Root.Version; v++ {
		b, err := os.ReadFile(filepath.Join(dir, "metadata", fmt.Sprintf("%d.root.json", v)))
		if err != nil {
			return nil, err
		}
		r.SignedRoots[v] = b
	}
	read := func(name string) ([]byte, error) { return os.ReadFile(filepath.Join(dir, "metadata", name)) }
	if r.SignedTargets, err = read("targets.json"); err != nil {
		return nil, err
	}
	if r.SignedSnapshot, err = read("snapshot.json"); err != nil {
		return nil, err
	}
	if r.SignedTimestamp, err = read("timestamp.json"); err != nil {
		return nil, err
	}
	return r, nil
}

func writeJSON(path string, v any, mode os.FileMode) error {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, b, mode)
}

func readJSON(path string, v any) error {
	b, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	return json.Unmarshal(b, v)
}
