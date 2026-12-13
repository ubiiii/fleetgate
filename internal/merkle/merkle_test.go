package merkle

import (
	"bytes"
	"encoding/hex"
	"fmt"
	"testing"
)

// rfc6962Leaves are the leaf inputs used by the RFC 6962 reference test
// vectors (certificate-transparency test data).
var rfc6962Leaves = []string{
	"",
	"00",
	"10",
	"2021",
	"3031",
	"40414243",
	"5051525354555657",
	"606162636465666768696a6b6c6d6e6f",
}

func leafHashes(t *testing.T, hexLeaves []string) [][]byte {
	t.Helper()
	out := make([][]byte, len(hexLeaves))
	for i, h := range hexLeaves {
		b, err := hex.DecodeString(h)
		if err != nil {
			t.Fatal(err)
		}
		out[i] = LeafHash(b)
	}
	return out
}

func syntheticLeaves(n int) [][]byte {
	out := make([][]byte, n)
	for i := range out {
		out[i] = LeafHash([]byte(fmt.Sprintf("entry-%d", i)))
	}
	return out
}

func TestRootKnownVectors(t *testing.T) {
	leaves := leafHashes(t, rfc6962Leaves)
	tests := []struct {
		size int
		want string
	}{
		{0, "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"},
		{1, "6e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d"},
		{8, "5dc9da79a70659a9ad559cb701ded9a2ab9d823aad2f4960cfe370eff4604328"},
	}
	for _, tc := range tests {
		t.Run(fmt.Sprint(tc.size), func(t *testing.T) {
			got := hex.EncodeToString(Root(leaves[:tc.size]))
			if got != tc.want {
				t.Fatalf("root(%d) = %s, want %s", tc.size, got, tc.want)
			}
		})
	}
}

func TestInclusionProofsAllSizes(t *testing.T) {
	const max = 33
	all := syntheticLeaves(max)
	for n := 1; n <= max; n++ {
		leaves := all[:n]
		root := Root(leaves)
		for i := 0; i < n; i++ {
			proof, err := InclusionProof(leaves, i)
			if err != nil {
				t.Fatal(err)
			}
			if err := VerifyInclusion(leaves[i], uint64(i), uint64(n), proof, root); err != nil {
				t.Fatalf("n=%d i=%d: %v", n, i, err)
			}
			// Wrong leaf and wrong index must fail. (The tree size itself is
			// bound by the signed checkpoint, not by the path.)
			if err := VerifyInclusion(LeafHash([]byte("forged")), uint64(i), uint64(n), proof, root); err == nil {
				t.Fatalf("n=%d i=%d: forged leaf verified", n, i)
			}
			if n > 1 {
				if err := VerifyInclusion(leaves[i], uint64((i+1)%n), uint64(n), proof, root); err == nil {
					t.Fatalf("n=%d i=%d: wrong index verified", n, i)
				}
			}
		}
	}
}

func TestConsistencyProofsAllSizes(t *testing.T) {
	const max = 33
	all := syntheticLeaves(max)
	for n := 1; n <= max; n++ {
		root2 := Root(all[:n])
		for m := 0; m <= n; m++ {
			root1 := Root(all[:m])
			proof, err := ConsistencyProof(all[:n], m)
			if err != nil {
				t.Fatal(err)
			}
			if err := VerifyConsistency(uint64(m), uint64(n), proof, root1, root2); err != nil {
				t.Fatalf("m=%d n=%d: %v", m, n, err)
			}
		}
	}
}

// TestConsistencyDetectsRewrite models the attack the audit log defends
// against: the server rewrites an old entry and recomputes the tree. A client
// holding the old checkpoint must reject any proof to the new root.
func TestConsistencyDetectsRewrite(t *testing.T) {
	leaves := syntheticLeaves(20)
	oldRoot := Root(leaves[:10])

	rewritten := make([][]byte, len(leaves))
	copy(rewritten, leaves)
	rewritten[3] = LeafHash([]byte("rewritten history"))
	newRoot := Root(rewritten)

	proof, err := ConsistencyProof(rewritten, 10)
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyConsistency(10, 20, proof, oldRoot, newRoot); err == nil {
		t.Fatal("consistency proof verified for rewritten log")
	}
}

func TestVerifyRejectsMalformedProofs(t *testing.T) {
	leaves := syntheticLeaves(7)
	root := Root(leaves)
	proof, _ := InclusionProof(leaves, 2)

	tests := []struct {
		name  string
		proof [][]byte
	}{
		{"truncated", proof[:len(proof)-1]},
		{"extended", append(append([][]byte{}, proof...), bytes.Repeat([]byte{1}, HashSize))},
		{"flipped", func() [][]byte {
			p := make([][]byte, len(proof))
			copy(p, proof)
			p[0] = append([]byte{}, p[0]...)
			p[0][0] ^= 1
			return p
		}()},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if err := VerifyInclusion(leaves[2], 2, 7, tc.proof, root); err == nil {
				t.Fatal("malformed proof verified")
			}
		})
	}

	if err := VerifyInclusion(leaves[0], 7, 7, nil, root); err == nil {
		t.Fatal("index == size verified")
	}
	if err := VerifyConsistency(5, 3, nil, root, root); err == nil {
		t.Fatal("size1 > size2 verified")
	}
	if err := VerifyConsistency(3, 7, nil, Root(leaves[:3]), root); err == nil {
		t.Fatal("empty consistency proof verified")
	}
	if err := VerifyConsistency(7, 7, nil, root, Root(leaves[:6])); err == nil {
		t.Fatal("equal size different root verified")
	}
}

func TestLeafAndNodeDomainSeparation(t *testing.T) {
	a, b := LeafHash([]byte("a")), LeafHash([]byte("b"))
	interior := Root([][]byte{a, b})
	// Presenting the concatenation of two child hashes as a single leaf must
	// not yield the interior node hash.
	if bytes.Equal(LeafHash(append(append([]byte{}, a...), b...)), interior) {
		t.Fatal("leaf and node hashes collide")
	}
}
