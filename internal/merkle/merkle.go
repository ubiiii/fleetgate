// Package merkle implements the Merkle tree hashing, inclusion proofs and
// consistency proofs described in RFC 6962 section 2.1 (and restated with
// verification algorithms in RFC 9162 section 2.1).
//
// The tree is defined over an ordered list of leaves. Leaves and interior
// nodes are hashed with different one-byte prefixes (0x00 and 0x01) so that a
// leaf can never be reinterpreted as an interior node (a second-preimage
// attack on naive Merkle trees).
//
// This package works on leaf *hashes*. Callers hash their entries with
// LeafHash and keep the resulting slice in log order.
package merkle

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"math/bits"
)

// HashSize is the size of every hash in the tree (SHA-256).
const HashSize = sha256.Size

const (
	leafPrefix = 0x00
	nodePrefix = 0x01
)

// ErrInvalidProof is returned when a proof does not verify.
var ErrInvalidProof = errors.New("merkle: invalid proof")

// LeafHash returns SHA-256(0x00 || data).
func LeafHash(data []byte) []byte {
	h := sha256.New()
	h.Write([]byte{leafPrefix})
	h.Write(data)
	return h.Sum(nil)
}

// nodeHash returns SHA-256(0x01 || left || right).
func nodeHash(left, right []byte) []byte {
	h := sha256.New()
	h.Write([]byte{nodePrefix})
	h.Write(left)
	h.Write(right)
	return h.Sum(nil)
}

// EmptyRoot is the root of a tree with no leaves: SHA-256 of the empty string.
func EmptyRoot() []byte {
	s := sha256.Sum256(nil)
	return s[:]
}

// largestPowerOfTwoBelow returns the largest power of two strictly less than
// n. It is only called with n >= 2.
func largestPowerOfTwoBelow(n int) int {
	return 1 << (bits.Len(uint(n-1)) - 1)
}

// Root computes the Merkle Tree Hash (MTH) of the given leaf hashes.
func Root(leaves [][]byte) []byte {
	switch len(leaves) {
	case 0:
		return EmptyRoot()
	case 1:
		return leaves[0]
	}
	k := largestPowerOfTwoBelow(len(leaves))
	return nodeHash(Root(leaves[:k]), Root(leaves[k:]))
}

// InclusionProof returns the audit path PATH(index, D[n]) proving that leaf
// `index` is included in the tree built from all of `leaves`.
func InclusionProof(leaves [][]byte, index int) ([][]byte, error) {
	if index < 0 || index >= len(leaves) {
		return nil, fmt.Errorf("merkle: index %d out of range for tree of size %d", index, len(leaves))
	}
	return path(index, leaves), nil
}

func path(m int, leaves [][]byte) [][]byte {
	n := len(leaves)
	if n <= 1 {
		return nil
	}
	k := largestPowerOfTwoBelow(n)
	if m < k {
		return append(path(m, leaves[:k]), Root(leaves[k:]))
	}
	return append(path(m-k, leaves[k:]), Root(leaves[:k]))
}

// ConsistencyProof returns PROOF(m, D[n]): the nodes needed to show that the
// tree of the first m leaves is a prefix of the tree of all leaves.
func ConsistencyProof(leaves [][]byte, m int) ([][]byte, error) {
	n := len(leaves)
	if m < 0 || m > n {
		return nil, fmt.Errorf("merkle: consistency proof from size %d invalid for tree of size %d", m, n)
	}
	if m == 0 || m == n {
		return nil, nil
	}
	return subproof(m, leaves, true), nil
}

func subproof(m int, leaves [][]byte, complete bool) [][]byte {
	n := len(leaves)
	if m == n {
		if complete {
			return nil
		}
		return [][]byte{Root(leaves)}
	}
	k := largestPowerOfTwoBelow(n)
	if m <= k {
		return append(subproof(m, leaves[:k], complete), Root(leaves[k:]))
	}
	return append(subproof(m-k, leaves[k:], false), Root(leaves[:k]))
}

// VerifyInclusion checks that leafHash is at position index in a tree of the
// given size whose root is root. It follows RFC 9162 section 2.1.3.2.
func VerifyInclusion(leafHash []byte, index, size uint64, proof [][]byte, root []byte) error {
	if index >= size {
		return fmt.Errorf("%w: index %d >= size %d", ErrInvalidProof, index, size)
	}
	fn, sn := index, size-1
	r := leafHash
	for _, p := range proof {
		if sn == 0 {
			return fmt.Errorf("%w: proof too long", ErrInvalidProof)
		}
		if fn&1 == 1 || fn == sn {
			r = nodeHash(p, r)
			for fn&1 == 0 && fn != 0 {
				fn >>= 1
				sn >>= 1
			}
		} else {
			r = nodeHash(r, p)
		}
		fn >>= 1
		sn >>= 1
	}
	if sn != 0 {
		return fmt.Errorf("%w: proof too short", ErrInvalidProof)
	}
	if !bytes.Equal(r, root) {
		return fmt.Errorf("%w: root mismatch", ErrInvalidProof)
	}
	return nil
}

// VerifyConsistency checks that the tree of size1 with root1 is a prefix of
// the tree of size2 with root2. It follows RFC 9162 section 2.1.4.2.
//
// This is what makes the audit log append-only from a client's point of view:
// if the server rewrote or deleted any entry that the client had already seen
// (via a checkpoint of size1), no valid consistency proof to the new root can
// exist.
func VerifyConsistency(size1, size2 uint64, proof [][]byte, root1, root2 []byte) error {
	switch {
	case size1 > size2:
		return fmt.Errorf("%w: size1 %d > size2 %d", ErrInvalidProof, size1, size2)
	case size1 == size2:
		if len(proof) != 0 {
			return fmt.Errorf("%w: non-empty proof for equal sizes", ErrInvalidProof)
		}
		if !bytes.Equal(root1, root2) {
			return fmt.Errorf("%w: equal sizes but different roots", ErrInvalidProof)
		}
		return nil
	case size1 == 0:
		// Every tree is consistent with the empty tree.
		if len(proof) != 0 {
			return fmt.Errorf("%w: non-empty proof from empty tree", ErrInvalidProof)
		}
		return nil
	}
	if len(proof) == 0 {
		return fmt.Errorf("%w: empty proof", ErrInvalidProof)
	}

	// Step 1: if size1 is an exact power of two, root1 is itself a node in
	// the larger tree and is implicitly the first element of the path.
	if size1&(size1-1) == 0 {
		proof = append([][]byte{root1}, proof...)
	}
	fn, sn := size1-1, size2-1
	for fn&1 == 1 {
		fn >>= 1
		sn >>= 1
	}
	fr, sr := proof[0], proof[0]
	for _, c := range proof[1:] {
		if sn == 0 {
			return fmt.Errorf("%w: proof too long", ErrInvalidProof)
		}
		if fn&1 == 1 || fn == sn {
			fr = nodeHash(c, fr)
			sr = nodeHash(c, sr)
			for fn&1 == 0 && fn != 0 {
				fn >>= 1
				sn >>= 1
			}
		} else {
			sr = nodeHash(sr, c)
		}
		fn >>= 1
		sn >>= 1
	}
	if sn != 0 {
		return fmt.Errorf("%w: proof too short", ErrInvalidProof)
	}
	if !bytes.Equal(fr, root1) {
		return fmt.Errorf("%w: old root mismatch", ErrInvalidProof)
	}
	if !bytes.Equal(sr, root2) {
		return fmt.Errorf("%w: new root mismatch", ErrInvalidProof)
	}
	return nil
}
