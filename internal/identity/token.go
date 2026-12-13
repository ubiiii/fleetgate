package identity

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"strings"
)

// enrollmentTokenPrefix makes tokens recognizable to secret scanners and to
// humans pasting them into the wrong place.
const enrollmentTokenPrefix = "fgenr_"

// NewEnrollmentToken returns a new random enrollment token and the hash to
// store. The plaintext is shown to the operator exactly once and never
// persisted; a database leak therefore does not leak usable tokens.
//
// 256 bits of entropy makes online guessing infeasible, which is why a plain
// SHA-256 (rather than a slow password hash) is the right choice here.
func NewEnrollmentToken() (token string, hash []byte, err error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", nil, err
	}
	token = enrollmentTokenPrefix + base64.RawURLEncoding.EncodeToString(b)
	return token, HashEnrollmentToken(token), nil
}

// HashEnrollmentToken returns SHA-256 of the token string.
func HashEnrollmentToken(token string) []byte {
	h := sha256.Sum256([]byte(token))
	return h[:]
}

// CheckEnrollmentTokenFormat rejects obviously malformed tokens before any
// database lookup.
func CheckEnrollmentTokenFormat(token string) error {
	if !strings.HasPrefix(token, enrollmentTokenPrefix) || len(token) != len(enrollmentTokenPrefix)+43 {
		return errors.New("identity: malformed enrollment token")
	}
	return nil
}
