// Package authn issues and verifies the bearer tokens used on fleetd's
// operator API.
//
// Format: "fgt1." + base64url(JSON claims) + "." + base64url(HMAC-SHA256).
// This is intentionally minimal (it is a JWT-shaped token without JWT's
// algorithm negotiation, so there is no "alg: none" class of bug). In a real
// deployment operator identity would come from an OIDC identity provider and
// fleetd would verify its tokens instead; the authorization layer would not
// change.
package authn

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

// Roles.
const (
	// RoleOperator is the vendor platform operator. It can create tenants
	// and publish signed firmware metadata. It has no read access to any
	// tenant's devices, configs or audit log.
	RoleOperator = "operator"
	// RoleTenantAdmin manages one tenant.
	RoleTenantAdmin = "tenant_admin"
	// RoleTenantViewer has read-only access to one tenant.
	RoleTenantViewer = "tenant_viewer"
	// RoleSupport is a vendor support engineer. By default it can access
	// nothing; it can only request break-glass access, and use it once a
	// tenant admin approves.
	RoleSupport = "support"
)

const prefix = "fgt1."

// MaxTTL bounds token lifetime.
const MaxTTL = 12 * time.Hour

// Claims are the token's contents.
type Claims struct {
	Subject  string `json:"sub"`
	Role     string `json:"role"`
	TenantID string `json:"tid,omitempty"`
	IssuedAt int64  `json:"iat"`
	Expires  int64  `json:"exp"`
	ID       string `json:"jti"`
}

// Principal is an authenticated caller.
type Principal struct {
	Subject  string
	Role     string
	TenantID string // set only for tenant roles
}

var (
	ErrMalformed = errors.New("authn: malformed token")
	ErrSignature = errors.New("authn: bad token signature")
	ErrExpired   = errors.New("authn: token expired")
)

// ValidateClaims enforces the shape rules: tenant roles must carry exactly
// one tenant; cross-tenant roles must carry none.
func ValidateClaims(c Claims) error {
	if c.Subject == "" {
		return errors.New("authn: subject required")
	}
	switch c.Role {
	case RoleTenantAdmin, RoleTenantViewer:
		if c.TenantID == "" {
			return fmt.Errorf("authn: role %s requires a tenant", c.Role)
		}
	case RoleOperator, RoleSupport:
		if c.TenantID != "" {
			return fmt.Errorf("authn: role %s must not be bound to a tenant", c.Role)
		}
	default:
		return fmt.Errorf("authn: unknown role %q", c.Role)
	}
	return nil
}

// Issuer signs and verifies tokens with one HMAC key.
type Issuer struct {
	key []byte
	now func() time.Time
}

// NewIssuer returns an Issuer. The key must be at least 32 bytes.
func NewIssuer(key []byte, now func() time.Time) (*Issuer, error) {
	if len(key) < 32 {
		return nil, errors.New("authn: token key must be at least 32 bytes")
	}
	return &Issuer{key: key, now: now}, nil
}

// Issue mints a token.
func (i *Issuer) Issue(subject, role, tenantID string, ttl time.Duration) (string, error) {
	if ttl <= 0 || ttl > MaxTTL {
		return "", fmt.Errorf("authn: ttl must be in (0, %s]", MaxTTL)
	}
	jti := make([]byte, 12)
	if _, err := rand.Read(jti); err != nil {
		return "", err
	}
	now := i.now()
	c := Claims{Subject: subject, Role: role, TenantID: tenantID, IssuedAt: now.Unix(), Expires: now.Add(ttl).Unix(),
		ID: base64.RawURLEncoding.EncodeToString(jti)}
	if err := ValidateClaims(c); err != nil {
		return "", err
	}
	body, err := json.Marshal(c)
	if err != nil {
		return "", err
	}
	payload := prefix + base64.RawURLEncoding.EncodeToString(body)
	return payload + "." + base64.RawURLEncoding.EncodeToString(i.mac(payload)), nil
}

func (i *Issuer) mac(payload string) []byte {
	m := hmac.New(sha256.New, i.key)
	m.Write([]byte(payload))
	return m.Sum(nil)
}

// Verify checks a token and returns the principal.
func (i *Issuer) Verify(token string) (Principal, error) {
	if !strings.HasPrefix(token, prefix) {
		return Principal{}, ErrMalformed
	}
	dot := strings.LastIndexByte(token, '.')
	if dot <= len(prefix) {
		return Principal{}, ErrMalformed
	}
	payload, sigB64 := token[:dot], token[dot+1:]
	sig, err := base64.RawURLEncoding.DecodeString(sigB64)
	if err != nil {
		return Principal{}, ErrMalformed
	}
	// Check the MAC before parsing anything the client controls.
	if !hmac.Equal(sig, i.mac(payload)) {
		return Principal{}, ErrSignature
	}
	body, err := base64.RawURLEncoding.DecodeString(payload[len(prefix):])
	if err != nil {
		return Principal{}, ErrMalformed
	}
	var c Claims
	dec := json.NewDecoder(strings.NewReader(string(body)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&c); err != nil {
		return Principal{}, ErrMalformed
	}
	if err := ValidateClaims(c); err != nil {
		return Principal{}, err
	}
	if !i.now().Before(time.Unix(c.Expires, 0)) {
		return Principal{}, ErrExpired
	}
	return Principal{Subject: c.Subject, Role: c.Role, TenantID: c.TenantID}, nil
}
