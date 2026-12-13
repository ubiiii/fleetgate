package authn

import (
	"bytes"
	"encoding/base64"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestIssueVerify(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	iss, err := NewIssuer(bytes.Repeat([]byte{7}, 32), func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	tok, err := iss.Issue("alice", RoleTenantAdmin, "t1", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	p, err := iss.Verify(tok)
	if err != nil {
		t.Fatal(err)
	}
	if p != (Principal{Subject: "alice", Role: RoleTenantAdmin, TenantID: "t1"}) {
		t.Fatalf("principal = %+v", p)
	}

	// Expiry.
	now = now.Add(time.Hour)
	if _, err := iss.Verify(tok); !errors.Is(err, ErrExpired) {
		t.Fatalf("expired: %v", err)
	}
}

func TestVerifyRejectsTampering(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	clock := func() time.Time { return now }
	iss, _ := NewIssuer(bytes.Repeat([]byte{7}, 32), clock)
	other, _ := NewIssuer(bytes.Repeat([]byte{8}, 32), clock)
	tok, _ := iss.Issue("alice", RoleTenantViewer, "t1", time.Hour)
	forgedByOther, _ := other.Issue("alice", RoleTenantAdmin, "t1", time.Hour)

	// Swap the claims for "tenant_admin of t2" but keep the old MAC.
	parts := strings.Split(tok, ".")
	evil := base64.RawURLEncoding.EncodeToString([]byte(`{"sub":"alice","role":"tenant_admin","tid":"t2","iat":1,"exp":9999999999,"jti":"x"}`))
	swapped := parts[0] + "." + evil + "." + parts[2]

	tests := []struct {
		name string
		tok  string
	}{
		{"empty", ""},
		{"no prefix", strings.TrimPrefix(tok, "fgt1.")},
		{"claims swapped", swapped},
		{"signed with other key", forgedByOther},
		{"truncated mac", tok[:len(tok)-4]},
		{"no mac", parts[0] + "." + parts[1]},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := iss.Verify(tc.tok); err == nil {
				t.Fatal("accepted")
			}
		})
	}
}

func TestClaimShapeRules(t *testing.T) {
	iss, _ := NewIssuer(bytes.Repeat([]byte{7}, 32), time.Now)
	tests := []struct {
		role, tenant string
		ok           bool
	}{
		{RoleTenantAdmin, "t1", true},
		{RoleTenantAdmin, "", false},
		{RoleTenantViewer, "", false},
		{RoleSupport, "", true},
		{RoleSupport, "t1", false}, // support is never bound to a tenant
		{RoleOperator, "", true},
		{RoleOperator, "t1", false},
		{"superadmin", "", false},
	}
	for _, tc := range tests {
		_, err := iss.Issue("x", tc.role, tc.tenant, time.Hour)
		if (err == nil) != tc.ok {
			t.Errorf("Issue(%s,%q) err=%v want ok=%v", tc.role, tc.tenant, err, tc.ok)
		}
	}
	if _, err := iss.Issue("x", RoleSupport, "", MaxTTL+time.Second); err == nil {
		t.Error("ttl above max accepted")
	}
	if _, err := NewIssuer([]byte("short"), time.Now); err == nil {
		t.Error("short key accepted")
	}
}
