package agent

import (
	"testing"
	"time"

	"github.com/ubiiii/fleetgate/internal/identity"
)

func TestCompareVersions(t *testing.T) {
	tests := []struct {
		a, b string
		want int
	}{
		{"1.0.0", "1.0.0", 0},
		{"1.10.0", "1.9.3", 1},
		{"1.9.3", "1.10.0", -1},
		{"2.0", "1.99.99", 1},
		{"1.0", "1.0.1", -1},
		{"1.0.0-rc1", "1.0.0-rc2", -1},
	}
	for _, tc := range tests {
		if got := CompareVersions(tc.a, tc.b); got != tc.want {
			t.Errorf("CompareVersions(%q,%q)=%d want %d", tc.a, tc.b, got, tc.want)
		}
	}
}

func TestRotationDue(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	ca, _, err := identity.NewCA("t", now, 365*24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	a, err := New(Config{ServerURL: "https://127.0.0.1:1", CACertPEM: ca.CertPEM, Name: "d", Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	if a.RotationDue() {
		t.Fatal("due before enrollment")
	}
	key, csrDER, _ := identity.NewDeviceKey("d")
	csr, _ := identity.ParseAndCheckCSR(csrDER)
	der, _, _, _ := ca.IssueDeviceCert(csr, identity.DeviceIdentity{TenantID: "t", DeviceID: "d"}, now, 24*time.Hour)
	if err := a.installCert(key, identity.CertPEM(der)); err != nil {
		t.Fatal(err)
	}
	// Lifetime is 24h + 5m (NotBefore is backdated 5m for clock skew), so
	// the 2/3 point is 15h58m20s after issuance.
	for _, tc := range []struct {
		after time.Duration
		due   bool
	}{{time.Hour, false}, {15*time.Hour + 58*time.Minute, false}, {16 * time.Hour, true}, {23 * time.Hour, true}} {
		now = time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC).Add(tc.after)
		if got := a.RotationDue(); got != tc.due {
			t.Errorf("after %s: due=%v want %v", tc.after, got, tc.due)
		}
	}
	// A certificate for someone else's key is refused.
	other, _, _ := identity.NewDeviceKey("x")
	if err := a.installCert(other, identity.CertPEM(der)); err == nil {
		t.Fatal("installed certificate that does not match key")
	}
}
