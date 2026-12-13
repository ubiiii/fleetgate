package identity

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net/url"
	"testing"
	"time"
)

var now = time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)

func newTestCA(t *testing.T) *CA {
	t.Helper()
	ca, keyPEM, err := NewCA("test CA", now, 365*24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	// Round-trip through PEM like fleetd does on restart.
	ca2, err := LoadCA(ca.CertPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	return ca2
}

func TestIssueDeviceCertBindsServerChosenIdentity(t *testing.T) {
	ca := newTestCA(t)
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	// The CSR tries to claim a different identity via subject and URI SAN.
	csrDER, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject: pkix.Name{CommonName: "victim-device"},
		URIs:    []*url.URL{DeviceIdentity{TenantID: "victim-tenant", DeviceID: "victim-device"}.URI()},
	}, key)
	if err != nil {
		t.Fatal(err)
	}
	csr, err := ParseAndCheckCSR(csrDER)
	if err != nil {
		t.Fatal(err)
	}
	want := DeviceIdentity{TenantID: "t1", DeviceID: "d1"}
	der, serial, notAfter, err := ca.IssueDeviceCert(csr, want, now, 24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	cert, _ := x509.ParseCertificate(der)
	got, err := IdentityFromCert(cert)
	if err != nil {
		t.Fatal(err)
	}
	if got != want {
		t.Fatalf("identity = %+v, want %+v (CSR claims must be ignored)", got, want)
	}
	if serial == "" || !notAfter.Equal(now.Add(24*time.Hour)) {
		t.Fatalf("serial=%q notAfter=%v", serial, notAfter)
	}
	// Verifies as a client cert at issuance time, fails after expiry.
	opts := x509.VerifyOptions{Roots: ca.Pool(), KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}, CurrentTime: now}
	if _, err := cert.Verify(opts); err != nil {
		t.Fatalf("verify: %v", err)
	}
	opts.CurrentTime = now.Add(25 * time.Hour)
	if _, err := cert.Verify(opts); err == nil {
		t.Fatal("expired cert verified")
	}
	// Must not be usable as a server certificate.
	opts.CurrentTime = now
	opts.KeyUsages = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
	if _, err := cert.Verify(opts); err == nil {
		t.Fatal("device cert verified for server auth")
	}
}

func TestParseAndCheckCSRRejects(t *testing.T) {
	p384, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	rsaKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	good, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	goodCSR, _ := NewCSR(good, "d")
	tampered := append([]byte{}, goodCSR...)
	tampered[len(tampered)-5] ^= 0xff // corrupt the signature

	tests := []struct {
		name string
		der  func() []byte
	}{
		{"garbage", func() []byte { return []byte("not a csr") }},
		{"P-384 key", func() []byte { b, _ := NewCSR(p384, "d"); return b }},
		{"RSA key", func() []byte { b, _ := NewCSR(rsaKey, "d"); return b }},
		{"bad signature", func() []byte { return tampered }},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := ParseAndCheckCSR(tc.der()); err == nil {
				t.Fatal("accepted")
			}
		})
	}
	if _, err := ParseAndCheckCSR(goodCSR); err != nil {
		t.Fatalf("good CSR rejected: %v", err)
	}
}

func TestIdentityFromCertRejectsAmbiguous(t *testing.T) {
	ca := newTestCA(t)
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	mk := func(cn string, uris ...*url.URL) *x509.Certificate {
		tmpl := &x509.Certificate{SerialNumber: big1(), Subject: pkix.Name{CommonName: cn}, URIs: uris, NotBefore: now, NotAfter: now.Add(time.Hour)}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.Cert, &key.PublicKey, ca.key)
		if err != nil {
			t.Fatal(err)
		}
		c, _ := x509.ParseCertificate(der)
		return c
	}
	a := DeviceIdentity{TenantID: "t1", DeviceID: "d1"}
	b := DeviceIdentity{TenantID: "t2", DeviceID: "d2"}
	tests := []struct {
		name string
		cert *x509.Certificate
	}{
		{"no URI", mk("d1")},
		{"two identities", mk("d1", a.URI(), b.URI())},
		{"CN mismatch", mk("other", a.URI())},
		{"malformed path", mk("d1", &url.URL{Scheme: "spiffe", Host: "fleetgate", Path: "/tenant/t1"})},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := IdentityFromCert(tc.cert); err == nil {
				t.Fatal("accepted")
			}
		})
	}
}

func TestServerCert(t *testing.T) {
	ca := newTestCA(t)
	c, err := ca.IssueServerCert([]string{"localhost", "127.0.0.1"}, now, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Leaf.Verify(x509.VerifyOptions{Roots: ca.Pool(), DNSName: "localhost", CurrentTime: now}); err != nil {
		t.Fatal(err)
	}
	if len(c.Leaf.IPAddresses) != 1 {
		t.Fatalf("IP SANs = %v", c.Leaf.IPAddresses)
	}
}

func TestEnrollmentToken(t *testing.T) {
	tok, hash, err := NewEnrollmentToken()
	if err != nil {
		t.Fatal(err)
	}
	if err := CheckEnrollmentTokenFormat(tok); err != nil {
		t.Fatal(err)
	}
	if string(HashEnrollmentToken(tok)) != string(hash) {
		t.Fatal("hash mismatch")
	}
	tok2, _, _ := NewEnrollmentToken()
	if tok == tok2 {
		t.Fatal("tokens not unique")
	}
	for _, bad := range []string{"", "fgenr_short", "xxxxx_" + tok[6:], tok + "a"} {
		if CheckEnrollmentTokenFormat(bad) == nil {
			t.Fatalf("accepted malformed %q", bad)
		}
	}
}

func big1() *big.Int { n, _ := rand.Int(rand.Reader, big.NewInt(1<<62)); return n }
