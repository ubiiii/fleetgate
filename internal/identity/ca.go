// Package identity implements per-device identity: the internal certificate
// authority that issues short-lived device client certificates, device key
// and CSR generation, and one-time enrollment tokens.
//
// Problem addressed: fleets that ship with a default or shared credential
// (the Mirai botnet class) let one leaked secret unlock every device. Here
// every device generates its own private key, which never leaves the device;
// the cloud only ever sees a CSR and issues a certificate bound to that one
// device and tenant.
package identity

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/url"
	"strings"
	"time"
)

// URI SAN scheme used to bind a certificate to a tenant and device, modeled
// on SPIFFE IDs: spiffe://fleetgate/tenant/<tenant-id>/device/<device-id>.
const (
	uriScheme      = "spiffe"
	uriTrustDomain = "fleetgate"
)

// clockSkew backdates NotBefore so devices with slightly slow clocks accept
// a freshly issued certificate.
const clockSkew = 5 * time.Minute

// DeviceIdentity is the identity bound into a device certificate.
type DeviceIdentity struct {
	TenantID string
	DeviceID string
}

// URI returns the SPIFFE-style URI for the identity.
func (d DeviceIdentity) URI() *url.URL {
	return &url.URL{Scheme: uriScheme, Host: uriTrustDomain, Path: "/tenant/" + d.TenantID + "/device/" + d.DeviceID}
}

// IdentityFromCert extracts the device identity from a verified certificate.
// It requires exactly one fleetgate URI SAN, so a certificate cannot claim
// two identities.
func IdentityFromCert(cert *x509.Certificate) (DeviceIdentity, error) {
	var found []DeviceIdentity
	for _, u := range cert.URIs {
		if u.Scheme != uriScheme || u.Host != uriTrustDomain {
			continue
		}
		parts := strings.Split(strings.TrimPrefix(u.Path, "/"), "/")
		if len(parts) != 4 || parts[0] != "tenant" || parts[2] != "device" || parts[1] == "" || parts[3] == "" {
			return DeviceIdentity{}, fmt.Errorf("identity: malformed device URI %q", u.String())
		}
		found = append(found, DeviceIdentity{TenantID: parts[1], DeviceID: parts[3]})
	}
	if len(found) != 1 {
		return DeviceIdentity{}, fmt.Errorf("identity: certificate has %d device URIs, want 1", len(found))
	}
	if cert.Subject.CommonName != found[0].DeviceID {
		return DeviceIdentity{}, errors.New("identity: certificate CN does not match device URI")
	}
	return found[0], nil
}

// CA is the internal certificate authority.
//
// Simplification: a single CA key signs both device certificates and the
// device endpoint's server certificate. A production deployment would keep
// an offline root and an online intermediate held in a KMS/HSM; see
// docs/design/identity.md.
type CA struct {
	Cert    *x509.Certificate
	CertPEM []byte
	key     crypto.Signer
}

// NewCA creates a self-signed ECDSA P-256 CA. It returns the CA and its
// private key in PEM (PKCS#8) form for the caller to persist.
func NewCA(commonName string, now time.Time, ttl time.Duration) (*CA, []byte, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	serial, err := randomSerial()
	if err != nil {
		return nil, nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: commonName, Organization: []string{"fleetgate"}},
		NotBefore:             now.Add(-clockSkew),
		NotAfter:              now.Add(ttl),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLenZero:        true, // this CA signs leaves only
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, nil, err
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, nil, err
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	ca, err := LoadCA(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), keyPEM)
	return ca, keyPEM, err
}

// LoadCA parses a CA certificate and PKCS#8 private key.
func LoadCA(certPEM, keyPEM []byte) (*CA, error) {
	cert, err := ParseCertPEM(certPEM)
	if err != nil {
		return nil, err
	}
	if !cert.IsCA {
		return nil, errors.New("identity: certificate is not a CA")
	}
	block, _ := pem.Decode(keyPEM)
	if block == nil {
		return nil, errors.New("identity: no PEM block in CA key")
	}
	k, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, err
	}
	signer, ok := k.(crypto.Signer)
	if !ok {
		return nil, errors.New("identity: CA key is not a signer")
	}
	return &CA{Cert: cert, CertPEM: certPEM, key: signer}, nil
}

// Pool returns a cert pool containing only this CA.
func (ca *CA) Pool() *x509.CertPool {
	p := x509.NewCertPool()
	p.AddCert(ca.Cert)
	return p
}

// ParseAndCheckCSR parses a DER CSR and checks its self-signature, which
// proves the requester holds the private key. Only ECDSA P-256 and Ed25519
// keys are accepted.
func ParseAndCheckCSR(der []byte) (*x509.CertificateRequest, error) {
	csr, err := x509.ParseCertificateRequest(der)
	if err != nil {
		return nil, fmt.Errorf("identity: parse CSR: %w", err)
	}
	if err := csr.CheckSignature(); err != nil {
		return nil, fmt.Errorf("identity: CSR signature (proof of possession) invalid: %w", err)
	}
	switch pk := csr.PublicKey.(type) {
	case *ecdsa.PublicKey:
		if pk.Curve != elliptic.P256() {
			return nil, errors.New("identity: only P-256 ECDSA keys are accepted")
		}
	case ed25519.PublicKey:
	default:
		return nil, fmt.Errorf("identity: unsupported device key type %T", csr.PublicKey)
	}
	return csr, nil
}

// IssueDeviceCert signs a client certificate for the CSR's public key.
//
// Security decision: everything identity-related in the CSR (subject, SANs,
// extensions) is ignored. The identity comes only from the server's own
// records (the enrollment token's tenant, or the already-authenticated
// device), so a device cannot request a certificate for another device or
// tenant by editing its CSR.
func (ca *CA) IssueDeviceCert(csr *x509.CertificateRequest, id DeviceIdentity, now time.Time, ttl time.Duration) (der []byte, serialHex string, notAfter time.Time, err error) {
	serial, err := randomSerial()
	if err != nil {
		return nil, "", time.Time{}, err
	}
	notAfter = now.Add(ttl)
	if notAfter.After(ca.Cert.NotAfter) {
		notAfter = ca.Cert.NotAfter
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: id.DeviceID, Organization: []string{"fleetgate device"}, OrganizationalUnit: []string{id.TenantID}},
		URIs:         []*url.URL{id.URI()},
		NotBefore:    now.Add(-clockSkew),
		NotAfter:     notAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature,
		// Client-auth only: a device certificate can never be used to
		// impersonate the server.
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
	}
	der, err = x509.CreateCertificate(rand.Reader, tmpl, ca.Cert, csr.PublicKey, ca.key)
	if err != nil {
		return nil, "", time.Time{}, err
	}
	return der, SerialHex(serial), notAfter, nil
}

// IssueServerCert issues the TLS server certificate for the device endpoint.
func (ca *CA) IssueServerCert(hosts []string, now time.Time, ttl time.Duration) (tls.Certificate, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}
	serial, err := randomSerial()
	if err != nil {
		return tls.Certificate{}, err
	}
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "fleetd device endpoint"},
		NotBefore:             now.Add(-clockSkew),
		NotAfter:              now.Add(ttl),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	for _, h := range hosts {
		if ip := net.ParseIP(h); ip != nil {
			tmpl.IPAddresses = append(tmpl.IPAddresses, ip)
		} else {
			tmpl.DNSNames = append(tmpl.DNSNames, h)
		}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.Cert, &key.PublicKey, ca.key)
	if err != nil {
		return tls.Certificate{}, err
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		return tls.Certificate{}, err
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}, nil
}

// NewDeviceKey generates a device key pair (ECDSA P-256: the curve supported
// by common hardware secure elements) and a CSR for it.
func NewDeviceKey(name string) (*ecdsa.PrivateKey, []byte, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	csr, err := NewCSR(key, name)
	return key, csr, err
}

// NewCSR creates a DER CSR signed by key.
func NewCSR(key crypto.Signer, name string) ([]byte, error) {
	return x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: name}}, key)
}

// SerialHex formats a serial number the way it is stored.
func SerialHex(n *big.Int) string { return hex.EncodeToString(n.Bytes()) }

func randomSerial() (*big.Int, error) {
	// 128 random bits; RFC 5280 allows up to 20 octets.
	return rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
}

// ParseCertPEM parses the first CERTIFICATE block.
func ParseCertPEM(b []byte) (*x509.Certificate, error) {
	block, _ := pem.Decode(b)
	if block == nil || block.Type != "CERTIFICATE" {
		return nil, errors.New("identity: no CERTIFICATE PEM block")
	}
	return x509.ParseCertificate(block.Bytes)
}

// CertPEM encodes DER as PEM.
func CertPEM(der []byte) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

// CSRPEM encodes a DER CSR as PEM.
func CSRPEM(der []byte) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der})
}

// ParseCSRPEM decodes a PEM CSR into DER.
func ParseCSRPEM(b []byte) ([]byte, error) {
	block, _ := pem.Decode(b)
	if block == nil || block.Type != "CERTIFICATE REQUEST" {
		return nil, errors.New("identity: no CERTIFICATE REQUEST PEM block")
	}
	return block.Bytes, nil
}
