// Package testenv starts a complete in-process fleetd (in-memory store, fake
// clock, real TLS) for tests. It is imported only from _test.go files.
package testenv

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/ubiiii/fleetgate/internal/agent"
	"github.com/ubiiii/fleetgate/internal/authn"
	"github.com/ubiiii/fleetgate/internal/client"
	"github.com/ubiiii/fleetgate/internal/identity"
	"github.com/ubiiii/fleetgate/internal/server"
	"github.com/ubiiii/fleetgate/internal/store"
	"github.com/ubiiii/fleetgate/internal/store/memstore"
)

// Clock is a settable clock shared by fleetd and agents.
type Clock struct {
	mu sync.Mutex
	t  time.Time
}

// NewClock starts at t.
func NewClock(t time.Time) *Clock { return &Clock{t: t} }

// Now returns the current fake time.
func (c *Clock) Now() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.t }

// Advance moves the clock forward.
func (c *Clock) Advance(d time.Duration) { c.mu.Lock(); c.t = c.t.Add(d); c.mu.Unlock() }

// Env is a running fleetd.
type Env struct {
	T         testing.TB
	Clock     *Clock
	Mem       *memstore.Store
	Server    *server.Server
	Tokens    *authn.Issuer
	CA        *identity.CA
	AuditPub  ed25519.PublicKey
	AdminURL  string
	DeviceURL string
}

// Options tweak the environment.
type Options struct {
	// Store overrides the store (it should wrap Mem to keep test hooks).
	WrapStore func(*memstore.Store) store.Store
}

// Start launches fleetd on loopback listeners and registers cleanup.
func Start(t testing.TB, opts Options) *Env {
	t.Helper()
	clock := NewClock(time.Now().UTC().Truncate(time.Second))
	mem := memstore.New()
	var st store.Store = mem
	if opts.WrapStore != nil {
		st = opts.WrapStore(mem)
	}
	ca, _, err := identity.NewCA("fleetgate test CA", clock.Now(), 10*365*24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	tokKey := make([]byte, 32)
	_, _ = rand.Read(tokKey)
	// Operator tokens use the real clock so that advancing the fake clock
	// (to expire certificates and grants) does not also expire the test's
	// API tokens. Token expiry is covered by the authn unit tests.
	tokens, err := authn.NewIssuer(tokKey, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	auditPub, auditKey, _ := ed25519.GenerateKey(rand.Reader)
	srv, err := server.New(server.Config{
		Store: st, CA: ca, Tokens: tokens, AuditKey: auditKey, Now: clock.Now,
		MaxLongPoll: 5 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}

	admin := httptest.NewServer(srv.AdminHandler())
	t.Cleanup(admin.Close)

	tlsCfg, err := srv.DeviceTLSConfig()
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	// Rejected handshakes (expired/revoked certs) are expected in tests;
	// keep them out of the test output.
	dev := &http.Server{Handler: srv.DeviceHandler(), ReadHeaderTimeout: 5 * time.Second, ErrorLog: log.New(io.Discard, "", 0)}
	go func() { _ = dev.Serve(tls.NewListener(ln, tlsCfg)) }()
	t.Cleanup(func() { _ = dev.Close() })

	return &Env{T: t, Clock: clock, Mem: mem, Server: srv, Tokens: tokens, CA: ca, AuditPub: auditPub,
		AdminURL: admin.URL, DeviceURL: "https://" + ln.Addr().String()}
}

// Token mints an operator API token.
func (e *Env) Token(subject, role, tenant string) string {
	e.T.Helper()
	tok, err := e.Tokens.Issue(subject, role, tenant, time.Hour)
	if err != nil {
		e.T.Fatal(err)
	}
	return tok
}

// Client returns an API client using a fresh token for the principal.
func (e *Env) Client(subject, role, tenant string) *client.Client {
	return client.New(e.AdminURL, e.Token(subject, role, tenant))
}

// NewAgent creates (but does not enroll) a device agent.
func (e *Env) NewAgent(name, firmware string, trustedRoot []byte, bad ...string) *agent.Agent {
	e.T.Helper()
	a, err := agent.New(agent.Config{
		ServerURL: e.DeviceURL, CACertPEM: e.CA.CertPEM, TrustedRoot: trustedRoot,
		Name: name, FirmwareVersion: firmware, BadFirmwareVersions: bad, Now: e.Clock.Now,
	})
	if err != nil {
		e.T.Fatal(err)
	}
	e.T.Cleanup(a.Close)
	return a
}
