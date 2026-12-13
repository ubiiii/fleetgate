// Package agent is a simulated device agent: it enrolls, rotates its
// certificate, heartbeats, applies remote config, and verifies and installs
// signed firmware updates. cmd/agent, cmd/loadsim and the end-to-end test
// all drive this package.
//
// It is a simulator: the private key lives in process memory rather than a
// secure element, and "installing" firmware just changes a version string.
// The protocol and verification logic are the real thing.
package agent

import (
	"bytes"
	"context"
	"crypto"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/ubiiii/fleetgate/internal/api"
	"github.com/ubiiii/fleetgate/internal/identity"
	"github.com/ubiiii/fleetgate/internal/tuf"
)

// Config configures an agent.
type Config struct {
	// ServerURL is the device endpoint, e.g. https://127.0.0.1:8443.
	ServerURL string
	// CACertPEM is the fleetgate CA, used to authenticate the server.
	CACertPEM []byte
	// TrustedRoot is the initial TUF root metadata, shipped with the
	// device's factory image. Nil disables firmware updates.
	TrustedRoot     []byte
	Name            string
	FirmwareVersion string
	// BadFirmwareVersions simulates broken firmware: installing one of
	// these versions fails the post-install health check and the agent
	// rolls back to its previous version.
	BadFirmwareVersions []string
	Now                 func() time.Time
	Logger              *slog.Logger
	// RotateFraction is the fraction of certificate lifetime after which
	// the agent rotates (default 2/3).
	RotateFraction float64
}

// HTTPError is a non-2xx response from fleetd.
type HTTPError struct {
	Status int
	Msg    string
}

func (e *HTTPError) Error() string { return fmt.Sprintf("fleetd: HTTP %d: %s", e.Status, e.Msg) }

// StatusOf returns the HTTP status of err, or 0.
func StatusOf(err error) int {
	var he *HTTPError
	if errors.As(err, &he) {
		return he.Status
	}
	return 0
}

// Agent is one simulated device.
type Agent struct {
	cfg       Config
	transport *http.Transport
	client    *http.Client
	tuf       *tuf.Client

	mu            sync.Mutex
	key           crypto.Signer
	cert          *tls.Certificate
	leaf          *x509.Certificate
	certIssuedAt  time.Time // local time the current cert was installed
	tenantID      string
	deviceID      string
	firmware      string
	configVersion int64
	desired       json.RawMessage
}

// New creates an agent. It does not contact the server.
func New(cfg Config) (*Agent, error) {
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	if cfg.RotateFraction == 0 {
		cfg.RotateFraction = 2.0 / 3.0
	}
	if _, err := url.Parse(cfg.ServerURL); err != nil || cfg.ServerURL == "" {
		return nil, fmt.Errorf("agent: invalid server URL %q", cfg.ServerURL)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(cfg.CACertPEM) {
		return nil, errors.New("agent: no CA certificate")
	}
	a := &Agent{cfg: cfg, firmware: cfg.FirmwareVersion}
	a.transport = &http.Transport{
		TLSClientConfig: &tls.Config{
			MinVersion: tls.VersionTLS13,
			// Only the fleetgate CA is trusted for the server, not the
			// system roots: the device talks to exactly one service.
			RootCAs: pool,
			Time:    cfg.Now,
			// Called on every handshake, so a rotated certificate is used
			// for new connections without rebuilding the client.
			GetClientCertificate: func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
				a.mu.Lock()
				defer a.mu.Unlock()
				if a.cert == nil {
					return &tls.Certificate{}, nil // not enrolled yet
				}
				return a.cert, nil
			},
		},
		MaxIdleConnsPerHost: 2,
		IdleConnTimeout:     90 * time.Second,
		ForceAttemptHTTP2:   true,
	}
	a.client = &http.Client{Transport: a.transport, Timeout: 60 * time.Second}
	if cfg.TrustedRoot != nil {
		c, err := tuf.NewClient(cfg.TrustedRoot, &fetcher{a: a}, cfg.Now)
		if err != nil {
			return nil, fmt.Errorf("agent: trusted root: %w", err)
		}
		a.tuf = c
	}
	return a, nil
}

// Close releases idle connections.
func (a *Agent) Close() { a.transport.CloseIdleConnections() }

// Accessors.

func (a *Agent) DeviceID() string { a.mu.Lock(); defer a.mu.Unlock(); return a.deviceID }
func (a *Agent) TenantID() string { a.mu.Lock(); defer a.mu.Unlock(); return a.tenantID }
func (a *Agent) FirmwareVersion() string {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.firmware
}
func (a *Agent) ConfigVersion() int64 { a.mu.Lock(); defer a.mu.Unlock(); return a.configVersion }
func (a *Agent) DesiredConfig() json.RawMessage {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.desired
}

// Certificate returns the current leaf certificate.
func (a *Agent) Certificate() *x509.Certificate { a.mu.Lock(); defer a.mu.Unlock(); return a.leaf }

// TUF exposes the update verifier (for tests and status output).
func (a *Agent) TUF() *tuf.Client { return a.tuf }

// do sends a JSON request and decodes a JSON response.
func (a *Agent) do(ctx context.Context, method, path string, in, out any) (int, error) {
	var body io.Reader
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return 0, err
		}
		body = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, strings.TrimRight(a.cfg.ServerURL, "/")+path, body)
	if err != nil {
		return 0, err
	}
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := a.client.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		var e api.Error
		_ = json.NewDecoder(io.LimitReader(resp.Body, 4096)).Decode(&e)
		return resp.StatusCode, &HTTPError{Status: resp.StatusCode, Msg: e.Error}
	}
	if out != nil && resp.StatusCode != http.StatusNoContent {
		if err := json.NewDecoder(io.LimitReader(resp.Body, 4<<20)).Decode(out); err != nil {
			return resp.StatusCode, err
		}
	}
	return resp.StatusCode, nil
}

// --- identity ---

// Enroll generates a fresh key, sends a CSR with the one-time token and
// installs the returned certificate.
func (a *Agent) Enroll(ctx context.Context, token string) error {
	key, csrDER, err := identity.NewDeviceKey(a.cfg.Name)
	if err != nil {
		return err
	}
	var resp api.EnrollResponse
	if _, err := a.do(ctx, http.MethodPost, "/v1/device/enroll", api.EnrollRequest{
		Token: token, Name: a.cfg.Name, CSRPEM: string(identity.CSRPEM(csrDER)), FirmwareVersion: a.FirmwareVersion(),
	}, &resp); err != nil {
		return err
	}
	if err := a.installCert(key, []byte(resp.CertPEM)); err != nil {
		return err
	}
	a.mu.Lock()
	a.tenantID, a.deviceID = resp.TenantID, resp.DeviceID
	a.mu.Unlock()
	a.cfg.Logger.Info("enrolled", "device", resp.DeviceID, "tenant", resp.TenantID, "cert_expires", resp.NotAfter)
	return nil
}

func (a *Agent) installCert(key crypto.Signer, certPEM []byte) error {
	leaf, err := identity.ParseCertPEM(certPEM)
	if err != nil {
		return err
	}
	// Make sure the server returned a certificate for *our* key.
	pub, ok := key.Public().(interface{ Equal(crypto.PublicKey) bool })
	if !ok || !pub.Equal(leaf.PublicKey) {
		return errors.New("agent: issued certificate does not match our key")
	}
	a.mu.Lock()
	a.key, a.leaf, a.certIssuedAt = key, leaf, a.cfg.Now()
	a.cert = &tls.Certificate{Certificate: [][]byte{leaf.Raw}, PrivateKey: key, Leaf: leaf}
	a.mu.Unlock()
	// Drop pooled connections so the next request handshakes with the new
	// certificate.
	a.transport.CloseIdleConnections()
	return nil
}

// RotationDue reports whether the current certificate has passed the
// rotation point (by default 2/3 of its lifetime). Rotating well before
// expiry leaves time to retry if fleetd is briefly unreachable.
func (a *Agent) RotationDue() bool {
	a.mu.Lock()
	leaf, issued := a.leaf, a.certIssuedAt
	a.mu.Unlock()
	if leaf == nil {
		return false
	}
	// Measure from when we received the cert, not from NotBefore: the CA
	// backdates NotBefore for clock skew, which would make short-lived
	// certificates look older than they are.
	life := leaf.NotAfter.Sub(issued)
	rotateAt := issued.Add(time.Duration(float64(life) * a.cfg.RotateFraction))
	return !a.cfg.Now().Before(rotateAt)
}

// Rotate generates a new key and obtains a new certificate, authenticating
// with the current one.
func (a *Agent) Rotate(ctx context.Context) error {
	key, csrDER, err := identity.NewDeviceKey(a.cfg.Name)
	if err != nil {
		return err
	}
	var resp api.RotateResponse
	if _, err := a.do(ctx, http.MethodPost, "/v1/device/rotate", api.RotateRequest{CSRPEM: string(identity.CSRPEM(csrDER))}, &resp); err != nil {
		return err
	}
	if err := a.installCert(key, []byte(resp.CertPEM)); err != nil {
		return err
	}
	a.cfg.Logger.Info("certificate rotated", "device", a.DeviceID(), "cert_expires", resp.NotAfter)
	return nil
}

// RotateIfDue rotates if RotationDue.
func (a *Agent) RotateIfDue(ctx context.Context) (bool, error) {
	if !a.RotationDue() {
		return false, nil
	}
	return true, a.Rotate(ctx)
}

// --- heartbeat and config ---

// Heartbeat reports liveness and firmware version and returns the server's
// instructions (desired config version, update offer).
func (a *Agent) Heartbeat(ctx context.Context) (api.HeartbeatResponse, error) {
	var resp api.HeartbeatResponse
	_, err := a.do(ctx, http.MethodPost, "/v1/device/heartbeat", api.HeartbeatRequest{FirmwareVersion: a.FirmwareVersion()}, &resp)
	return resp, err
}

// PollConfig fetches desired config newer than what the agent has, waiting
// up to wait for a change. If there is one it is applied and reported.
func (a *Agent) PollConfig(ctx context.Context, wait time.Duration) (bool, error) {
	known := a.ConfigVersion()
	var dc api.DesiredConfig
	status, err := a.do(ctx, http.MethodGet, fmt.Sprintf("/v1/device/config?version=%d&wait=%d", known, int(wait.Seconds())), nil, &dc)
	if err != nil {
		return false, err
	}
	if status == http.StatusNoContent || dc.Version <= known {
		return false, nil
	}
	// "Apply" the config, then report what is now running.
	a.mu.Lock()
	a.configVersion, a.desired = dc.Version, dc.Desired
	a.mu.Unlock()
	if _, err := a.do(ctx, http.MethodPost, "/v1/device/config/reported", api.ReportConfigRequest{Version: dc.Version, Reported: dc.Desired}, nil); err != nil {
		return true, err
	}
	a.cfg.Logger.Info("config applied", "device", a.DeviceID(), "version", dc.Version)
	return true, nil
}

// --- firmware updates ---

// ErrDowngrade is returned when an offered update is not newer than the
// running firmware.
var ErrDowngrade = errors.New("agent: refusing to install firmware that is not newer than the running version")

// ApplyUpdate verifies and installs an offered update, runs the post-install
// health check, and reports the outcome. A verification failure is returned
// as an error and nothing is installed (or reported: the server does not get
// to learn that its tampered image was caught, though a real fleet would
// raise an alert).
func (a *Agent) ApplyUpdate(ctx context.Context, offer api.UpdateOffer) error {
	if a.tuf == nil {
		return errors.New("agent: no trusted TUF root configured")
	}
	// 1. Refresh and verify the whole metadata chain.
	if err := a.tuf.Update(ctx); err != nil {
		return fmt.Errorf("verify update metadata: %w", err)
	}
	// 2. Download the image; length and SHA-256 must match signed targets.
	// (A real agent would now write the verified bytes to the inactive
	// partition; the simulator only needs the verified metadata.)
	_, tf, err := a.tuf.Download(ctx, offer.TargetName)
	if err != nil {
		return fmt.Errorf("download firmware: %w", err)
	}
	// 3. The version comes from signed metadata, not from the offer.
	newVersion := tf.Custom.FirmwareVersion
	prev := a.FirmwareVersion()
	if CompareVersions(newVersion, prev) <= 0 {
		return fmt.Errorf("%w: offered %s, running %s", ErrDowngrade, newVersion, prev)
	}
	// 4. "Install" and run the health check. Real devices do this with A/B
	// partitions: boot the new slot, and fall back if it fails health.
	a.mu.Lock()
	a.firmware = newVersion
	a.mu.Unlock()
	healthy := !slices.Contains(a.cfg.BadFirmwareVersions, newVersion)
	detail := "health check passed"
	if !healthy {
		a.mu.Lock()
		a.firmware = prev // roll back to the previous slot
		a.mu.Unlock()
		detail = "health check failed after install (simulated); rolled back to " + prev
	}
	a.cfg.Logger.Info("firmware update", "device", a.DeviceID(), "version", newVersion, "healthy", healthy)
	_, err = a.do(ctx, http.MethodPost, "/v1/device/rollouts/"+url.PathEscape(offer.RolloutID)+"/report",
		api.RolloutReportRequest{Success: healthy, FirmwareVersion: a.FirmwareVersion(), Detail: detail}, nil)
	return err
}

// CompareVersions compares dotted numeric versions ("1.10.0" > "1.9.3").
// Non-numeric components compare as strings.
func CompareVersions(a, b string) int {
	pa, pb := strings.Split(a, "."), strings.Split(b, ".")
	for i := range max(len(pa), len(pb)) {
		var x, y string
		if i < len(pa) {
			x = pa[i]
		}
		if i < len(pb) {
			y = pb[i]
		}
		xi, errX := strconv.Atoi(x)
		yi, errY := strconv.Atoi(y)
		if errX == nil && errY == nil {
			if xi != yi {
				if xi < yi {
					return -1
				}
				return 1
			}
			continue
		}
		if c := strings.Compare(x, y); c != 0 {
			return c
		}
	}
	return 0
}

// --- main loop ---

// Run heartbeats every interval, rotating the certificate when due,
// applying offered updates, and long-polling for config changes in the
// background, until ctx is cancelled.
func (a *Agent) Run(ctx context.Context, interval time.Duration) error {
	go func() {
		for ctx.Err() == nil {
			if _, err := a.PollConfig(ctx, 25*time.Second); err != nil && ctx.Err() == nil {
				a.cfg.Logger.Warn("config poll failed", "err", err)
				sleep(ctx, interval)
			}
		}
	}()
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		if _, err := a.RotateIfDue(ctx); err != nil {
			a.cfg.Logger.Warn("rotation failed", "err", err)
		}
		hb, err := a.Heartbeat(ctx)
		if err != nil {
			a.cfg.Logger.Warn("heartbeat failed", "err", err)
		} else if hb.Update != nil {
			if err := a.ApplyUpdate(ctx, *hb.Update); err != nil {
				a.cfg.Logger.Error("update rejected", "err", err)
			}
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-t.C:
		}
	}
}

func sleep(ctx context.Context, d time.Duration) {
	select {
	case <-ctx.Done():
	case <-time.After(d):
	}
}

// --- TUF fetcher over the device API ---

var rootFile = regexp.MustCompile(`^[0-9]+\.root\.json$`)

type fetcher struct{ a *Agent }

func (f *fetcher) Fetch(ctx context.Context, name string, maxLen int64) ([]byte, error) {
	path := "/v1/device/firmware/" + url.PathEscape(name)
	if name == "timestamp.json" || name == "snapshot.json" || name == "targets.json" || rootFile.MatchString(name) {
		path = "/v1/device/tuf/" + name
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(f.a.cfg.ServerURL, "/")+path, nil)
	if err != nil {
		return nil, err
	}
	resp, err := f.a.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		return nil, fmt.Errorf("%s: %w", name, tuf.ErrNotFound)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, &HTTPError{Status: resp.StatusCode, Msg: name}
	}
	// Read at most maxLen+1 bytes so an oversized response is detected
	// without buffering all of it.
	b, err := io.ReadAll(io.LimitReader(resp.Body, maxLen+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > maxLen {
		return nil, fmt.Errorf("%w: %s exceeds %d bytes", tuf.ErrHashMismatch, name, maxLen)
	}
	return b, nil
}
