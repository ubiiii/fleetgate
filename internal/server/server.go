// Package server implements fleetd: the operator REST API and the device
// API served over mutual TLS on a separate listener.
package server

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/ubiiii/fleetgate/internal/api"
	"github.com/ubiiii/fleetgate/internal/audit"
	"github.com/ubiiii/fleetgate/internal/authn"
	"github.com/ubiiii/fleetgate/internal/authz"
	"github.com/ubiiii/fleetgate/internal/identity"
	"github.com/ubiiii/fleetgate/internal/store"
)

// Config configures a Server.
type Config struct {
	Store    store.Store
	CA       *identity.CA
	Tokens   *authn.Issuer
	AuditKey ed25519.PrivateKey
	Logger   *slog.Logger
	// Now is the clock. Tests inject a fake one to exercise expiry.
	Now func() time.Time

	// DeviceCertTTL is the lifetime of device client certificates.
	DeviceCertTTL time.Duration
	// MaxEnrollmentTokenTTL bounds enrollment token lifetime.
	MaxEnrollmentTokenTTL time.Duration
	// DeviceHosts are the DNS names / IPs in the device endpoint's server
	// certificate.
	DeviceHosts []string
	// MaxLongPoll bounds how long a device config request may wait.
	MaxLongPoll time.Duration
	// PresenceWindow: a device is "online" if it heartbeated this recently.
	PresenceWindow time.Duration
	// HeartbeatFlushInterval > 0 buffers heartbeats in memory and writes
	// them to the store in batches (see RunHeartbeatFlusher). 0 writes
	// each heartbeat through immediately.
	HeartbeatFlushInterval time.Duration
}

// Server is fleetd.
type Server struct {
	cfg    Config
	st     store.Store
	ca     *identity.CA
	tokens *authn.Issuer
	authz  *authz.Authorizer
	audit  *audit.Log
	log    *slog.Logger
	now    func() time.Time
	notify *notifier
	hb     *heartbeatBuffer
}

// New validates cfg and returns a Server.
func New(cfg Config) (*Server, error) {
	if cfg.Store == nil || cfg.CA == nil || cfg.Tokens == nil || len(cfg.AuditKey) != ed25519.PrivateKeySize {
		return nil, errors.New("server: store, CA, token issuer and audit key are required")
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.Logger == nil {
		cfg.Logger = discardLogger()
	}
	if cfg.DeviceCertTTL == 0 {
		cfg.DeviceCertTTL = 24 * time.Hour
	}
	if cfg.MaxEnrollmentTokenTTL == 0 {
		cfg.MaxEnrollmentTokenTTL = 24 * time.Hour
	}
	if len(cfg.DeviceHosts) == 0 {
		cfg.DeviceHosts = []string{"localhost", "127.0.0.1"}
	}
	if cfg.MaxLongPoll == 0 {
		cfg.MaxLongPoll = 30 * time.Second
	}
	if cfg.PresenceWindow == 0 {
		cfg.PresenceWindow = 5 * time.Minute
	}
	return &Server{
		cfg:    cfg,
		st:     cfg.Store,
		ca:     cfg.CA,
		tokens: cfg.Tokens,
		authz:  authz.New(cfg.Store, cfg.Now),
		audit:  audit.NewLog(cfg.Store, cfg.AuditKey, cfg.Now),
		log:    cfg.Logger,
		now:    cfg.Now,
		notify: newNotifier(),
		hb:     &heartbeatBuffer{pending: map[string]store.Heartbeat{}},
	}, nil
}

// AuditLog exposes the audit log (used by the periodic checkpointer).
func (s *Server) AuditLog() *audit.Log { return s.audit }

// newID returns a random, unguessable identifier with a type prefix.
// Random (rather than sequential) IDs are defense in depth: tenant isolation
// does not depend on them, but they make enumeration pointless.
func newID(prefix string) string {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		panic(err) // crypto/rand failing is unrecoverable
	}
	return prefix + "_" + hex.EncodeToString(b)
}

// --- HTTP helpers ---

const maxJSONBody = 1 << 20

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, api.Error{Error: msg})
}

// readJSON decodes a size-limited body and rejects unknown fields, so a
// typo in a security-relevant field is an error rather than silently
// ignored.
func readJSON(w http.ResponseWriter, r *http.Request, v any) bool {
	r.Body = http.MaxBytesReader(w, r.Body, maxJSONBody)
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON body: "+err.Error())
		return false
	}
	return true
}

// storeError maps store errors to HTTP responses without leaking internals.
func (s *Server) storeError(w http.ResponseWriter, r *http.Request, err error) {
	switch {
	case errors.Is(err, store.ErrNotFound):
		writeError(w, http.StatusNotFound, "not found")
	case errors.Is(err, store.ErrConflict):
		writeError(w, http.StatusConflict, "conflict")
	default:
		s.log.Error("store error", "path", r.URL.Path, "err", err)
		writeError(w, http.StatusInternalServerError, "internal error")
	}
}

// statusRecorder captures the status code for logging.
type statusRecorder struct {
	http.ResponseWriter
	status int
}

func (s *statusRecorder) WriteHeader(code int) {
	s.status = code
	s.ResponseWriter.WriteHeader(code)
}

// logRequests logs failed and denied requests. Successful requests are not
// logged individually to keep the device hot path cheap.
func (s *Server) logRequests(api string, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rec := &statusRecorder{ResponseWriter: w, status: http.StatusOK}
		start := time.Now()
		next.ServeHTTP(rec, r)
		if rec.status >= 400 {
			level := slog.LevelWarn
			if rec.status >= 500 {
				level = slog.LevelError
			}
			s.log.Log(r.Context(), level, "request", "api", api, "method", r.Method, "path", r.URL.Path,
				"status", rec.status, "duration_ms", time.Since(start).Milliseconds(), "remote", r.RemoteAddr)
		}
	})
}

// --- audit helpers ---

func (s *Server) auditAppend(ctx context.Context, e audit.Entry) error {
	if _, err := s.audit.Append(ctx, e); err != nil {
		s.log.Error("audit append failed", "tenant", e.TenantID, "action", e.Action, "err", err)
		return err
	}
	return nil
}

func principalEntry(p authn.Principal, tenantID, action, resource string, details map[string]string) audit.Entry {
	return audit.Entry{TenantID: tenantID, Actor: p.Subject, ActorRole: p.Role, Action: action, Resource: resource, Details: details}
}

func sanitizeName(s string, max int) (string, error) {
	s = strings.TrimSpace(s)
	if len(s) > max {
		return "", fmt.Errorf("name longer than %d bytes", max)
	}
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return "", errors.New("name contains control characters")
		}
	}
	return s, nil
}

func discardLogger() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }
