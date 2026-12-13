package server

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/ubiiii/fleetgate/internal/api"
	"github.com/ubiiii/fleetgate/internal/audit"
	"github.com/ubiiii/fleetgate/internal/identity"
	"github.com/ubiiii/fleetgate/internal/rollout"
	"github.com/ubiiii/fleetgate/internal/store"
	"github.com/ubiiii/fleetgate/internal/tuf"
)

const deviceKey ctxKey = iota + 100

func deviceFrom(r *http.Request) identity.DeviceIdentity {
	d, _ := r.Context().Value(deviceKey).(identity.DeviceIdentity)
	return d
}

// DeviceTLSConfig returns the TLS configuration for the device listener.
//
// Client certificates are *optional at the TLS layer* only because a brand
// new device has none yet: the enrollment endpoint authenticates with a
// one-time token instead. Every other device endpoint requires a verified
// client certificate (enforced by requireDevice).
func (s *Server) DeviceTLSConfig() (*tls.Config, error) {
	cert, err := s.ca.IssueServerCert(s.cfg.DeviceHosts, s.now(), 365*24*time.Hour)
	if err != nil {
		return nil, err
	}
	return &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{cert},
		ClientAuth:   tls.VerifyClientCertIfGiven,
		ClientCAs:    s.ca.Pool(),
		// Use the server clock for certificate validity so tests can
		// exercise expiry with a fake clock.
		Time: s.now,
		// Revocation is checked during every handshake...
		VerifyConnection: func(cs tls.ConnectionState) error {
			if len(cs.PeerCertificates) == 0 {
				return nil
			}
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			_, err := s.checkDeviceCert(ctx, cs.PeerCertificates[0])
			return err
		},
	}, nil
}

// checkDeviceCert validates a chain-verified client certificate against
// fleetd's records: the serial must be one we issued, not revoked, bound to
// the identity in the certificate, and the device itself must not be
// revoked. Unknown serials are rejected (allow-list, not deny-list), so a
// certificate minted with a stolen CA key but never recorded is refused.
func (s *Server) checkDeviceCert(ctx context.Context, leaf *x509.Certificate) (identity.DeviceIdentity, error) {
	id, err := identity.IdentityFromCert(leaf)
	if err != nil {
		return id, err
	}
	c, err := s.st.GetCert(ctx, identity.SerialHex(leaf.SerialNumber))
	if err != nil {
		return id, fmt.Errorf("unknown certificate serial: %w", err)
	}
	if c.RevokedAt != nil {
		return id, errors.New("certificate revoked")
	}
	if c.TenantID != id.TenantID || c.DeviceID != id.DeviceID {
		return id, errors.New("certificate identity does not match issuance record")
	}
	d, err := s.st.GetDevice(ctx, id.TenantID, id.DeviceID)
	if err != nil {
		return id, err
	}
	if d.RevokedAt != nil {
		return id, errors.New("device revoked")
	}
	return id, nil
}

// requireDevice authenticates a device by its client certificate. ...and
// again on every request, because HTTP keep-alive lets one handshake carry
// many requests: a revocation must cut off an already-open connection.
func (s *Server) requireDevice(next http.HandlerFunc) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS == nil || len(r.TLS.VerifiedChains) == 0 || len(r.TLS.PeerCertificates) == 0 {
			writeError(w, http.StatusUnauthorized, "client certificate required")
			return
		}
		id, err := s.checkDeviceCert(r.Context(), r.TLS.PeerCertificates[0])
		if err != nil {
			s.log.Warn("device auth rejected", "err", err, "remote", r.RemoteAddr)
			writeError(w, http.StatusUnauthorized, "device certificate not accepted")
			return
		}
		next(w, r.WithContext(context.WithValue(r.Context(), deviceKey, id)))
	})
}

// DeviceHandler returns the device API. It must be served with
// DeviceTLSConfig.
func (s *Server) DeviceHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/device/enroll", s.handleEnroll)
	dev := func(h http.HandlerFunc) http.Handler { return s.requireDevice(h) }
	mux.Handle("POST /v1/device/rotate", dev(s.handleRotate))
	mux.Handle("POST /v1/device/heartbeat", dev(s.handleHeartbeat))
	mux.Handle("GET /v1/device/config", dev(s.handleDeviceConfig))
	mux.Handle("POST /v1/device/config/reported", dev(s.handleReportConfig))
	mux.Handle("GET /v1/device/tuf/{file}", dev(s.handleTUFFile))
	mux.Handle("GET /v1/device/firmware/{name}", dev(s.handleFirmwareDownload))
	mux.Handle("POST /v1/device/rollouts/{rollout}/report", dev(s.handleRolloutReport))
	return s.logRequests("device", mux)
}

func deviceEntry(id identity.DeviceIdentity, action string, details map[string]string) audit.Entry {
	return audit.Entry{TenantID: id.TenantID, Actor: "device:" + id.DeviceID, ActorRole: "device", Action: action, Resource: id.DeviceID, Details: details}
}

// --- enrollment and rotation ---

func (s *Server) handleEnroll(w http.ResponseWriter, r *http.Request) {
	var req api.EnrollRequest
	if !readJSON(w, r, &req) {
		return
	}
	// Validate everything that does not need the token first, so a bad
	// request does not burn a valid one-time token.
	if err := identity.CheckEnrollmentTokenFormat(req.Token); err != nil {
		writeError(w, http.StatusUnauthorized, "invalid enrollment token")
		return
	}
	name, err := sanitizeName(req.Name, 64)
	if err != nil || name == "" {
		writeError(w, http.StatusBadRequest, "invalid device name")
		return
	}
	fw, err := sanitizeName(req.FirmwareVersion, 32)
	if err != nil || fw == "" {
		writeError(w, http.StatusBadRequest, "invalid firmware version")
		return
	}
	der, err := identity.ParseCSRPEM([]byte(req.CSRPEM))
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid CSR")
		return
	}
	csr, err := identity.ParseAndCheckCSR(der)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	now := s.now().UTC()
	// Atomic single use. Unknown, reused and expired tokens all produce
	// the same response so the endpoint is not an oracle.
	tok, err := s.st.ConsumeEnrollmentToken(r.Context(), identity.HashEnrollmentToken(req.Token), now)
	if err != nil {
		if errors.Is(err, store.ErrTokenInvalid) {
			writeError(w, http.StatusUnauthorized, "invalid enrollment token")
			return
		}
		s.storeError(w, r, err)
		return
	}

	// The tenant comes from the token record, never from the request.
	id := identity.DeviceIdentity{TenantID: tok.TenantID, DeviceID: newID("dev")}
	if err := s.st.CreateDevice(r.Context(), store.Device{ID: id.DeviceID, TenantID: id.TenantID, Name: name, FirmwareVersion: fw, CreatedAt: now}); err != nil {
		s.storeError(w, r, err)
		return
	}
	certDER, serial, notAfter, err := s.ca.IssueDeviceCert(csr, id, now, s.cfg.DeviceCertTTL)
	if err != nil {
		s.log.Error("issue cert", "err", err)
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}
	if err := s.st.PutCert(r.Context(), store.Cert{Serial: serial, TenantID: id.TenantID, DeviceID: id.DeviceID, NotBefore: now, NotAfter: notAfter}); err != nil {
		s.storeError(w, r, err)
		return
	}
	_ = s.auditAppend(r.Context(), deviceEntry(id, "device.enrolled", map[string]string{
		"name": name, "serial": serial, "token_created_by": tok.CreatedBy}))
	writeJSON(w, http.StatusCreated, api.EnrollResponse{TenantID: id.TenantID, DeviceID: id.DeviceID,
		CertPEM: string(identity.CertPEM(certDER)), NotAfter: notAfter})
}

// handleRotate issues a fresh certificate for a new key. The caller is
// authenticated by its current (unexpired, unrevoked) certificate and the
// new certificate carries the same identity. The old certificate stays
// valid until it expires; its short TTL bounds that window.
func (s *Server) handleRotate(w http.ResponseWriter, r *http.Request) {
	id := deviceFrom(r)
	var req api.RotateRequest
	if !readJSON(w, r, &req) {
		return
	}
	der, err := identity.ParseCSRPEM([]byte(req.CSRPEM))
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid CSR")
		return
	}
	csr, err := identity.ParseAndCheckCSR(der)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	now := s.now().UTC()
	certDER, serial, notAfter, err := s.ca.IssueDeviceCert(csr, id, now, s.cfg.DeviceCertTTL)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}
	if err := s.st.PutCert(r.Context(), store.Cert{Serial: serial, TenantID: id.TenantID, DeviceID: id.DeviceID, NotBefore: now, NotAfter: notAfter}); err != nil {
		s.storeError(w, r, err)
		return
	}
	_ = s.auditAppend(r.Context(), deviceEntry(id, "device.cert_rotated", map[string]string{
		"old_serial": identity.SerialHex(r.TLS.PeerCertificates[0].SerialNumber), "new_serial": serial}))
	writeJSON(w, http.StatusOK, api.RotateResponse{CertPEM: string(identity.CertPEM(certDER)), NotAfter: notAfter})
}

// --- heartbeat and config ---

func (s *Server) handleHeartbeat(w http.ResponseWriter, r *http.Request) {
	id := deviceFrom(r)
	var req api.HeartbeatRequest
	if !readJSON(w, r, &req) {
		return
	}
	fw, err := sanitizeName(req.FirmwareVersion, 32)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid firmware version")
		return
	}
	ctx := r.Context()
	if s.cfg.HeartbeatFlushInterval > 0 {
		s.hb.add(store.Heartbeat{TenantID: id.TenantID, DeviceID: id.DeviceID, FirmwareVersion: fw, At: s.now().UTC()})
	} else if err := s.st.RecordHeartbeat(ctx, id.TenantID, id.DeviceID, fw, s.now().UTC()); err != nil {
		s.storeError(w, r, err)
		return
	}
	cfg, err := s.st.GetDeviceConfig(ctx, id.TenantID, id.DeviceID)
	if err != nil {
		s.storeError(w, r, err)
		return
	}
	offer, err := s.updateOffer(ctx, id, fw)
	if err != nil {
		s.storeError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, api.HeartbeatResponse{ConfigVersion: cfg.DesiredVersion, Update: offer})
}

// updateOffer returns the update the device should install now, if any.
func (s *Server) updateOffer(ctx context.Context, id identity.DeviceIdentity, fw string) (*api.UpdateOffer, error) {
	ro, err := s.st.GetActiveRollout(ctx, id.TenantID)
	if errors.Is(err, store.ErrNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if fw == ro.FirmwareVersion || !rollout.InCohort(rollout.Bucket(ro.ID, id.DeviceID), ro.Stages[ro.CurrentStage]) {
		return nil, nil
	}
	// Once a device has reported for this rollout (success or failure) it
	// is not offered the same update again.
	if _, err := s.st.GetRolloutReport(ctx, id.TenantID, ro.ID, id.DeviceID); err == nil {
		return nil, nil
	} else if !errors.Is(err, store.ErrNotFound) {
		return nil, err
	}
	return &api.UpdateOffer{RolloutID: ro.ID, TargetName: ro.TargetName, FirmwareVersion: ro.FirmwareVersion}, nil
}

// handleDeviceConfig serves the desired config. With ?version=N&wait=S it
// long-polls: it returns as soon as the desired version exceeds N, or 204
// after S seconds.
func (s *Server) handleDeviceConfig(w http.ResponseWriter, r *http.Request) {
	id := deviceFrom(r)
	known, err := queryInt(r, "version", -1)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid version")
		return
	}
	waitS, err := queryInt(r, "wait", 0)
	if err != nil || waitS < 0 {
		writeError(w, http.StatusBadRequest, "invalid wait")
		return
	}
	wait := min(time.Duration(waitS)*time.Second, s.cfg.MaxLongPoll)

	// Subscribe before reading so a change between the read and the wait
	// is not missed.
	key := id.TenantID + "/" + id.DeviceID
	ch := s.notify.subscribe(key)
	defer s.notify.unsubscribe(key, ch)
	timer := time.NewTimer(wait)
	defer timer.Stop()
	for {
		c, err := s.st.GetDeviceConfig(r.Context(), id.TenantID, id.DeviceID)
		if err != nil {
			s.storeError(w, r, err)
			return
		}
		if c.DesiredVersion > known {
			writeJSON(w, http.StatusOK, api.DesiredConfig{Version: c.DesiredVersion, Desired: c.Desired})
			return
		}
		select {
		case <-ch:
		case <-timer.C:
			w.WriteHeader(http.StatusNoContent)
			return
		case <-r.Context().Done():
			return
		}
	}
}

func (s *Server) handleReportConfig(w http.ResponseWriter, r *http.Request) {
	id := deviceFrom(r)
	var req api.ReportConfigRequest
	if !readJSON(w, r, &req) {
		return
	}
	c, err := s.st.GetDeviceConfig(r.Context(), id.TenantID, id.DeviceID)
	if err != nil {
		s.storeError(w, r, err)
		return
	}
	if req.Version < 0 || req.Version > c.DesiredVersion {
		writeError(w, http.StatusBadRequest, "reported version is ahead of desired version")
		return
	}
	if err := s.st.SetReportedConfig(r.Context(), id.TenantID, id.DeviceID, req.Version, req.Reported, s.now().UTC()); err != nil {
		s.storeError(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// --- updates ---

func (s *Server) handleTUFFile(w http.ResponseWriter, r *http.Request) {
	file := r.PathValue("file")
	var role string
	var version int64
	switch file {
	case "timestamp.json":
		role = tuf.RoleTimestamp
	case "snapshot.json":
		role = tuf.RoleSnapshot
	case "targets.json":
		role = tuf.RoleTargets
	default:
		v, ok := strings.CutSuffix(file, ".root.json")
		n, err := strconv.ParseInt(v, 10, 64)
		if !ok || err != nil || n < 1 {
			writeError(w, http.StatusNotFound, "not found")
			return
		}
		role, version = tuf.RoleRoot, n
	}
	b, err := s.st.GetTUFMetadata(r.Context(), role, version)
	if err != nil {
		s.storeError(w, r, err)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write(b)
}

func (s *Server) handleFirmwareDownload(w http.ResponseWriter, r *http.Request) {
	img, err := s.st.GetFirmwareImage(r.Context(), r.PathValue("name"))
	if err != nil {
		s.storeError(w, r, err)
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Length", strconv.Itoa(len(img.Data)))
	_, _ = w.Write(img.Data)
}

func (s *Server) handleRolloutReport(w http.ResponseWriter, r *http.Request) {
	id := deviceFrom(r)
	var req api.RolloutReportRequest
	if !readJSON(w, r, &req) {
		return
	}
	ctx := r.Context()
	ro, err := s.st.GetRollout(ctx, id.TenantID, r.PathValue("rollout"))
	if err != nil {
		s.storeError(w, r, err)
		return
	}
	if ro.Status != store.RolloutActive {
		writeError(w, http.StatusConflict, "rollout is "+ro.Status)
		return
	}
	// Only devices that were actually offered the update may report, so a
	// device cannot skew another stage's statistics.
	if !rollout.InCohort(rollout.Bucket(ro.ID, id.DeviceID), ro.Stages[ro.CurrentStage]) {
		writeError(w, http.StatusForbidden, "device is not in the current rollout stage")
		return
	}
	detail, _ := sanitizeName(req.Detail, 256)
	fw, _ := sanitizeName(req.FirmwareVersion, 32)
	rep := store.RolloutReport{RolloutID: ro.ID, TenantID: id.TenantID, DeviceID: id.DeviceID, Stage: ro.CurrentStage,
		Success: req.Success, FirmwareVersion: fw, Detail: detail, ReportedAt: s.now().UTC()}
	if err := s.st.PutRolloutReport(ctx, rep); err != nil {
		s.storeError(w, r, err)
		return
	}
	if err := s.evaluateRollout(ctx, id.TenantID, ro.ID); err != nil {
		s.log.Error("evaluate rollout", "rollout", ro.ID, "err", err)
	}
	w.WriteHeader(http.StatusNoContent)
}
