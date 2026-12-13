package server

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/ubiiii/fleetgate/internal/api"
	"github.com/ubiiii/fleetgate/internal/authn"
	"github.com/ubiiii/fleetgate/internal/authz"
	"github.com/ubiiii/fleetgate/internal/identity"
	"github.com/ubiiii/fleetgate/internal/rollout"
	"github.com/ubiiii/fleetgate/internal/store"
	"github.com/ubiiii/fleetgate/internal/tuf"
)

// Limits on operator input.
const (
	maxFirmwareSize        = 64 << 20
	maxBreakGlassDuration  = time.Hour
	maxBreakGlassDevices   = 50
	minBreakGlassReasonLen = 10
	maxAuditPage           = 1000
	defaultEnrollTTL       = time.Hour
)

type ctxKey int

const principalKey ctxKey = iota

func principalFrom(r *http.Request) authn.Principal {
	p, _ := r.Context().Value(principalKey).(authn.Principal)
	return p
}

// AdminHandler returns the operator API.
func (s *Server) AdminHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { writeJSON(w, 200, map[string]string{"status": "ok"}) })
	// The audit checkpoint key is public: customers need it to verify.
	mux.HandleFunc("GET /v1/audit/public-key", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, 200, api.PublicKey{PublicKey: s.audit.PublicKey()})
	})

	auth := func(h http.HandlerFunc) http.Handler { return s.requireToken(h) }
	mux.Handle("POST /v1/tenants", auth(s.handleCreateTenant))
	mux.Handle("GET /v1/tenants/{tenant}", auth(s.handleGetTenant))
	mux.Handle("POST /v1/tenants/{tenant}/enrollment-tokens", auth(s.handleCreateEnrollmentToken))
	mux.Handle("GET /v1/tenants/{tenant}/devices", auth(s.handleListDevices))
	mux.Handle("GET /v1/tenants/{tenant}/devices/{device}", auth(s.handleGetDevice))
	mux.Handle("POST /v1/tenants/{tenant}/devices/{device}/revoke", auth(s.handleRevokeDevice))
	mux.Handle("GET /v1/tenants/{tenant}/devices/{device}/config", auth(s.handleGetConfig))
	mux.Handle("PUT /v1/tenants/{tenant}/devices/{device}/config", auth(s.handleSetConfig))

	mux.Handle("POST /v1/tuf/metadata", auth(s.handlePublishMetadata))
	mux.Handle("PUT /v1/firmware/{name}", auth(s.handleUploadFirmware))

	mux.Handle("POST /v1/tenants/{tenant}/rollouts", auth(s.handleCreateRollout))
	mux.Handle("GET /v1/tenants/{tenant}/rollouts", auth(s.handleListRollouts))
	mux.Handle("GET /v1/tenants/{tenant}/rollouts/{rollout}", auth(s.handleGetRollout))
	mux.Handle("POST /v1/tenants/{tenant}/rollouts/{rollout}/{op}", auth(s.handleRolloutOp))

	mux.Handle("POST /v1/tenants/{tenant}/breakglass", auth(s.handleRequestBreakGlass))
	mux.Handle("GET /v1/tenants/{tenant}/breakglass", auth(s.handleListBreakGlass))
	mux.Handle("GET /v1/tenants/{tenant}/breakglass/{grant}", auth(s.handleGetBreakGlass))
	mux.Handle("POST /v1/tenants/{tenant}/breakglass/{grant}/{op}", auth(s.handleDecideBreakGlass))

	mux.Handle("GET /v1/tenants/{tenant}/audit/entries", auth(s.handleAuditEntries))
	mux.Handle("GET /v1/tenants/{tenant}/audit/checkpoint", auth(s.handleAuditCheckpoint))
	mux.Handle("GET /v1/tenants/{tenant}/audit/proof/consistency", auth(s.handleConsistencyProof))
	mux.Handle("GET /v1/tenants/{tenant}/audit/proof/inclusion", auth(s.handleInclusionProof))
	return s.logRequests("admin", mux)
}

// requireToken authenticates the bearer token.
func (s *Server) requireToken(next http.HandlerFunc) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := r.Header.Get("Authorization")
		tok, ok := strings.CutPrefix(h, "Bearer ")
		if !ok {
			writeError(w, http.StatusUnauthorized, "missing bearer token")
			return
		}
		p, err := s.tokens.Verify(tok)
		if err != nil {
			writeError(w, http.StatusUnauthorized, "invalid token")
			return
		}
		next(w, r.WithContext(context.WithValue(r.Context(), principalKey, p)))
	})
}

// authorize runs the authorization layer. When access is granted through a
// break-glass grant, the access is audit-logged *before* any data is
// returned; if logging fails the request is refused (fail closed).
func (s *Server) authorize(w http.ResponseWriter, r *http.Request, act authz.Action, res authz.Resource) bool {
	p := principalFrom(r)
	d, err := s.authz.Authorize(r.Context(), p, act, res)
	if err != nil {
		s.log.Error("authorization error", "err", err)
		writeError(w, http.StatusInternalServerError, "authorization unavailable")
		return false
	}
	if !d.Allowed {
		s.log.Warn("access denied", "subject", p.Subject, "role", p.Role, "action", act,
			"tenant", res.TenantID, "device", res.DeviceID, "reason", d.Reason)
		writeError(w, http.StatusForbidden, "forbidden")
		return false
	}
	if d.GrantID != "" {
		e := principalEntry(p, res.TenantID, "support.access", res.DeviceID, map[string]string{"permission": string(act), "method": r.Method, "path": r.URL.Path})
		e.GrantID = d.GrantID
		if err := s.auditAppend(r.Context(), e); err != nil {
			writeError(w, http.StatusInternalServerError, "audit unavailable; access refused")
			return false
		}
	}
	return true
}

func tenantRes(r *http.Request) authz.Resource {
	return authz.Resource{TenantID: r.PathValue("tenant")}
}

func deviceRes(r *http.Request) authz.Resource {
	return authz.Resource{TenantID: r.PathValue("tenant"), DeviceID: r.PathValue("device")}
}

// --- tenants ---

func (s *Server) handleCreateTenant(w http.ResponseWriter, r *http.Request) {
	if !s.authorize(w, r, authz.TenantCreate, authz.Resource{}) {
		return
	}
	var req api.CreateTenantRequest
	if !readJSON(w, r, &req) {
		return
	}
	name, err := sanitizeName(req.Name, 128)
	if err != nil || name == "" {
		writeError(w, http.StatusBadRequest, "invalid tenant name")
		return
	}
	t := store.Tenant{ID: newID("ten"), Name: name, CreatedAt: s.now().UTC()}
	if err := s.st.CreateTenant(r.Context(), t); err != nil {
		s.storeError(w, r, err)
		return
	}
	_ = s.auditAppend(r.Context(), principalEntry(principalFrom(r), t.ID, "tenant.created", t.ID, map[string]string{"name": name}))
	writeJSON(w, http.StatusCreated, t)
}

func (s *Server) handleGetTenant(w http.ResponseWriter, r *http.Request) {
	if !s.authorize(w, r, authz.TenantRead, tenantRes(r)) {
		return
	}
	t, err := s.st.GetTenant(r.Context(), r.PathValue("tenant"))
	if err != nil {
		s.storeError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, t)
}

// --- enrollment ---

func (s *Server) handleCreateEnrollmentToken(w http.ResponseWriter, r *http.Request) {
	res := tenantRes(r)
	if !s.authorize(w, r, authz.EnrollTokenCreate, res) {
		return
	}
	var req api.CreateEnrollmentTokenRequest
	if !readJSON(w, r, &req) {
		return
	}
	ttl := defaultEnrollTTL
	if req.TTLSeconds != 0 {
		ttl = time.Duration(req.TTLSeconds) * time.Second
	}
	if ttl <= 0 || ttl > s.cfg.MaxEnrollmentTokenTTL {
		writeError(w, http.StatusBadRequest, fmt.Sprintf("ttl must be in (0, %s]", s.cfg.MaxEnrollmentTokenTTL))
		return
	}
	if _, err := s.st.GetTenant(r.Context(), res.TenantID); err != nil {
		s.storeError(w, r, err)
		return
	}
	tok, hash, err := identity.NewEnrollmentToken()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}
	now := s.now().UTC()
	p := principalFrom(r)
	et := store.EnrollmentToken{Hash: hash, TenantID: res.TenantID, CreatedBy: p.Subject, CreatedAt: now, ExpiresAt: now.Add(ttl)}
	if err := s.st.CreateEnrollmentToken(r.Context(), et); err != nil {
		s.storeError(w, r, err)
		return
	}
	// Log a short hash prefix as the token ID, never the token.
	_ = s.auditAppend(r.Context(), principalEntry(p, res.TenantID, "enrollment_token.created", "", map[string]string{
		"token_id": hex.EncodeToString(hash[:6]), "expires_at": et.ExpiresAt.Format(time.RFC3339)}))
	writeJSON(w, http.StatusCreated, api.EnrollmentToken{Token: tok, TenantID: res.TenantID, ExpiresAt: et.ExpiresAt, CACertPEM: string(s.ca.CertPEM)})
}

// --- devices ---

func (s *Server) handleListDevices(w http.ResponseWriter, r *http.Request) {
	res := tenantRes(r)
	if !s.authorize(w, r, authz.DeviceList, res) {
		return
	}
	devs, err := s.st.ListDevices(r.Context(), res.TenantID)
	if err != nil {
		s.storeError(w, r, err)
		return
	}
	if devs == nil {
		devs = []store.Device{}
	}
	writeJSON(w, http.StatusOK, devs)
}

func (s *Server) handleGetDevice(w http.ResponseWriter, r *http.Request) {
	res := deviceRes(r)
	if !s.authorize(w, r, authz.DeviceRead, res) {
		return
	}
	// The store lookup is scoped by tenant: a device ID that belongs to
	// another tenant is "not found" here.
	d, err := s.st.GetDevice(r.Context(), res.TenantID, res.DeviceID)
	if err != nil {
		s.storeError(w, r, err)
		return
	}
	certs, err := s.st.ListCerts(r.Context(), res.TenantID, res.DeviceID)
	if err != nil {
		s.storeError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, api.DeviceDetail{Device: d, Certs: certs})
}

func (s *Server) handleRevokeDevice(w http.ResponseWriter, r *http.Request) {
	res := deviceRes(r)
	if !s.authorize(w, r, authz.DeviceRevoke, res) {
		return
	}
	if err := s.st.RevokeDevice(r.Context(), res.TenantID, res.DeviceID, s.now().UTC()); err != nil {
		s.storeError(w, r, err)
		return
	}
	_ = s.auditAppend(r.Context(), principalEntry(principalFrom(r), res.TenantID, "device.revoked", res.DeviceID, nil))
	writeJSON(w, http.StatusOK, map[string]string{"status": "revoked"})
}

func (s *Server) handleGetConfig(w http.ResponseWriter, r *http.Request) {
	res := deviceRes(r)
	if !s.authorize(w, r, authz.ConfigRead, res) {
		return
	}
	c, err := s.st.GetDeviceConfig(r.Context(), res.TenantID, res.DeviceID)
	if err != nil {
		s.storeError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, api.DeviceConfigView{DeviceConfig: c, InSync: c.DesiredVersion == c.ReportedVersion})
}

func (s *Server) handleSetConfig(w http.ResponseWriter, r *http.Request) {
	res := deviceRes(r)
	if !s.authorize(w, r, authz.ConfigWrite, res) {
		return
	}
	var req api.SetConfigRequest
	if !readJSON(w, r, &req) {
		return
	}
	var obj map[string]any
	if err := json.Unmarshal(req.Desired, &obj); err != nil || obj == nil {
		writeError(w, http.StatusBadRequest, "desired must be a JSON object")
		return
	}
	c, err := s.st.SetDesiredConfig(r.Context(), res.TenantID, res.DeviceID, req.Desired, s.now().UTC())
	if err != nil {
		s.storeError(w, r, err)
		return
	}
	s.notify.notify(res.TenantID + "/" + res.DeviceID)
	_ = s.auditAppend(r.Context(), principalEntry(principalFrom(r), res.TenantID, "config.updated", res.DeviceID,
		map[string]string{"version": strconv.FormatInt(c.DesiredVersion, 10)}))
	writeJSON(w, http.StatusOK, api.DeviceConfigView{DeviceConfig: c, InSync: c.DesiredVersion == c.ReportedVersion})
}

// --- firmware publishing ---

// handlePublishMetadata accepts signed TUF metadata from the (offline)
// signing environment. fleetd does not need to trust it: devices verify
// every signature themselves. The server only refuses to go backwards, as
// an operator safety check.
func (s *Server) handlePublishMetadata(w http.ResponseWriter, r *http.Request) {
	if !s.authorize(w, r, authz.FirmwarePublish, authz.Resource{}) {
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, tuf.MaxTargetsSize))
	if err != nil {
		writeError(w, http.StatusBadRequest, "metadata too large")
		return
	}
	role, version, err := tuf.PeekVersion(body)
	if err != nil || version < 1 {
		writeError(w, http.StatusBadRequest, "not TUF metadata")
		return
	}
	if !slices.Contains([]string{tuf.RoleRoot, tuf.RoleTargets, tuf.RoleSnapshot, tuf.RoleTimestamp}, role) {
		writeError(w, http.StatusBadRequest, "unknown role")
		return
	}
	if role != tuf.RoleRoot {
		latest, err := s.st.GetTUFMetadata(r.Context(), role, 0)
		if err == nil {
			if _, cur, _ := tuf.PeekVersion(latest); version <= cur {
				writeError(w, http.StatusConflict, fmt.Sprintf("%s v%d is not newer than published v%d", role, version, cur))
				return
			}
		} else if !errors.Is(err, store.ErrNotFound) {
			s.storeError(w, r, err)
			return
		}
	}
	if err := s.st.PutTUFMetadata(r.Context(), role, version, body); err != nil {
		s.storeError(w, r, err)
		return
	}
	s.log.Info("tuf metadata published", "role", role, "version", version, "by", principalFrom(r).Subject)
	writeJSON(w, http.StatusCreated, map[string]any{"role": role, "version": version})
}

func (s *Server) handleUploadFirmware(w http.ResponseWriter, r *http.Request) {
	if !s.authorize(w, r, authz.FirmwarePublish, authz.Resource{}) {
		return
	}
	name := r.PathValue("name")
	if n, err := sanitizeName(name, 128); err != nil || n != name || name == "" || strings.ContainsAny(name, "/\\") {
		writeError(w, http.StatusBadRequest, "invalid firmware name")
		return
	}
	data, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxFirmwareSize))
	if err != nil {
		writeError(w, http.StatusBadRequest, "firmware too large")
		return
	}
	img := store.FirmwareImage{Name: name, Data: data, SHA256: tuf.SHA256Hex(data)}
	if err := s.st.PutFirmwareImage(r.Context(), img); err != nil {
		s.storeError(w, r, err)
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"name": name, "length": len(data), "sha256": img.SHA256})
}

// --- rollouts ---

func (s *Server) handleCreateRollout(w http.ResponseWriter, r *http.Request) {
	res := tenantRes(r)
	if !s.authorize(w, r, authz.RolloutWrite, res) {
		return
	}
	var req api.CreateRolloutRequest
	if !readJSON(w, r, &req) {
		return
	}
	if len(req.Stages) == 0 {
		req.Stages = []int{10, 50, 100}
	}
	if req.MinReports == 0 {
		req.MinReports = 3
	}
	if err := rollout.ValidateStages(req.Stages); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	pol := rollout.Policy{FailureThreshold: req.FailureThreshold, MinReports: req.MinReports}
	if err := pol.Validate(); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	fwVersion, err := s.targetFirmwareVersion(r.Context(), req.TargetName)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	now := s.now().UTC()
	p := principalFrom(r)
	ro := store.Rollout{ID: newID("ro"), TenantID: res.TenantID, TargetName: req.TargetName, FirmwareVersion: fwVersion,
		Stages: req.Stages, FailureThreshold: req.FailureThreshold, MinReports: req.MinReports,
		Status: store.RolloutActive, CreatedBy: p.Subject, CreatedAt: now, UpdatedAt: now}
	if err := s.st.CreateRollout(r.Context(), ro); err != nil {
		if errors.Is(err, store.ErrConflict) {
			writeError(w, http.StatusConflict, "tenant already has an active rollout")
			return
		}
		s.storeError(w, r, err)
		return
	}
	_ = s.auditAppend(r.Context(), principalEntry(p, res.TenantID, "rollout.created", ro.ID, map[string]string{
		"target": ro.TargetName, "firmware_version": fwVersion, "stages": fmt.Sprint(ro.Stages),
		"failure_threshold": strconv.FormatFloat(ro.FailureThreshold, 'f', -1, 64)}))
	// A first stage with zero devices advances immediately.
	if err := s.evaluateRollout(r.Context(), res.TenantID, ro.ID); err != nil {
		s.log.Error("evaluate rollout", "err", err)
	}
	s.writeRollout(w, r, res.TenantID, ro.ID, http.StatusCreated)
}

// targetFirmwareVersion looks the target up in the latest published targets
// metadata. This is a convenience lookup only; devices verify the signed
// metadata themselves.
func (s *Server) targetFirmwareVersion(ctx context.Context, name string) (string, error) {
	b, err := s.st.GetTUFMetadata(ctx, tuf.RoleTargets, 0)
	if err != nil {
		return "", errors.New("no targets metadata published")
	}
	var env tuf.Envelope
	var tg tuf.Targets
	if err := json.Unmarshal(b, &env); err != nil {
		return "", err
	}
	if err := json.Unmarshal(env.Signed, &tg); err != nil {
		return "", err
	}
	t, ok := tg.Targets[name]
	if !ok {
		return "", fmt.Errorf("target %q not in published targets metadata", name)
	}
	return t.Custom.FirmwareVersion, nil
}

func (s *Server) writeRollout(w http.ResponseWriter, r *http.Request, tenantID, id string, status int) {
	ro, err := s.st.GetRollout(r.Context(), tenantID, id)
	if err != nil {
		s.storeError(w, r, err)
		return
	}
	stats, err := s.stageStats(r.Context(), ro)
	if err != nil {
		s.storeError(w, r, err)
		return
	}
	writeJSON(w, status, api.RolloutView{Rollout: ro, StagePercent: ro.Stages[ro.CurrentStage],
		Cohort: stats.Cohort, Succeeded: stats.Succeeded, Failed: stats.Failed})
}

func (s *Server) handleListRollouts(w http.ResponseWriter, r *http.Request) {
	res := tenantRes(r)
	if !s.authorize(w, r, authz.RolloutRead, res) {
		return
	}
	ros, err := s.st.ListRollouts(r.Context(), res.TenantID)
	if err != nil {
		s.storeError(w, r, err)
		return
	}
	if ros == nil {
		ros = []store.Rollout{}
	}
	writeJSON(w, http.StatusOK, ros)
}

func (s *Server) handleGetRollout(w http.ResponseWriter, r *http.Request) {
	res := tenantRes(r)
	if !s.authorize(w, r, authz.RolloutRead, res) {
		return
	}
	s.writeRollout(w, r, res.TenantID, r.PathValue("rollout"), http.StatusOK)
}

// handleRolloutOp lets an admin manually advance or halt a rollout.
func (s *Server) handleRolloutOp(w http.ResponseWriter, r *http.Request) {
	res := tenantRes(r)
	if !s.authorize(w, r, authz.RolloutWrite, res) {
		return
	}
	id, op := r.PathValue("rollout"), r.PathValue("op")
	ro, err := s.st.GetRollout(r.Context(), res.TenantID, id)
	if err != nil {
		s.storeError(w, r, err)
		return
	}
	if ro.Status != store.RolloutActive {
		writeError(w, http.StatusConflict, "rollout is "+ro.Status)
		return
	}
	toStage, toStatus, reason := ro.CurrentStage, ro.Status, ""
	switch op {
	case "advance":
		if ro.CurrentStage == len(ro.Stages)-1 {
			toStatus, reason = store.RolloutCompleted, "manually completed"
		} else {
			toStage = ro.CurrentStage + 1
		}
	case "halt":
		toStatus, reason = store.RolloutHalted, "manually halted"
	default:
		writeError(w, http.StatusNotFound, "unknown operation")
		return
	}
	if err := s.st.UpdateRolloutState(r.Context(), res.TenantID, id, ro.CurrentStage, ro.Status, toStage, toStatus, reason, s.now().UTC()); err != nil {
		s.storeError(w, r, err)
		return
	}
	_ = s.auditAppend(r.Context(), principalEntry(principalFrom(r), res.TenantID, "rollout."+op, id,
		map[string]string{"stage": strconv.Itoa(toStage), "status": toStatus}))
	s.writeRollout(w, r, res.TenantID, id, http.StatusOK)
}

// --- break-glass ---

func grantView(g store.Grant, now time.Time) api.GrantView {
	state := g.Status
	if g.Status == store.GrantApproved {
		state = "active"
		if !g.ActiveAt(now) {
			state = "expired"
		}
	}
	return api.GrantView{Grant: g, State: state}
}

func (s *Server) handleRequestBreakGlass(w http.ResponseWriter, r *http.Request) {
	res := tenantRes(r)
	if !s.authorize(w, r, authz.BreakGlassRequest, res) {
		return
	}
	var req api.BreakGlassRequest
	if !readJSON(w, r, &req) {
		return
	}
	reason, err := sanitizeName(req.Reason, 500)
	if err != nil || len(reason) < minBreakGlassReasonLen {
		writeError(w, http.StatusBadRequest, fmt.Sprintf("reason must be %d-500 characters", minBreakGlassReasonLen))
		return
	}
	dur := time.Duration(req.DurationSeconds) * time.Second
	if dur <= 0 || dur > maxBreakGlassDuration {
		writeError(w, http.StatusBadRequest, fmt.Sprintf("duration must be in (0, %s]", maxBreakGlassDuration))
		return
	}
	if len(req.DeviceIDs) == 0 || len(req.DeviceIDs) > maxBreakGlassDevices {
		writeError(w, http.StatusBadRequest, fmt.Sprintf("between 1 and %d device IDs required", maxBreakGlassDevices))
		return
	}
	if _, err := s.st.GetTenant(r.Context(), res.TenantID); err != nil {
		s.storeError(w, r, err)
		return
	}
	slices.Sort(req.DeviceIDs)
	req.DeviceIDs = slices.Compact(req.DeviceIDs)
	p := principalFrom(r)
	g := store.Grant{ID: newID("bg"), TenantID: res.TenantID, Requester: p.Subject, Reason: reason,
		DeviceIDs: req.DeviceIDs, Duration: dur, Status: store.GrantPending, RequestedAt: s.now().UTC()}
	if err := s.st.CreateGrant(r.Context(), g); err != nil {
		s.storeError(w, r, err)
		return
	}
	e := principalEntry(p, res.TenantID, "breakglass.requested", "", map[string]string{
		"reason": reason, "devices": strings.Join(g.DeviceIDs, ","), "duration": dur.String()})
	e.GrantID = g.ID
	if err := s.auditAppend(r.Context(), e); err != nil {
		writeError(w, http.StatusInternalServerError, "audit unavailable")
		return
	}
	writeJSON(w, http.StatusCreated, grantView(g, s.now()))
}

func (s *Server) handleListBreakGlass(w http.ResponseWriter, r *http.Request) {
	res := tenantRes(r)
	if !s.authorize(w, r, authz.BreakGlassRead, res) {
		return
	}
	gs, err := s.st.ListGrants(r.Context(), res.TenantID)
	if err != nil {
		s.storeError(w, r, err)
		return
	}
	out := []api.GrantView{}
	for _, g := range gs {
		out = append(out, grantView(g, s.now()))
	}
	writeJSON(w, http.StatusOK, out)
}

// handleGetBreakGlass: tenant users may read any grant in their tenant; a
// support engineer may read only grants they requested (to see whether it
// was approved).
func (s *Server) handleGetBreakGlass(w http.ResponseWriter, r *http.Request) {
	res := tenantRes(r)
	p := principalFrom(r)
	if p.Role == authn.RoleSupport {
		g, err := s.st.GetGrant(r.Context(), res.TenantID, r.PathValue("grant"))
		if err != nil || g.Requester != p.Subject {
			writeError(w, http.StatusNotFound, "not found")
			return
		}
		writeJSON(w, http.StatusOK, grantView(g, s.now()))
		return
	}
	if !s.authorize(w, r, authz.BreakGlassRead, res) {
		return
	}
	g, err := s.st.GetGrant(r.Context(), res.TenantID, r.PathValue("grant"))
	if err != nil {
		s.storeError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, grantView(g, s.now()))
}

func (s *Server) handleDecideBreakGlass(w http.ResponseWriter, r *http.Request) {
	res := tenantRes(r)
	if !s.authorize(w, r, authz.BreakGlassDecide, res) {
		return
	}
	id, op := r.PathValue("grant"), r.PathValue("op")
	p := principalFrom(r)
	now := s.now().UTC()
	g, err := s.st.GetGrant(r.Context(), res.TenantID, id)
	if err != nil {
		s.storeError(w, r, err)
		return
	}
	var from, to string
	var expires *time.Time
	switch op {
	case "approve":
		from, to = store.GrantPending, store.GrantApproved
		// The clock starts at approval, not at request time.
		e := now.Add(g.Duration)
		expires = &e
	case "deny":
		from, to = store.GrantPending, store.GrantDenied
	case "revoke":
		from, to = store.GrantApproved, store.GrantRevoked
	default:
		writeError(w, http.StatusNotFound, "unknown operation")
		return
	}
	if err := s.st.DecideGrant(r.Context(), res.TenantID, id, from, to, p.Subject, now, expires); err != nil {
		if errors.Is(err, store.ErrConflict) {
			writeError(w, http.StatusConflict, "grant is not "+from)
			return
		}
		s.storeError(w, r, err)
		return
	}
	details := map[string]string{"requester": g.Requester}
	if expires != nil {
		details["expires_at"] = expires.Format(time.RFC3339)
	}
	e := principalEntry(p, res.TenantID, "breakglass."+to, "", details)
	e.GrantID = id
	_ = s.auditAppend(r.Context(), e)
	g, _ = s.st.GetGrant(r.Context(), res.TenantID, id)
	writeJSON(w, http.StatusOK, grantView(g, s.now()))
}

// --- audit ---

func queryInt(r *http.Request, name string, def int64) (int64, error) {
	v := r.URL.Query().Get(name)
	if v == "" {
		return def, nil
	}
	return strconv.ParseInt(v, 10, 64)
}

func (s *Server) handleAuditEntries(w http.ResponseWriter, r *http.Request) {
	res := tenantRes(r)
	if !s.authorize(w, r, authz.AuditRead, res) {
		return
	}
	start, err1 := queryInt(r, "start", 0)
	end, err2 := queryInt(r, "end", start+maxAuditPage)
	if err1 != nil || err2 != nil || start < 0 || end < start {
		writeError(w, http.StatusBadRequest, "invalid range")
		return
	}
	end = min(end, start+maxAuditPage)
	es, err := s.st.ListAuditEntries(r.Context(), res.TenantID, start, end)
	if err != nil {
		s.storeError(w, r, err)
		return
	}
	out := api.AuditEntries{Entries: []api.AuditEntry{}}
	for _, e := range es {
		out.Entries = append(out.Entries, api.AuditEntry{Index: e.Index, Data: e.Data})
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) handleAuditCheckpoint(w http.ResponseWriter, r *http.Request) {
	res := tenantRes(r)
	if !s.authorize(w, r, authz.AuditRead, res) {
		return
	}
	cp, err := s.audit.Checkpoint(r.Context(), res.TenantID)
	if err != nil {
		s.storeError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, cp)
}

func (s *Server) handleConsistencyProof(w http.ResponseWriter, r *http.Request) {
	res := tenantRes(r)
	if !s.authorize(w, r, authz.AuditRead, res) {
		return
	}
	from, err1 := queryInt(r, "from", -1)
	to, err2 := queryInt(r, "to", -1)
	if err1 != nil || err2 != nil {
		writeError(w, http.StatusBadRequest, "invalid range")
		return
	}
	proof, err := s.audit.ConsistencyProof(r.Context(), res.TenantID, from, to)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, api.Proof{Hashes: proof})
}

func (s *Server) handleInclusionProof(w http.ResponseWriter, r *http.Request) {
	res := tenantRes(r)
	if !s.authorize(w, r, authz.AuditRead, res) {
		return
	}
	index, err1 := queryInt(r, "index", -1)
	size, err2 := queryInt(r, "size", -1)
	if err1 != nil || err2 != nil {
		writeError(w, http.StatusBadRequest, "invalid parameters")
		return
	}
	proof, err := s.audit.InclusionProof(r.Context(), res.TenantID, index, size)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, api.Proof{Hashes: proof})
}

// RunCheckpointer signs a checkpoint for every tenant whose log grew, at the
// given interval, until ctx is done. Customers can then compare the
// checkpoints they fetch over time.
func (s *Server) RunCheckpointer(ctx context.Context, interval time.Duration) {
	t := time.NewTicker(interval)
	defer t.Stop()
	last := map[string]int64{}
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		tenants, err := s.st.ListTenants(ctx)
		if err != nil {
			s.log.Error("checkpointer: list tenants", "err", err)
			continue
		}
		for _, t := range tenants {
			id := t.ID
			size, err := s.st.AuditSize(ctx, id)
			if err != nil || size == last[id] {
				continue
			}
			if _, err := s.audit.Checkpoint(ctx, id); err != nil {
				s.log.Error("checkpointer", "tenant", id, "err", err)
				continue
			}
			last[id] = size
		}
	}
}
