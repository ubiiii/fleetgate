// Package client is a Go client for fleetd's operator API, used by fleetctl,
// loadsim and the end-to-end test.
package client

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/ubiiii/fleetgate/internal/api"
	"github.com/ubiiii/fleetgate/internal/audit"
	"github.com/ubiiii/fleetgate/internal/store"
)

// Client calls the operator API with one bearer token.
type Client struct {
	BaseURL string
	Token   string
	HTTP    *http.Client
}

// New returns a client.
func New(baseURL, token string) *Client {
	return &Client{BaseURL: strings.TrimRight(baseURL, "/"), Token: token, HTTP: &http.Client{Timeout: 60 * time.Second}}
}

// WithToken returns a copy of c that uses a different token.
func (c *Client) WithToken(token string) *Client {
	cp := *c
	cp.Token = token
	return &cp
}

// Error is a non-2xx API response.
type Error struct {
	Status int
	Msg    string
}

func (e *Error) Error() string { return fmt.Sprintf("HTTP %d: %s", e.Status, e.Msg) }

// StatusOf returns the HTTP status carried by err, or 0.
func StatusOf(err error) int {
	var e *Error
	if errors.As(err, &e) {
		return e.Status
	}
	return 0
}

func (c *Client) do(ctx context.Context, method, path string, in any, out any) error {
	var body io.Reader
	contentType := ""
	switch v := in.(type) {
	case nil:
	case []byte:
		body, contentType = bytes.NewReader(v), "application/octet-stream"
	default:
		b, err := json.Marshal(v)
		if err != nil {
			return err
		}
		body, contentType = bytes.NewReader(b), "application/json"
	}
	req, err := http.NewRequestWithContext(ctx, method, c.BaseURL+path, body)
	if err != nil {
		return err
	}
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	if c.Token != "" {
		req.Header.Set("Authorization", "Bearer "+c.Token)
	}
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		var e api.Error
		_ = json.NewDecoder(io.LimitReader(resp.Body, 4096)).Decode(&e)
		return &Error{Status: resp.StatusCode, Msg: e.Error}
	}
	if out != nil {
		return json.NewDecoder(io.LimitReader(resp.Body, 64<<20)).Decode(out)
	}
	return nil
}

func esc(s string) string { return url.PathEscape(s) }

// --- tenants, enrollment, devices ---

func (c *Client) CreateTenant(ctx context.Context, name string) (store.Tenant, error) {
	var t store.Tenant
	err := c.do(ctx, http.MethodPost, "/v1/tenants", api.CreateTenantRequest{Name: name}, &t)
	return t, err
}

func (c *Client) GetTenant(ctx context.Context, tenant string) (store.Tenant, error) {
	var t store.Tenant
	err := c.do(ctx, http.MethodGet, "/v1/tenants/"+esc(tenant), nil, &t)
	return t, err
}

func (c *Client) CreateEnrollmentToken(ctx context.Context, tenant string, ttl time.Duration) (api.EnrollmentToken, error) {
	var t api.EnrollmentToken
	err := c.do(ctx, http.MethodPost, "/v1/tenants/"+esc(tenant)+"/enrollment-tokens",
		api.CreateEnrollmentTokenRequest{TTLSeconds: int(ttl.Seconds())}, &t)
	return t, err
}

func (c *Client) ListDevices(ctx context.Context, tenant string) ([]store.Device, error) {
	var ds []store.Device
	err := c.do(ctx, http.MethodGet, "/v1/tenants/"+esc(tenant)+"/devices", nil, &ds)
	return ds, err
}

func (c *Client) GetDevice(ctx context.Context, tenant, device string) (api.DeviceDetail, error) {
	var d api.DeviceDetail
	err := c.do(ctx, http.MethodGet, "/v1/tenants/"+esc(tenant)+"/devices/"+esc(device), nil, &d)
	return d, err
}

func (c *Client) RevokeDevice(ctx context.Context, tenant, device string) error {
	return c.do(ctx, http.MethodPost, "/v1/tenants/"+esc(tenant)+"/devices/"+esc(device)+"/revoke", struct{}{}, nil)
}

func (c *Client) SetConfig(ctx context.Context, tenant, device string, desired json.RawMessage) (api.DeviceConfigView, error) {
	var v api.DeviceConfigView
	err := c.do(ctx, http.MethodPut, "/v1/tenants/"+esc(tenant)+"/devices/"+esc(device)+"/config", api.SetConfigRequest{Desired: desired}, &v)
	return v, err
}

func (c *Client) GetConfig(ctx context.Context, tenant, device string) (api.DeviceConfigView, error) {
	var v api.DeviceConfigView
	err := c.do(ctx, http.MethodGet, "/v1/tenants/"+esc(tenant)+"/devices/"+esc(device)+"/config", nil, &v)
	return v, err
}

// --- firmware ---

func (c *Client) PublishMetadata(ctx context.Context, signed []byte) error {
	return c.do(ctx, http.MethodPost, "/v1/tuf/metadata", signed, nil)
}

func (c *Client) UploadFirmware(ctx context.Context, name string, data []byte) error {
	return c.do(ctx, http.MethodPut, "/v1/firmware/"+esc(name), data, nil)
}

// --- rollouts ---

func (c *Client) CreateRollout(ctx context.Context, tenant string, req api.CreateRolloutRequest) (api.RolloutView, error) {
	var v api.RolloutView
	err := c.do(ctx, http.MethodPost, "/v1/tenants/"+esc(tenant)+"/rollouts", req, &v)
	return v, err
}

func (c *Client) GetRollout(ctx context.Context, tenant, id string) (api.RolloutView, error) {
	var v api.RolloutView
	err := c.do(ctx, http.MethodGet, "/v1/tenants/"+esc(tenant)+"/rollouts/"+esc(id), nil, &v)
	return v, err
}

func (c *Client) ListRollouts(ctx context.Context, tenant string) ([]store.Rollout, error) {
	var v []store.Rollout
	err := c.do(ctx, http.MethodGet, "/v1/tenants/"+esc(tenant)+"/rollouts", nil, &v)
	return v, err
}

// RolloutOp is "advance" or "halt".
func (c *Client) RolloutOp(ctx context.Context, tenant, id, op string) (api.RolloutView, error) {
	var v api.RolloutView
	err := c.do(ctx, http.MethodPost, "/v1/tenants/"+esc(tenant)+"/rollouts/"+esc(id)+"/"+esc(op), struct{}{}, &v)
	return v, err
}

// --- break-glass ---

func (c *Client) RequestBreakGlass(ctx context.Context, tenant string, req api.BreakGlassRequest) (api.GrantView, error) {
	var g api.GrantView
	err := c.do(ctx, http.MethodPost, "/v1/tenants/"+esc(tenant)+"/breakglass", req, &g)
	return g, err
}

func (c *Client) ListBreakGlass(ctx context.Context, tenant string) ([]api.GrantView, error) {
	var gs []api.GrantView
	err := c.do(ctx, http.MethodGet, "/v1/tenants/"+esc(tenant)+"/breakglass", nil, &gs)
	return gs, err
}

func (c *Client) GetBreakGlass(ctx context.Context, tenant, id string) (api.GrantView, error) {
	var g api.GrantView
	err := c.do(ctx, http.MethodGet, "/v1/tenants/"+esc(tenant)+"/breakglass/"+esc(id), nil, &g)
	return g, err
}

// DecideBreakGlass: op is "approve", "deny" or "revoke".
func (c *Client) DecideBreakGlass(ctx context.Context, tenant, id, op string) (api.GrantView, error) {
	var g api.GrantView
	err := c.do(ctx, http.MethodPost, "/v1/tenants/"+esc(tenant)+"/breakglass/"+esc(id)+"/"+esc(op), struct{}{}, &g)
	return g, err
}

// --- audit ---

func (c *Client) AuditPublicKey(ctx context.Context) (ed25519.PublicKey, error) {
	var pk api.PublicKey
	if err := c.do(ctx, http.MethodGet, "/v1/audit/public-key", nil, &pk); err != nil {
		return nil, err
	}
	if len(pk.PublicKey) != ed25519.PublicKeySize {
		return nil, errors.New("malformed audit public key")
	}
	return ed25519.PublicKey(pk.PublicKey), nil
}

func (c *Client) AuditCheckpoint(ctx context.Context, tenant string) (audit.Checkpoint, error) {
	var cp audit.Checkpoint
	err := c.do(ctx, http.MethodGet, "/v1/tenants/"+esc(tenant)+"/audit/checkpoint", nil, &cp)
	return cp, err
}

func (c *Client) AuditEntries(ctx context.Context, tenant string, start, end int64) ([]api.AuditEntry, error) {
	var out api.AuditEntries
	err := c.do(ctx, http.MethodGet, fmt.Sprintf("/v1/tenants/%s/audit/entries?start=%d&end=%d", esc(tenant), start, end), nil, &out)
	return out.Entries, err
}

func (c *Client) ConsistencyProof(ctx context.Context, tenant string, from, to int64) ([][]byte, error) {
	var p api.Proof
	err := c.do(ctx, http.MethodGet, fmt.Sprintf("/v1/tenants/%s/audit/proof/consistency?from=%d&to=%d", esc(tenant), from, to), nil, &p)
	return p.Hashes, err
}

func (c *Client) InclusionProof(ctx context.Context, tenant string, index, size int64) ([][]byte, error) {
	var p api.Proof
	err := c.do(ctx, http.MethodGet, fmt.Sprintf("/v1/tenants/%s/audit/proof/inclusion?index=%d&size=%d", esc(tenant), index, size), nil, &p)
	return p.Hashes, err
}

// AuditVerification is the result of VerifyAudit.
type AuditVerification struct {
	Checkpoint audit.Checkpoint
	Entries    []audit.Entry
	// ConsistentWithPrevious is true when a previously saved checkpoint was
	// supplied and the new one provably extends it.
	ConsistentWithPrevious bool
}

// VerifyAudit fetches a fresh signed checkpoint and every entry it covers,
// checks that the entries hash to the signed root, and - if prev (a
// checkpoint the customer saved earlier) is given - checks that the log is
// an append-only extension of prev. pub must be obtained out of band (or
// pinned on first use) for the check to mean anything.
func (c *Client) VerifyAudit(ctx context.Context, tenant string, pub ed25519.PublicKey, prev *audit.Checkpoint) (AuditVerification, error) {
	cp, err := c.AuditCheckpoint(ctx, tenant)
	if err != nil {
		return AuditVerification{}, err
	}
	if cp.TenantID != tenant {
		return AuditVerification{}, fmt.Errorf("checkpoint is for tenant %q, not %q", cp.TenantID, tenant)
	}
	if err := cp.Verify(pub); err != nil {
		return AuditVerification{}, err
	}
	var data [][]byte
	for start := int64(0); start < cp.Size; {
		page, err := c.AuditEntries(ctx, tenant, start, cp.Size)
		if err != nil {
			return AuditVerification{}, err
		}
		if len(page) == 0 {
			return AuditVerification{}, fmt.Errorf("server returned no entries at index %d of %d", start, cp.Size)
		}
		for _, e := range page {
			if e.Index != start {
				return AuditVerification{}, fmt.Errorf("entry index %d out of order (want %d)", e.Index, start)
			}
			data = append(data, e.Data)
			start++
		}
	}
	entries, err := audit.VerifyEntries(cp, pub, data)
	if err != nil {
		return AuditVerification{}, err
	}
	res := AuditVerification{Checkpoint: cp, Entries: entries}
	if prev != nil {
		proof, err := c.ConsistencyProof(ctx, tenant, prev.Size, cp.Size)
		if err != nil {
			return res, fmt.Errorf("fetch consistency proof: %w", err)
		}
		if err := audit.VerifyConsistency(*prev, cp, pub, proof); err != nil {
			return res, err
		}
		res.ConsistentWithPrevious = true
	}
	return res, nil
}
