package server_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/ubiiii/fleetgate/internal/api"
	"github.com/ubiiii/fleetgate/internal/authn"
	"github.com/ubiiii/fleetgate/internal/client"
	"github.com/ubiiii/fleetgate/internal/identity"
	"github.com/ubiiii/fleetgate/internal/testenv"
)

func post(t *testing.T, url, token, body string) (int, string) {
	t.Helper()
	req, _ := http.NewRequest(http.MethodPost, url, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b)
}

func TestPublicEndpoints(t *testing.T) {
	env := testenv.Start(t, testenv.Options{})
	resp, err := http.Get(env.AdminURL + "/healthz")
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("healthz: %v %v", resp, err)
	}
	resp.Body.Close()
	pub, err := client.New(env.AdminURL, "").AuditPublicKey(context.Background())
	if err != nil || !bytes.Equal(pub, env.AuditPub) {
		t.Fatalf("public key: %v", err)
	}
}

func TestRequestValidation(t *testing.T) {
	env := testenv.Start(t, testenv.Options{})
	ctx := context.Background()
	op := env.Token("ops", authn.RoleOperator, "")
	tests := []struct {
		name, path, token, body string
		want                    int
	}{
		{"unknown field rejected", "/v1/tenants", op, `{"name":"x","admin":true}`, 400},
		{"malformed JSON", "/v1/tenants", op, `{"name":`, 400},
		{"empty name", "/v1/tenants", op, `{"name":"  "}`, 400},
		{"control chars in name", "/v1/tenants", op, `{"name":"a\u0000b"}`, 400},
		{"no token", "/v1/tenants", "", `{"name":"x"}`, 401},
		{"ok", "/v1/tenants", op, `{"name":"Initech"}`, 201},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got, body := post(t, env.AdminURL+tc.path, tc.token, tc.body); got != tc.want {
				t.Fatalf("status %d (%s), want %d", got, body, tc.want)
			}
		})
	}

	ten, _ := env.Client("ops", authn.RoleOperator, "").CreateTenant(ctx, "T")
	admin := env.Client("a", authn.RoleTenantAdmin, ten.ID)
	for _, ttl := range []time.Duration{-time.Second, 25 * time.Hour} {
		if _, err := admin.CreateEnrollmentToken(ctx, ten.ID, ttl); client.StatusOf(err) != 400 {
			t.Fatalf("ttl %s: %v", ttl, err)
		}
	}
	for _, stages := range [][]int{{50, 10, 100}, {10, 50}} {
		_, err := admin.CreateRollout(ctx, ten.ID, api.CreateRolloutRequest{TargetName: "x", Stages: stages})
		if client.StatusOf(err) != 400 {
			t.Fatalf("stages %v: %v", stages, err)
		}
	}
}

// A malformed enrollment request must not consume the one-time token.
func TestBadEnrollmentDoesNotBurnToken(t *testing.T) {
	env := testenv.Start(t, testenv.Options{})
	ctx := context.Background()
	ten, _ := env.Client("ops", authn.RoleOperator, "").CreateTenant(ctx, "T")
	tok, err := env.Client("a", authn.RoleTenantAdmin, ten.ID).CreateEnrollmentToken(ctx, ten.ID, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	a := env.NewAgent("cam", "1.0.0", nil)
	// Bad CSR, valid token.
	body, _ := json.Marshal(api.EnrollRequest{Token: tok.Token, Name: "cam", FirmwareVersion: "1.0.0", CSRPEM: "garbage"})
	req, _ := http.NewRequest(http.MethodPost, env.DeviceURL+"/v1/device/enroll", bytes.NewReader(body))
	httpc := &http.Client{Transport: &http.Transport{TLSClientConfig: tlsConfig(t, env)}}
	resp, err := httpc.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 400 {
		t.Fatalf("bad CSR status %d", resp.StatusCode)
	}
	if err := a.Enroll(ctx, tok.Token); err != nil {
		t.Fatalf("token was burned by a rejected request: %v", err)
	}
}

func TestDeviceEndpointsRequireClientCert(t *testing.T) {
	env := testenv.Start(t, testenv.Options{})
	httpc := &http.Client{Transport: &http.Transport{TLSClientConfig: tlsConfig(t, env)}}
	for _, path := range []string{"/v1/device/heartbeat", "/v1/device/rotate", "/v1/device/config/reported"} {
		resp, err := httpc.Post(env.DeviceURL+path, "application/json", strings.NewReader(`{}`))
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != 401 {
			t.Fatalf("%s without client cert: %d", path, resp.StatusCode)
		}
	}
	for _, path := range []string{"/v1/device/config", "/v1/device/tuf/timestamp.json", "/v1/device/firmware/x"} {
		resp, err := httpc.Get(env.DeviceURL + path)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != 401 {
			t.Fatalf("%s without client cert: %d", path, resp.StatusCode)
		}
	}
}

func TestLongPollTimesOut(t *testing.T) {
	env := testenv.Start(t, testenv.Options{})
	ctx := context.Background()
	ten, _ := env.Client("ops", authn.RoleOperator, "").CreateTenant(ctx, "T")
	tok, _ := env.Client("a", authn.RoleTenantAdmin, ten.ID).CreateEnrollmentToken(ctx, ten.ID, time.Minute)
	a := env.NewAgent("cam", "1.0.0", nil)
	if err := a.Enroll(ctx, tok.Token); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	changed, err := a.PollConfig(ctx, time.Second)
	if err != nil || changed {
		t.Fatalf("changed=%v err=%v", changed, err)
	}
	if el := time.Since(start); el < 900*time.Millisecond || el > 3*time.Second {
		t.Fatalf("long-poll returned after %s, want ~1s", el)
	}
}

func TestCertIdentityIsServerChosen(t *testing.T) {
	// Covered in identity tests at the CA level; here verify the issued
	// cert's tenant matches the token's tenant end to end.
	env := testenv.Start(t, testenv.Options{})
	ctx := context.Background()
	ten, _ := env.Client("ops", authn.RoleOperator, "").CreateTenant(ctx, "T")
	tok, _ := env.Client("a", authn.RoleTenantAdmin, ten.ID).CreateEnrollmentToken(ctx, ten.ID, time.Minute)
	a := env.NewAgent("cam", "1.0.0", nil)
	if err := a.Enroll(ctx, tok.Token); err != nil {
		t.Fatal(err)
	}
	id, err := identity.IdentityFromCert(a.Certificate())
	if err != nil || id.TenantID != ten.ID || id.DeviceID != a.DeviceID() {
		t.Fatalf("identity %+v err=%v", id, err)
	}
}
