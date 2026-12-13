package authz

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/ubiiii/fleetgate/internal/authn"
	"github.com/ubiiii/fleetgate/internal/store"
)

type fakeGrants struct {
	grants []store.Grant
	err    error
}

func (f fakeGrants) ListGrants(_ context.Context, tenantID string) ([]store.Grant, error) {
	var out []store.Grant
	for _, g := range f.grants {
		if g.TenantID == tenantID {
			out = append(out, g)
		}
	}
	return out, f.err
}

var (
	t0       = time.Date(2026, 4, 1, 10, 0, 0, 0, time.UTC)
	adminA   = authn.Principal{Subject: "alice", Role: authn.RoleTenantAdmin, TenantID: "A"}
	viewerA  = authn.Principal{Subject: "vic", Role: authn.RoleTenantViewer, TenantID: "A"}
	adminB   = authn.Principal{Subject: "bob", Role: authn.RoleTenantAdmin, TenantID: "B"}
	support  = authn.Principal{Subject: "sam", Role: authn.RoleSupport}
	support2 = authn.Principal{Subject: "sue", Role: authn.RoleSupport}
	operator = authn.Principal{Subject: "ops", Role: authn.RoleOperator}
)

func approvedGrant(expires time.Time) store.Grant {
	return store.Grant{ID: "g1", TenantID: "A", Requester: "sam", DeviceIDs: []string{"cam-1"},
		Status: store.GrantApproved, ExpiresAt: &expires}
}

func TestAuthorizeMatrix(t *testing.T) {
	now := t0
	exp := t0.Add(30 * time.Minute)
	grants := fakeGrants{grants: []store.Grant{
		approvedGrant(exp),
		{ID: "g-pending", TenantID: "A", Requester: "sam", DeviceIDs: []string{"cam-2"}, Status: store.GrantPending},
	}}
	az := New(grants, func() time.Time { return now })

	devA1 := Resource{TenantID: "A", DeviceID: "cam-1"}
	devA2 := Resource{TenantID: "A", DeviceID: "cam-2"}
	tenA := Resource{TenantID: "A"}
	tenB := Resource{TenantID: "B", DeviceID: "cam-1"}

	tests := []struct {
		name  string
		p     authn.Principal
		act   Action
		res   Resource
		allow bool
		grant string
	}{
		// Tenant isolation.
		{"admin A reads own device", adminA, DeviceRead, devA1, true, ""},
		{"admin A reads tenant B device", adminA, DeviceRead, tenB, false, ""},
		{"admin B reads tenant A device", adminB, DeviceRead, devA1, false, ""},
		{"admin A audit own", adminA, AuditRead, tenA, true, ""},
		{"admin B audit A", adminB, AuditRead, tenA, false, ""},
		{"admin A decides own grants", adminA, BreakGlassDecide, tenA, true, ""},
		{"admin B decides A grants", adminB, BreakGlassDecide, tenA, false, ""},
		// Viewer is read-only.
		{"viewer reads", viewerA, DeviceRead, devA1, true, ""},
		{"viewer writes config", viewerA, ConfigWrite, devA1, false, ""},
		{"viewer revokes", viewerA, DeviceRevoke, devA1, false, ""},
		{"viewer approves break-glass", viewerA, BreakGlassDecide, tenA, false, ""},
		{"viewer mints enrollment token", viewerA, EnrollTokenCreate, tenA, false, ""},
		// Operator: global actions only, no tenant data.
		{"operator creates tenant", operator, TenantCreate, Resource{}, true, ""},
		{"operator publishes firmware", operator, FirmwarePublish, Resource{}, true, ""},
		{"operator reads device", operator, DeviceRead, devA1, false, ""},
		{"operator reads audit", operator, AuditRead, tenA, false, ""},
		{"admin creates tenant", adminA, TenantCreate, Resource{}, false, ""},
		{"admin publishes firmware", adminA, FirmwarePublish, Resource{}, false, ""},
		// Support: default deny, grant-scoped read only.
		{"support requests", support, BreakGlassRequest, tenA, true, ""},
		{"support reads granted device", support, DeviceRead, devA1, true, "g1"},
		{"support reads granted device config", support, ConfigRead, devA1, true, "g1"},
		{"support reads ungranted device", support, DeviceRead, devA2, false, ""},
		{"support lists devices", support, DeviceList, tenA, false, ""},
		{"support writes config with grant", support, ConfigWrite, devA1, false, ""},
		{"support revokes with grant", support, DeviceRevoke, devA1, false, ""},
		{"support reads audit", support, AuditRead, tenA, false, ""},
		{"support approves own grant", support, BreakGlassDecide, tenA, false, ""},
		{"support uses grant in other tenant", support, DeviceRead, tenB, false, ""},
		{"colleague uses sam's grant", support2, DeviceRead, devA1, false, ""},
		// Malformed principals.
		{"tenant role without tenant", authn.Principal{Subject: "x", Role: authn.RoleTenantAdmin}, DeviceRead, devA1, false, ""},
		{"unknown role", authn.Principal{Subject: "x", Role: "root"}, DeviceRead, devA1, false, ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			d, err := az.Authorize(context.Background(), tc.p, tc.act, tc.res)
			if err != nil {
				t.Fatal(err)
			}
			if d.Allowed != tc.allow || d.GrantID != tc.grant {
				t.Fatalf("got allowed=%v grant=%q (%s), want allowed=%v grant=%q", d.Allowed, d.GrantID, d.Reason, tc.allow, tc.grant)
			}
		})
	}
}

func TestGrantLifecycle(t *testing.T) {
	now := t0
	exp := t0.Add(time.Hour)
	g := approvedGrant(exp)
	src := &fakeGrants{grants: []store.Grant{g}}
	az := New(src, func() time.Time { return now })
	res := Resource{TenantID: "A", DeviceID: "cam-1"}

	check := func(want bool) {
		t.Helper()
		d, err := az.Authorize(context.Background(), support, DeviceRead, res)
		if err != nil || d.Allowed != want {
			t.Fatalf("at %s: allowed=%v err=%v, want %v", now.Sub(t0), d.Allowed, err, want)
		}
	}
	check(true)
	now = exp.Add(-time.Second)
	check(true)
	now = exp // expiry is exclusive
	check(false)

	now = t0
	src.grants[0].Status = store.GrantRevoked
	check(false)
	src.grants[0].Status = store.GrantDenied
	check(false)
	src.grants[0].Status = store.GrantPending
	check(false)
}

func TestFailClosedOnStoreError(t *testing.T) {
	az := New(fakeGrants{err: errors.New("db down")}, func() time.Time { return t0 })
	d, err := az.Authorize(context.Background(), support, DeviceRead, Resource{TenantID: "A", DeviceID: "cam-1"})
	if err == nil || d.Allowed {
		t.Fatalf("store error: allowed=%v err=%v", d.Allowed, err)
	}
}
