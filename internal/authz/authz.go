// Package authz is fleetgate's single authorization layer. Every operator
// API handler calls Authorize before touching data; nothing else makes
// access decisions.
//
// Problem addressed: a support tool whose credential could read any
// customer's cameras (a 2021 breach of a cloud camera vendor exposed ~150k
// cameras across tenants this way). Here:
//
//   - The default is deny. An action not listed for a role is refused.
//   - Tenant roles only ever match their own tenant ID.
//   - The support role has no standing access to any tenant. It gains narrow,
//     read-only access to specific devices only through a break-glass grant
//     that a tenant admin approved and that has not expired. The decision
//     returns the grant ID so the caller can audit-log the access.
package authz

import (
	"context"
	"fmt"
	"slices"
	"time"

	"github.com/ubiiii/fleetgate/internal/authn"
	"github.com/ubiiii/fleetgate/internal/store"
)

// Action is an operation on a resource.
type Action string

// Actions.
const (
	TenantCreate      Action = "tenant.create"
	FirmwarePublish   Action = "firmware.publish"
	TenantRead        Action = "tenant.read"
	EnrollTokenCreate Action = "enrollment_token.create"
	DeviceList        Action = "device.list"
	DeviceRead        Action = "device.read"
	DeviceRevoke      Action = "device.revoke"
	ConfigRead        Action = "config.read"
	ConfigWrite       Action = "config.write"
	RolloutRead       Action = "rollout.read"
	RolloutWrite      Action = "rollout.write"
	BreakGlassRequest Action = "breakglass.request"
	BreakGlassRead    Action = "breakglass.read"
	BreakGlassDecide  Action = "breakglass.decide"
	AuditRead         Action = "audit.read"
)

// Resource identifies what an action targets.
type Resource struct {
	TenantID string
	DeviceID string // set for device-scoped actions
}

// Decision is the outcome of an authorization check.
type Decision struct {
	Allowed bool
	Reason  string
	// GrantID is set when access was allowed via a break-glass grant. The
	// caller must audit-log the access with it.
	GrantID string
}

func deny(format string, a ...any) Decision {
	return Decision{Reason: fmt.Sprintf(format, a...)}
}

// Global (non-tenant) actions per role.
var globalActions = map[string][]Action{
	authn.RoleOperator: {TenantCreate, FirmwarePublish},
}

// Tenant-scoped actions per tenant role.
var tenantActions = map[string][]Action{
	authn.RoleTenantAdmin: {
		TenantRead, EnrollTokenCreate, DeviceList, DeviceRead, DeviceRevoke,
		ConfigRead, ConfigWrite, RolloutRead, RolloutWrite,
		BreakGlassRead, BreakGlassDecide, AuditRead,
	},
	authn.RoleTenantViewer: {
		TenantRead, DeviceList, DeviceRead, ConfigRead, RolloutRead, BreakGlassRead, AuditRead,
	},
}

// supportGrantActions are the only actions a break-glass grant can unlock:
// read-only, and only for devices named in the grant. Notably absent:
// listing all devices, writing config, revoking, reading the audit log.
var supportGrantActions = []Action{DeviceRead, ConfigRead}

// GrantSource looks up a tenant's grants.
type GrantSource interface {
	ListGrants(ctx context.Context, tenantID string) ([]store.Grant, error)
}

// Authorizer makes access decisions.
type Authorizer struct {
	grants GrantSource
	now    func() time.Time
}

// New returns an Authorizer.
func New(grants GrantSource, now func() time.Time) *Authorizer {
	return &Authorizer{grants: grants, now: now}
}

// Authorize decides whether p may perform act on res. An error means the
// decision could not be made (e.g. store unavailable); callers must treat
// it as a denial (fail closed).
func (a *Authorizer) Authorize(ctx context.Context, p authn.Principal, act Action, res Resource) (Decision, error) {
	if slices.Contains(globalActions[p.Role], act) {
		return Decision{Allowed: true, Reason: "role " + p.Role}, nil
	}
	if res.TenantID == "" {
		return deny("action %s requires a tenant", act), nil
	}

	switch p.Role {
	case authn.RoleTenantAdmin, authn.RoleTenantViewer:
		// The one check that enforces tenant isolation for customer users.
		if p.TenantID == "" || p.TenantID != res.TenantID {
			return deny("principal belongs to a different tenant"), nil
		}
		if !slices.Contains(tenantActions[p.Role], act) {
			return deny("role %s may not %s", p.Role, act), nil
		}
		return Decision{Allowed: true, Reason: "role " + p.Role}, nil

	case authn.RoleSupport:
		if act == BreakGlassRequest {
			// Anyone in support may *ask*; asking grants nothing.
			return Decision{Allowed: true, Reason: "support may request break-glass"}, nil
		}
		return a.authorizeViaGrant(ctx, p, act, res)
	}
	return deny("role %s has no access", p.Role), nil
}

func (a *Authorizer) authorizeViaGrant(ctx context.Context, p authn.Principal, act Action, res Resource) (Decision, error) {
	if !slices.Contains(supportGrantActions, act) {
		return deny("break-glass grants never allow %s", act), nil
	}
	if res.DeviceID == "" {
		return deny("break-glass access is device-scoped"), nil
	}
	grants, err := a.grants.ListGrants(ctx, res.TenantID)
	if err != nil {
		return Decision{}, err
	}
	now := a.now()
	for _, g := range grants {
		// Grants are bound to the requesting engineer: one engineer's
		// approved grant cannot be used by a colleague.
		if g.TenantID != res.TenantID || g.Requester != p.Subject {
			continue
		}
		// Expiry is checked here, at every use, so a grant stops working
		// the moment it expires even if no background job has run.
		if !g.ActiveAt(now) {
			continue
		}
		if slices.Contains(g.DeviceIDs, res.DeviceID) {
			return Decision{Allowed: true, Reason: "break-glass grant " + g.ID, GrantID: g.ID}, nil
		}
	}
	return deny("no active break-glass grant covers this device"), nil
}
