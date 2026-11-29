package oidc

import (
	"context"
	"fmt"
	"time"
)

// Policy errors. ErrSSOUnavailable and ErrSSORequiredActive protect against
// locking a tenant out of every sign-in method.
var (
	ErrActorRequired = fmt.Errorf(
		"%w: acting subject required", ErrConfig)
	ErrSSOUnavailable = fmt.Errorf(
		"%w: SSO cannot be required without an enabled provider", ErrConfig)
	ErrSSORequiredActive = fmt.Errorf(
		"%w: clear the SSO-required policy first", ErrConfig)
)

// TenantPolicy is the per-tenant sign-in policy. It is stored next to the
// tenant's provider record under the same application tenant key but is a
// separate record, so it can be read without touching the sealed secret.
// A tenant that never had a policy reads as the zero policy: SSORequired is
// false and Version is 0.
type TenantPolicy struct {
	TenantKey   string    `json:"tenant_key"`
	SSORequired bool      `json:"sso_required"`
	Version     int64     `json:"version"`
	UpdatedAt   time.Time `json:"updated_at"`
}

// PolicyReader is the read side used at sign-in. It matches the SSOPolicies
// interface of methods/password, so a store plugs into both without either
// module importing the other. An absent policy reads as false. Callers must
// treat an error as "SSO required" (fail closed).
type PolicyReader interface {
	SSORequired(ctx context.Context, tenantKey string) (bool, error)
}

// PolicyAdmin manages tenant policies. Like ProviderAdmin it establishes no
// administrative authority: use TenantAdmin, which requires the acting subject
// and records an event, and authorize that subject in the application first.
// SetSSORequired(false) clears the requirement. Changing the policy does not
// revoke existing sessions; it applies to subsequent password sign-ins.
type PolicyAdmin interface {
	PolicyReader
	SetSSORequired(ctx context.Context, tenantKey string, required bool) (
		TenantPolicy, error)
	GetPolicy(ctx context.Context, tenantKey string) (TenantPolicy, error)
}
