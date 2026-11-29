package password

import (
	"context"
	"errors"
	"time"
	"unicode/utf8"
)

// Errors returned by SignInGate. Service never exposes them to callers:
// sign-in and recovery map them to the existing generic denial.
var (

	// ErrSSORequired means the subject belongs to a tenant that requires
	// single sign-on and no exemption applies.
	ErrSSORequired = errors.New("password: single sign-on required")

	// ErrPolicyUnavailable means membership or policy could not be read. The
	// gate fails closed: the caller must treat it as a denial.
	ErrPolicyUnavailable = errors.New("password: sign-in policy unavailable")
)

// EventSSOExemptSignIn records a local sign-in that was allowed only because
// the host exemption predicate returned true for a tenant that requires SSO.
const EventSSOExemptSignIn EventType = "password.signin.sso_exempt"

// EventType names an auth event. Values are stable and safe to match on.
type EventType string

// Event is a redacted audit record. It never carries passwords, tokens, email
// addresses or secrets. Actor is the authenticating subject and Tenant the
// tenant key whose policy applied.
type Event struct {
	Type   EventType
	Time   time.Time
	Actor  string
	Tenant string
}

// EventSink receives auth events synchronously. It must be concurrency safe,
// honor the context and handle its own delivery failure: Record cannot fail an
// authentication decision, so hosts that need durable audit should enqueue to
// their own outbox.
type EventSink interface {
	Record(context.Context, Event)
}

// TenantMembership is supplied by the host application, which owns
// membership. It returns the tenant keys the subject belongs to. This package
// never trusts client-supplied tenants; an error fails closed.
type TenantMembership interface {
	SubjectTenants(ctx context.Context, subject string) ([]string, error)
}

// SSOPolicies reads the per-tenant SSO-required flag. methods/oidc
// MemoryPolicies and stores/postgres/oidc PolicyStore satisfy it. An absent
// policy reads as false; an error fails closed.
type SSOPolicies interface {
	SSORequired(ctx context.Context, tenantKey string) (bool, error)
}

// SSOExemption is an optional host predicate for break-glass local sign-in.
// It returns true when the subject may keep password sign-in for the tenant.
// The host implements it with its own authorization (for example Pluto RBAC),
// so this package takes no authorization dependency. It must be fast, concurrency
// safe and must not panic.
type SSOExemption func(ctx context.Context, subject, tenantKey string) bool

// SignInGateConfig configures NewSignInGate. Exempt and Clock are optional;
// with no Exempt predicate no subject is exempt.
type SignInGateConfig struct {
	Membership TenantMembership
	Policies   SSOPolicies
	Events     EventSink
	Exempt     SSOExemption
	Clock      func() time.Time
}

// SignInGate refuses local password authentication for members of tenants that
// require SSO. Authentication still establishes identity only: membership and
// exemption decisions are the host's.
type SignInGate struct {
	membership TenantMembership
	policies   SSOPolicies
	events     EventSink
	exempt     SSOExemption
	clock      func() time.Time
}

// maxGateTenants bounds policy lookups per decision; more fails closed.
const (
	maxGateTenants = 256
	maxTenantKey   = 255
)

// NewSignInGate requires membership, policies and an event sink so that an
// exemption can never be used without an audit record.
func NewSignInGate(config SignInGateConfig) (*SignInGate, error) {
	if config.Membership == nil || config.Policies == nil ||
		config.Events == nil {
		return nil, ErrInvalidConfig
	}

	if config.Clock == nil {
		config.Clock = time.Now
	}

	return &SignInGate{
		membership: config.Membership,
		policies:   config.Policies,
		events:     config.Events,
		exempt:     config.Exempt,
		clock:      config.Clock,
	}, nil
}

// Check decides whether the subject may use local password authentication. It
// returns nil to allow, ErrSSORequired when a tenant requires SSO and the
// subject is not exempt there, and ErrPolicyUnavailable on any lookup failure.
// Every allowed exemption is recorded as an EventSSOExemptSignIn.
func (g *SignInGate) Check(ctx context.Context, subject string) error {
	exempted, err := g.evaluate(ctx, subject)
	if err != nil {
		return err
	}

	for _, tenant := range exempted {
		g.events.Record(ctx, Event{
			Type: EventSSOExemptSignIn, Time: g.clock().UTC(),
			Actor: subject, Tenant: tenant,
		})
	}

	return nil
}

// Verify is Check without recording events. Recovery and the post-issuance
// recheck use it so an exemption is recorded once, at sign-in.
func (g *SignInGate) Verify(ctx context.Context, subject string) error {
	_, err := g.evaluate(ctx, subject)

	return err
}

func (g *SignInGate) evaluate(
	ctx context.Context,
	subject string,
) ([]string, error) {
	if err := ctx.Err(); err != nil {
		return nil, ErrPolicyUnavailable
	}

	if subject == "" {
		return nil, ErrPolicyUnavailable
	}

	tenants, err := g.membership.SubjectTenants(ctx, subject)
	if err != nil || len(tenants) > maxGateTenants {
		return nil, ErrPolicyUnavailable
	}

	var (
		exempted []string
		seen     = make(map[string]struct{}, len(tenants))
	)

	for _, tenant := range tenants {
		if !validTenantKey(tenant) {
			return nil, ErrPolicyUnavailable
		}

		if _, duplicate := seen[tenant]; duplicate {
			continue
		}

		seen[tenant] = struct{}{}

		required, err := g.policies.SSORequired(ctx, tenant)
		if err != nil {
			return nil, ErrPolicyUnavailable
		}

		if !required {
			continue
		}

		if g.exempt == nil || !g.exempt(ctx, subject, tenant) {
			return nil, ErrSSORequired
		}

		exempted = append(exempted, tenant)
	}

	if ctx.Err() != nil {
		return nil, ErrPolicyUnavailable
	}

	return exempted, nil
}

func validTenantKey(key string) bool {
	if key == "" || len(key) > maxTenantKey || !utf8.ValidString(key) {
		return false
	}

	for _, r := range key {
		if r < 0x20 || r == 0x7f {
			return false
		}
	}

	return true
}
