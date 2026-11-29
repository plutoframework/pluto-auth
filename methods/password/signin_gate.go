package password

import (
	"context"
	"errors"
	"time"
	"unicode/utf8"

	auth "github.com/plutoframework/pluto-auth"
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

// Verify is the early, advisory decision: it reads membership and policy
// through the gate's own SSOPolicies and records nothing. Service uses it to
// refuse before issuing and for recovery. It is NOT the issuance fence: an
// AccountStore evaluates Admit inside its own transaction instead, so a policy
// committed after Verify still cannot produce a session.
func (g *SignInGate) Verify(ctx context.Context, subject string) error {
	tenants, err := g.Memberships(ctx, subject)
	if err != nil {
		return err
	}

	_, err = g.Admit(ctx, subject, tenants, g.policies)

	return err
}

// Memberships asks the host for the subject's tenant keys and validates them.
// Stores call it BEFORE taking account locks so a slow host never holds one,
// then Fence re-reads it under the locks.
// An error, an invalid key or too many tenants fails closed.
func (g *SignInGate) Memberships(
	ctx context.Context,
	subject string,
) ([]string, error) {
	if ctx.Err() != nil || subject == "" {
		return nil, ErrPolicyUnavailable
	}

	tenants, err := g.membership.SubjectTenants(ctx, subject)
	if err != nil || len(tenants) > maxGateTenants {
		return nil, ErrPolicyUnavailable
	}

	unique := make([]string, 0, len(tenants))
	seen := make(map[string]struct{}, len(tenants))

	for _, tenant := range tenants {
		if !validTenantKey(tenant) {
			return nil, ErrPolicyUnavailable
		}

		if _, duplicate := seen[tenant]; !duplicate {
			seen[tenant] = struct{}{}
			unique = append(unique, tenant)
		}
	}

	return unique, nil
}

// Admit decides using the supplied policy reader, which a store passes bound to
// its issuance transaction so the read is serialized with policy writes and with
// session creation. It returns the tenants for which an exemption allowed the
// sign-in; the store records them with RecordExemptions only after commit.
// A nil return with no tenants means no SSO-required membership applied.
func (g *SignInGate) Admit(
	ctx context.Context,
	subject string,
	tenants []string,
	policies SSOPolicies,
) ([]string, error) {
	if ctx.Err() != nil || subject == "" || policies == nil {
		return nil, ErrPolicyUnavailable
	}

	var exempted []string

	for _, tenant := range tenants {
		required, err := policies.SSORequired(ctx, tenant)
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

// Fence is the issuance-fence decision. early is the membership read before
// the store took its account lock; policies is bound to the store's transaction
// and, once it has read a tenant's flag, keeps that tenant's policy stable until
// commit. Fence first admits early, then re-reads membership and admits every
// tenant that appeared since, so a subject added to an SSO-required tenant
// between the early read and the commit is refused instead of keeping a
// password session. A re-read failure fails closed. Tenants the subject left
// stay evaluated, which can only refuse more. It returns the tenants whose
// exemption allowed the sign-in.
func (g *SignInGate) Fence(
	ctx context.Context,
	subject string,
	early []string,
	policies SSOPolicies,
) ([]string, error) {
	exempted, err := g.Admit(ctx, subject, early, policies)
	if err != nil {
		return nil, err
	}

	current, err := g.Memberships(ctx, subject)
	if err != nil {
		return nil, err
	}

	known := make(map[string]struct{}, len(early))
	for _, tenant := range early {
		known[tenant] = struct{}{}
	}

	added := make([]string, 0, len(current))

	for _, tenant := range current {
		if _, seen := known[tenant]; !seen {
			added = append(added, tenant)
		}
	}

	more, err := g.Admit(ctx, subject, added, policies)
	if err != nil {
		return nil, err
	}

	return append(exempted, more...), nil
}

// RecordExemptions emits one EventSSOExemptSignIn per tenant. Stores call it
// after the session transaction commits, so an event always matches a session.
func (g *SignInGate) RecordExemptions(
	ctx context.Context,
	subject string,
	tenants []string,
) {
	for _, tenant := range tenants {
		g.events.Record(ctx, Event{
			Type: EventSSOExemptSignIn, Time: g.clock().UTC(),
			Actor: subject, Tenant: tenant,
		})
	}
}

// GatedStore is implemented by an AccountStore that evaluates the SignInGate
// inside its session-issuance fence (the transaction or lock that also guards
// credential version and account state). NewService requires it, with the very
// same gate, whenever LifecycleConfig.SignInGate is set: a gate that only ran
// before issuance would leave a window for a concurrent policy change.
type GatedStore interface {
	AccountStore

	// IssuanceGate returns the gate the store enforces, or nil.
	IssuanceGate() *SignInGate
}

// FencedIssuance reports whether a session create must pass the gate. OIDC is
// the SSO path itself; rotation (evidence present, no issuance deadline) only
// renews a session that was admitted when it was issued, and revocation or
// policy change never cancels an in-flight session.
func FencedIssuance(session auth.Session) bool {
	if session.Authentication.Primary == auth.MethodOIDC {
		return false
	}

	rotation := !session.Authentication.IsZero() &&
		session.IssuanceDeadline.IsZero()

	return !rotation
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
