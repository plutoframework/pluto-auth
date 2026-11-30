package postgres

import (
	"context"
	"errors"
	"time"

	auth "github.com/plutoframework/pluto-auth"
	"github.com/plutoframework/pluto-auth/methods/password"
	"github.com/plutoframework/pluto-auth/stores/postgres/internal/db"

	"github.com/jackc/pgx/v5"
)

// LocalOption configures NewLocal.
type LocalOption func(*LocalStore) error

// WithSignInGate makes the store enforce the per-tenant SSO-required policy
// inside its own transactions: password-primary session issuance and password
// reset. Pass the same gate in password.LifecycleConfig.SignInGate; NewService
// verifies that. The policy table is migration 008 (TenantPoliciesSchema).
func WithSignInGate(gate *password.SignInGate) LocalOption {
	return func(s *LocalStore) error {
		if gate == nil {
			return auth.ErrInvalidConfig
		}

		s.gate = gate

		return nil
	}
}

// IssuanceGate implements password.GatedStore. It is nil without a gate.
func (s *LocalStore) IssuanceGate() *password.SignInGate { return s.gate }

// Admission is one prepared gate decision. A nil *Admission (no gate
// configured) admits everything, so callers need no special case.
type Admission struct {
	gate     *password.SignInGate
	subject  string
	tenants  []string
	exempted []string
}

// PrepareAdmission asks the host for the subject's tenants. Call it BEFORE the
// transaction begins so a slow directory never holds an account lock, then call
// Admit after taking the account lock. A lookup failure fails closed.
func (s *LocalStore) PrepareAdmission(
	ctx context.Context,
	subject string,
) (*Admission, error) {
	if s.gate == nil {
		return nil, nil //nolint:nilnil // nil means no gate is configured
	}

	tenants, err := s.gate.Memberships(ctx, subject)
	if err != nil {
		return nil, err
	}

	return &Admission{gate: s.gate, subject: subject, tenants: tenants}, nil
}

// Admit evaluates the policy inside the transaction q is bound to, after the
// caller took its account lock. For each tenant it takes the tenant's shared
// advisory lock for the rest of the transaction, then reads the flag. Policy
// writers take the same lock exclusively, so every policy commit either
// precedes this read and is seen, or waits until this transaction (and its
// session row) commits. A missing policy row is covered too, which row locks
// alone could not do. Writers hold one lock and never wait for another, so no
// lock cycle exists. Membership is re-read here, under the locks, and tenants
// added since PrepareAdmission are locked and evaluated too (the host lookup
// therefore runs inside the transaction once more; see SignInGate.Fence).
// Returns password.ErrSSORequired or password.ErrPolicyUnavailable; the caller
// maps them to its denial.
func (a *Admission) Admit(ctx context.Context, q *db.Queries) error {
	if a == nil {
		return nil
	}

	exempted, err := a.gate.Fence(
		ctx, a.subject, a.tenants, txPolicies{queries: q})
	if err != nil {
		return err
	}

	a.exempted = exempted

	return nil
}

// Committed records exemption events. Call it only after the transaction that
// issued the session committed, so an event always matches a session.
func (a *Admission) Committed(ctx context.Context) {
	if a != nil && len(a.exempted) > 0 {
		a.gate.RecordExemptions(ctx, a.subject, a.exempted)
	}
}

// txPolicies reads the flag through the issuance transaction.
type txPolicies struct{ queries *db.Queries }

func (p txPolicies) SSORequired(
	ctx context.Context,
	tenantKey string,
) (bool, error) {
	if err := p.queries.LockTenantPolicyShared(ctx, tenantKey); err != nil {
		return false, err
	}

	row, err := p.queries.GetTenantPolicy(ctx, tenantKey)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}

	if err != nil {
		return false, err
	}

	return row.SsoRequired, nil
}

// admissionError maps a gate refusal to the store's generic denial. SSO refusal
// is indistinguishable from a bad credential; a failed lookup stays an error so
// the caller fails closed and operators can see the outage.
func admissionError(err, denied error) error {
	if errors.Is(err, password.ErrSSORequired) {
		return denied
	}

	return err
}

// prepareReset resolves the account of a recovery challenge before the
// transaction, so the first host membership lookup happens outside any lock.
func (s *LocalStore) prepareReset(
	ctx context.Context,
	digest auth.Digest,
	now time.Time,
) (*Admission, error) {
	if s.gate == nil {
		return nil, nil //nolint:nilnil // nil means no gate is configured
	}

	account, err := challengeAccount(
		ctx, s.queries, password.RecoverPassword, digest, now)
	if err != nil {
		return nil, err
	}

	return s.PrepareAdmission(ctx, account.ID)
}
