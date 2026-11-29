package oidcpostgres

import (
	"context"
	"errors"
	"time"

	"github.com/plutoframework/pluto-auth/methods/oidc"
	"github.com/plutoframework/pluto-auth/stores/postgres"
	"github.com/plutoframework/pluto-auth/stores/postgres/internal/db"

	"github.com/jackc/pgx/v5"
)

// PolicyStore persists per-tenant sign-in policy on migration 008 (see
// postgres.TenantPoliciesSchema). It implements oidc.PolicyAdmin and so also
// the SSORequired reader that methods/password consumes. The table sits next
// to migration 007's providers under the same tenant key but has no foreign
// key, so clearing a policy never touches a provider. No DDL runs at
// construction.
type PolicyStore struct {
	queries *db.Queries
	clock   func() time.Time
}

var _ oidc.PolicyAdmin = (*PolicyStore)(nil)

func NewPolicies(database postgres.DBTX) (*PolicyStore, error) {
	if database == nil {
		return nil, oidc.ErrConfig
	}

	return &PolicyStore{queries: db.New(database), clock: time.Now}, nil
}

func policyFrom(row db.PlutoAuthTenantPolicy) oidc.TenantPolicy {
	return oidc.TenantPolicy{
		TenantKey:   row.TenantKey,
		SSORequired: row.SsoRequired,
		Version:     row.Version,
		UpdatedAt:   row.UpdatedAt.UTC(),
	}
}

// SetSSORequired upserts the flag atomically; every call bumps the version.
func (s *PolicyStore) SetSSORequired(
	ctx context.Context,
	tenantKey string,
	required bool,
) (oidc.TenantPolicy, error) {
	if err := oidc.ValidateTenantKey(tenantKey); err != nil {
		return oidc.TenantPolicy{}, err
	}

	row, err := s.queries.SetTenantSSORequired(
		ctx, db.SetTenantSSORequiredParams{
			TenantKey: tenantKey, SsoRequired: required,
			NowAt: s.clock().UTC().Truncate(time.Microsecond),
		})
	if err != nil {
		return oidc.TenantPolicy{}, err
	}

	return policyFrom(row), nil
}

// GetPolicy returns the zero policy for a tenant with no row.
func (s *PolicyStore) GetPolicy(
	ctx context.Context,
	tenantKey string,
) (oidc.TenantPolicy, error) {
	if err := oidc.ValidateTenantKey(tenantKey); err != nil {
		return oidc.TenantPolicy{}, err
	}

	row, err := s.queries.GetTenantPolicy(ctx, tenantKey)
	if errors.Is(err, pgx.ErrNoRows) {
		return oidc.TenantPolicy{TenantKey: tenantKey}, nil
	}

	if err != nil {
		return oidc.TenantPolicy{}, err
	}

	return policyFrom(row), nil
}

// SSORequired reads the flag at sign-in. Any error must be treated by the
// caller as "SSO required".
func (s *PolicyStore) SSORequired(
	ctx context.Context,
	tenantKey string,
) (bool, error) {
	policy, err := s.GetPolicy(ctx, tenantKey)

	return policy.SSORequired, err
}
