package oidc

import (
	"context"
	"sync"
	"time"
)

// MemoryPolicies is an in-process PolicyAdmin for tests, examples and
// single-process development. Nothing survives restart; use
// stores/postgres/oidc PolicyStore in production.
type MemoryPolicies struct {
	clock func() time.Time

	mu       sync.Mutex
	policies map[string]TenantPolicy
}

var _ PolicyAdmin = (*MemoryPolicies)(nil)

func NewMemoryPolicies(clock func() time.Time) *MemoryPolicies {
	if clock == nil {
		clock = time.Now
	}

	return &MemoryPolicies{
		clock: clock, policies: make(map[string]TenantPolicy),
	}
}

func (m *MemoryPolicies) SetSSORequired(
	ctx context.Context,
	tenantKey string,
	required bool,
) (TenantPolicy, error) {
	if err := ValidateTenantKey(tenantKey); err != nil {
		return TenantPolicy{}, err
	}

	if err := ctx.Err(); err != nil {
		return TenantPolicy{}, err
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	policy := m.policies[tenantKey]
	policy.TenantKey, policy.SSORequired = tenantKey, required
	policy.Version++
	policy.UpdatedAt = m.clock().UTC().Truncate(time.Microsecond)
	m.policies[tenantKey] = policy

	return policy, nil
}

func (m *MemoryPolicies) GetPolicy(
	ctx context.Context,
	tenantKey string,
) (TenantPolicy, error) {
	if err := ValidateTenantKey(tenantKey); err != nil {
		return TenantPolicy{}, err
	}

	if err := ctx.Err(); err != nil {
		return TenantPolicy{}, err
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	policy, ok := m.policies[tenantKey]
	if !ok {
		return TenantPolicy{TenantKey: tenantKey}, nil
	}

	return policy, nil
}

func (m *MemoryPolicies) SSORequired(
	ctx context.Context,
	tenantKey string,
) (bool, error) {
	policy, err := m.GetPolicy(ctx, tenantKey)

	return policy.SSORequired, err
}
