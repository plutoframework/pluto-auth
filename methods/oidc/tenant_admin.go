package oidc

import (
	"context"
	"time"
)

// TenantAdminConfig configures NewTenantAdmin. All fields except Clock are
// required, so an administrative change can never skip its audit event.
type TenantAdminConfig struct {
	Providers ProviderAdmin
	Policies  PolicyAdmin
	Events    EventSink
	Clock     func() time.Time
}

// TenantAdmin is the audited per-tenant administration API. Every mutation
// takes the acting subject explicitly and records an Event carrying that
// actor and the tenant key after the change commits. The application must
// authenticate and authorize the actor (for example with Pluto RBAC) before
// calling; this package establishes no administrative authority and never
// trusts a client-supplied actor or tenant.
//
// TenantAdmin also guards against self-lockout: SSO cannot be required
// without an enabled provider, and a provider cannot be deleted while SSO is
// required. These two-step checks are not atomic with concurrent changes by
// another administrator; the host break-glass exemption is the recovery path.
type TenantAdmin struct {
	providers ProviderAdmin
	policies  PolicyAdmin
	events    EventSink
	clock     func() time.Time
}

func NewTenantAdmin(config TenantAdminConfig) (*TenantAdmin, error) {
	if config.Providers == nil || config.Policies == nil ||
		config.Events == nil {
		return nil, ErrConfig
	}

	if config.Clock == nil {
		config.Clock = time.Now
	}

	return &TenantAdmin{
		providers: config.Providers, policies: config.Policies,
		events: config.Events, clock: config.Clock,
	}, nil
}

func (a *TenantAdmin) record(
	ctx context.Context,
	kind EventType,
	actor, tenant, resource, change string,
) {
	a.events.Record(ctx, Event{
		Type: kind, Time: a.clock().UTC(), Actor: actor, Tenant: tenant,
		Resource: resource, Change: change,
	})
}

func (a *TenantAdmin) CreateProvider(
	ctx context.Context,
	actor string,
	input NewProvider,
) (Provider, error) {
	if err := ValidateActor(actor); err != nil {
		return Provider{}, err
	}

	provider, err := a.providers.CreateProvider(ctx, input)
	if err != nil {
		return Provider{}, err
	}

	a.record(ctx, EventProviderCreated, actor, provider.TenantKey,
		provider.ID, "created")

	return provider, nil
}

func (a *TenantAdmin) UpdateProvider(
	ctx context.Context,
	actor, tenantKey string,
	update ProviderUpdate,
) (Provider, error) {
	if err := ValidateActor(actor); err != nil {
		return Provider{}, err
	}

	provider, err := a.providers.UpdateProvider(ctx, tenantKey, update)
	if err != nil {
		return Provider{}, err
	}

	change := "metadata"
	if update.ClientSecret != "" {
		change = "metadata,secret_rotated"
	}

	a.record(ctx, EventProviderUpdated, actor, provider.TenantKey,
		provider.ID, change)

	return provider, nil
}

func (a *TenantAdmin) RotateProviderSecret(
	ctx context.Context,
	actor, tenantKey string,
	secret Secret,
) (Provider, error) {
	if err := ValidateActor(actor); err != nil {
		return Provider{}, err
	}

	provider, err := a.providers.RotateProviderSecret(ctx, tenantKey, secret)
	if err != nil {
		return Provider{}, err
	}

	a.record(ctx, EventProviderUpdated, actor, provider.TenantKey,
		provider.ID, "secret_rotated")

	return provider, nil
}

func (a *TenantAdmin) DisableProvider(
	ctx context.Context,
	actor, tenantKey string,
) (Provider, error) {
	if err := ValidateActor(actor); err != nil {
		return Provider{}, err
	}

	provider, err := a.providers.DisableProvider(ctx, tenantKey)
	if err != nil {
		return Provider{}, err
	}

	a.record(ctx, EventProviderUpdated, actor, provider.TenantKey,
		provider.ID, "disabled")

	return provider, nil
}

func (a *TenantAdmin) EnableProvider(
	ctx context.Context,
	actor, tenantKey string,
) (Provider, error) {
	if err := ValidateActor(actor); err != nil {
		return Provider{}, err
	}

	provider, err := a.providers.EnableProvider(ctx, tenantKey)
	if err != nil {
		return Provider{}, err
	}

	a.record(ctx, EventProviderUpdated, actor, provider.TenantKey,
		provider.ID, "enabled")

	return provider, nil
}

// DeleteProvider removes the provider. It is refused while the tenant
// requires SSO, and refused (fail closed) when the policy cannot be read.
func (a *TenantAdmin) DeleteProvider(
	ctx context.Context,
	actor, tenantKey string,
) error {
	if err := ValidateActor(actor); err != nil {
		return err
	}

	policy, err := a.policies.GetPolicy(ctx, tenantKey)
	if err != nil {
		return err
	}

	if policy.SSORequired {
		return ErrSSORequiredActive
	}

	provider, err := a.providers.GetProvider(ctx, tenantKey)
	if err != nil {
		return err
	}

	if err = a.providers.DeleteProvider(ctx, tenantKey); err != nil {
		return err
	}

	a.record(ctx, EventProviderDeleted, actor, provider.TenantKey,
		provider.ID, "deleted")

	return nil
}

// SetSSORequired sets or clears the tenant's SSO-required policy. Requiring
// SSO needs an existing, enabled provider. Clearing is always allowed.
func (a *TenantAdmin) SetSSORequired(
	ctx context.Context,
	actor, tenantKey string,
	required bool,
) (TenantPolicy, error) {
	if err := ValidateActor(actor); err != nil {
		return TenantPolicy{}, err
	}

	if err := ValidateTenantKey(tenantKey); err != nil {
		return TenantPolicy{}, err
	}

	var providerID string

	if required {
		provider, err := a.providers.GetProvider(ctx, tenantKey)
		if err != nil || provider.Disabled {
			return TenantPolicy{}, ErrSSOUnavailable
		}

		providerID = provider.ID
	}

	policy, err := a.policies.SetSSORequired(ctx, tenantKey, required)
	if err != nil {
		return TenantPolicy{}, err
	}

	change := "sso_required=false"
	if policy.SSORequired {
		change = "sso_required=true"
	}

	a.record(ctx, EventSSOPolicy, actor, policy.TenantKey, providerID, change)

	return policy, nil
}

func (a *TenantAdmin) GetProvider(
	ctx context.Context,
	tenantKey string,
) (Provider, error) {
	return a.providers.GetProvider(ctx, tenantKey)
}

func (a *TenantAdmin) GetPolicy(
	ctx context.Context,
	tenantKey string,
) (TenantPolicy, error) {
	return a.policies.GetPolicy(ctx, tenantKey)
}

func (a *TenantAdmin) ListProviders(
	ctx context.Context,
	after string,
	limit int,
) ([]Provider, error) {
	return a.providers.ListProviders(ctx, after, limit)
}
