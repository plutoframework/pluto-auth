package oidc

import (
	"context"
	"errors"
	"net/http"
	"sync"
	"time"

	auth "github.com/plutoframework/pluto-auth"
)

// TenantConfig configures sign-in through per-tenant providers. It is opt-in:
// the single environment-configured Client and Service are unchanged.
type TenantConfig struct {
	Providers    ProviderResolver
	Transactions Transactions
	Accounts     Accounts
	Sessions     *auth.Manager

	// RedirectURL returns the exact registered HTTPS callback for a tenant.
	// It is application code and must not depend on browser input.
	RedirectURL func(tenantKey string) string

	HTTPClient      *http.Client
	Clock           func() time.Time
	Lifetime        time.Duration
	AllowEnrollment bool
}

// TenantService signs users in through the provider of an
// application-supplied tenant key. The key must come from trusted application
// state (a verified host, route or session), never an unvalidated client field.
// A ceremony is bound to the tenant and provider record it began under; an ID
// token must match that provider's issuer and client ID and carry a verified
// email in its allowed domains. It establishes identity only and grants no
// tenant membership.
type TenantService struct {
	config TenantConfig

	mu      sync.Mutex
	clients map[clientKey]*Client
}

type clientKey struct {
	tenant   string
	provider string
	version  int64
	redirect string
}

const maxCachedClients = 256

func NewTenantService(config TenantConfig) (*TenantService, error) {
	if config.Providers == nil || config.Transactions == nil ||
		config.Accounts == nil || config.Sessions == nil ||
		config.RedirectURL == nil {
		return nil, ErrConfig
	}

	if config.Clock == nil {
		config.Clock = time.Now
	}

	return &TenantService{
		config: config, clients: make(map[clientKey]*Client),
	}, nil
}

func (s *TenantService) Sessions() *auth.Manager { return s.config.Sessions }

// resolve loads the current provider and rejects a missing, mismatched or
// disabled one. It is repeated at completion so a provider disabled during a
// ceremony cannot finish signing in.
func (s *TenantService) resolve(
	ctx context.Context,
	tenantKey string,
) (ProviderCredentials, error) {
	if ValidateTenantKey(tenantKey) != nil {
		return ProviderCredentials{}, ErrTenantUnavailable
	}

	creds, err := s.config.Providers.ResolveProvider(ctx, tenantKey)
	if errors.Is(err, ErrProviderNotFound) {
		return ProviderCredentials{}, ErrTenantUnavailable
	}

	if err != nil {
		return ProviderCredentials{}, ErrDenied
	}

	if creds.TenantKey != tenantKey || creds.ID == "" {
		return ProviderCredentials{}, ErrTenantMismatch
	}

	if creds.Disabled {
		return ProviderCredentials{}, ErrProviderDisabled
	}

	return creds, nil
}

func (s *TenantService) client(
	ctx context.Context,
	creds ProviderCredentials,
) (*Client, error) {
	redirect := s.config.RedirectURL(creds.TenantKey)
	key := clientKey{
		creds.TenantKey, creds.ID, creds.Version, redirect,
	}

	s.mu.Lock()

	cached := s.clients[key]
	s.mu.Unlock()

	if cached != nil {
		return cached, nil
	}

	domains, err := NormalizeDomains(creds.AllowedDomains)
	if err != nil {
		return nil, ErrDenied
	}

	client, err := newClient(ctx, Config{
		Issuer:       creds.Issuer,
		ClientID:     creds.ClientID,
		ClientSecret: creds.ClientSecret.Reveal(),
		RedirectURL:  redirect,
		HTTPClient:   s.config.HTTPClient,
		Transactions: s.config.Transactions,
		Clock:        s.config.Clock,
		Lifetime:     s.config.Lifetime,
	}, &tenantBinding{
		tenant: creds.TenantKey, provider: creds.ID, domains: domains,
	})
	if err != nil {
		return nil, ErrDenied
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	if len(s.clients) >= maxCachedClients {
		clear(s.clients)
	}

	s.clients[key] = client

	return client, nil
}

// Issuer returns the tenant provider's issuer for callback checks.
func (s *TenantService) Issuer(
	ctx context.Context,
	tenantKey string,
) (string, error) {
	creds, err := s.resolve(ctx, tenantKey)
	if err != nil {
		return "", err
	}

	return creds.Issuer, nil
}

// Begin starts a ceremony bound to the tenant's current provider.
func (s *TenantService) Begin(
	ctx context.Context,
	tenantKey, browser string,
) (string, error) {
	creds, err := s.resolve(ctx, tenantKey)
	if err != nil {
		return "", err
	}

	client, err := s.client(ctx, creds)
	if err != nil {
		return "", err
	}

	return client.Begin(ctx, browser)
}

// SignIn completes the ceremony under tenantKey. Typed errors wrap ErrDenied.
// Like the single-provider service it fails closed when another factor is
// required.
func (s *TenantService) SignIn(
	ctx context.Context,
	tenantKey, state, browser, code string,
) (auth.IssuedSession, error) {
	creds, err := s.resolve(ctx, tenantKey)
	if err != nil {
		return auth.IssuedSession{}, err
	}

	client, err := s.client(ctx, creds)
	if err != nil {
		return auth.IssuedSession{}, err
	}

	identity, err := client.Complete(ctx, state, browser, code)
	if err != nil {
		if errors.Is(err, ErrDenied) {
			return auth.IssuedSession{}, err
		}

		return auth.IssuedSession{}, ErrDenied
	}

	// The provider exchange ran without a database transaction. Recheck the
	// record so a disable or reconfiguration during it blocks the session.
	current, err := s.resolve(ctx, tenantKey)
	if err != nil {
		return auth.IssuedSession{}, err
	}

	if current.ID != creds.ID || current.Version != creds.Version {
		return auth.IssuedSession{}, ErrTenantMismatch
	}

	account, err := s.config.Accounts.ResolveIdentity(
		ctx, identity, s.config.AllowEnrollment)
	if err != nil {
		return auth.IssuedSession{}, ErrDenied
	}

	return startSession(ctx, s.config.Sessions, account, s.config.Clock)
}
