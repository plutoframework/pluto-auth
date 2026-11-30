package oidc

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode/utf8"
)

// Typed sign-in and administration errors. Sign-in errors wrap ErrDenied, so
// errors.Is(err, ErrDenied) holds for every rejected sign-in while callers and
// tests can still distinguish the reason. HTTP adapters must not expose the
// reason to browsers.
var (
	ErrTenantMismatch = fmt.Errorf(
		"%w: ceremony belongs to another tenant or provider", ErrDenied)
	ErrIssuerMismatch = fmt.Errorf(
		"%w: ID token issuer does not match the tenant provider", ErrDenied)
	ErrAudienceMismatch = fmt.Errorf(
		"%w: ID token audience does not match the tenant provider", ErrDenied)
	ErrDomainNotAllowed = fmt.Errorf(
		"%w: email domain is not allowed for the tenant provider", ErrDenied)
	ErrProviderDisabled = fmt.Errorf(
		"%w: tenant provider is disabled", ErrDenied)
	ErrTenantUnavailable = fmt.Errorf(
		"%w: tenant has no provider", ErrDenied)

	ErrProviderNotFound = errors.New("oidc: provider not found")
	ErrProviderExists   = errors.New("oidc: provider already exists")
	ErrInvalidProvider  = fmt.Errorf("%w: invalid provider", ErrConfig)
	ErrSecretRequired   = fmt.Errorf(
		"%w: client secret required when issuer or client ID changes",
		ErrConfig)
)

// Secret holds a client secret. It redacts itself in formatting, JSON, text and
// structured logs. Call Reveal only where the secret must be used or sealed.
type Secret string

const redacted = "[redacted]"

func (Secret) String() string   { return redacted }
func (Secret) GoString() string { return redacted }

// Format redacts the secret for every fmt verb, including mismatched verbs
// such as %d that would otherwise print the raw value.
func (Secret) Format(f fmt.State, _ rune) { _, _ = f.Write([]byte(redacted)) }

func (Secret) LogValue() slog.Value         { return slog.StringValue(redacted) }
func (Secret) MarshalText() ([]byte, error) { return []byte(redacted), nil }

// Reveal returns the raw secret. Never log, serialize or return it.
func (s Secret) Reveal() string { return string(s) }

// Provider is provider metadata only. It never contains the client secret, so
// it is safe for administrative list/read responses.
type Provider struct {
	ID              string    `json:"id"`
	TenantKey       string    `json:"tenant_key"`
	Issuer          string    `json:"issuer"`
	ClientID        string    `json:"client_id"`
	AllowedDomains  []string  `json:"allowed_domains"`
	Disabled        bool      `json:"disabled"`
	Version         int64     `json:"version"`
	CreatedAt       time.Time `json:"created_at"`
	UpdatedAt       time.Time `json:"updated_at"`
	SecretRotatedAt time.Time `json:"secret_rotated_at"`
}

// ProviderCredentials is the sign-in-time view of a provider. Only
// ProviderResolver returns it and only the sign-in service consumes it.
type ProviderCredentials struct {
	Provider
	ClientSecret Secret `json:"-"`
}

// NewProvider creates the single provider for a tenant key.
type NewProvider struct {
	TenantKey      string
	Issuer         string
	ClientID       string
	ClientSecret   Secret
	AllowedDomains []string
}

// ProviderUpdate replaces mutable metadata. ClientSecret is optional and
// replaces the sealed value only when set. It is required whenever Issuer or
// ClientID changes, so an existing secret is never sent to a different client
// or token endpoint.
type ProviderUpdate struct {
	Issuer         string
	ClientID       string
	ClientSecret   Secret
	AllowedDomains []string
}

// ProviderAdmin manages per-tenant providers. Every operation requires the
// caller to be authorized by the application (for example Pluto RBAC); this
// package establishes no administrative authority. List and read return
// metadata only. Disabling blocks new sign-ins and does not revoke sessions.
type ProviderAdmin interface {
	CreateProvider(context.Context, NewProvider) (Provider, error)
	UpdateProvider(context.Context, string, ProviderUpdate) (Provider, error)
	RotateProviderSecret(context.Context, string, Secret) (Provider, error)
	DisableProvider(context.Context, string) (Provider, error)
	EnableProvider(context.Context, string) (Provider, error)
	GetProvider(context.Context, string) (Provider, error)

	// DeleteProvider removes the tenant's provider and its sealed secret. It
	// returns ErrProviderNotFound for an unknown key. It does not revoke
	// sessions and does not touch the tenant's sign-in policy.
	DeleteProvider(context.Context, string) error

	// ListProviders pages by tenant key: pass the last returned key as after.
	ListProviders(ctx context.Context, after string, limit int) ([]Provider,
		error)
}

// ProviderResolver loads the provider for the application-supplied tenant key.
// It returns ErrProviderNotFound for an unknown key. A disabled provider is
// returned with Disabled set; the sign-in service rejects it.
type ProviderResolver interface {
	ResolveProvider(context.Context, string) (ProviderCredentials, error)
}

// SecretProtector seals client secrets for storage. binding authenticates the
// ciphertext to its record so it cannot be moved to another tenant. Keys come
// from the host's secret manager, never the database that stores the result.
type SecretProtector interface {
	Seal(ctx context.Context, binding string, secret []byte) ([]byte, error)
	Open(ctx context.Context, binding string, sealed []byte) ([]byte, error)
}

// SecretBinding is the authenticated-data value stores pass to a
// SecretProtector for a tenant's client secret.
func SecretBinding(tenantKey string) string {
	return "pluto-auth/oidc/client-secret\x00" + tenantKey
}

const (
	maxTenantKey = 255
	maxSecret    = 1024
	maxDomains   = 64
	maxListLimit = 1000
)

var domainPattern = regexp.MustCompile(
	`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$`,
)

// ValidateTenantKey checks the application tenant key. Keys are opaque,
// case-sensitive, printable UTF-8 of at most 255 bytes.
func ValidateTenantKey(key string) error {
	if key == "" || len(key) > maxTenantKey || !utf8.ValidString(key) {
		return ErrInvalidProvider
	}

	for _, r := range key {
		if r < 0x20 || r == 0x7f {
			return ErrInvalidProvider
		}
	}

	return nil
}

// NormalizeDomains lower-cases, validates, de-duplicates and sorts allowed
// email domains. Matching is exact: "example.com" does not allow subdomains.
// At least one domain is required; an empty list never means "any".
func NormalizeDomains(domains []string) ([]string, error) {
	if len(domains) == 0 || len(domains) > maxDomains {
		return nil, ErrInvalidProvider
	}

	out := make([]string, 0, len(domains))

	for _, domain := range domains {
		domain = strings.ToLower(domain)
		if len(domain) > 253 || !domainPattern.MatchString(domain) {
			return nil, ErrInvalidProvider
		}

		out = append(out, domain)
	}

	slices.Sort(out)

	return slices.Compact(out), nil
}

func validateClient(issuer, clientID string) error {
	if !secureURL(issuer) || len(issuer) > 2048 || clientID == "" ||
		len(clientID) > 1024 || !utf8.ValidString(clientID) {
		return ErrInvalidProvider
	}

	return nil
}

func validateSecret(secret Secret) error {
	if secret == "" || len(secret) > maxSecret {
		return ErrInvalidProvider
	}

	return nil
}

// Normalize validates the request and returns the canonical form.
func (p NewProvider) Normalize() (NewProvider, error) {
	domains, err := NormalizeDomains(p.AllowedDomains)
	if err != nil {
		return NewProvider{}, err
	}

	if err = ValidateTenantKey(p.TenantKey); err != nil {
		return NewProvider{}, err
	}

	if err = validateClient(p.Issuer, p.ClientID); err != nil {
		return NewProvider{}, err
	}

	if err = validateSecret(p.ClientSecret); err != nil {
		return NewProvider{}, err
	}

	p.AllowedDomains = domains

	return p, nil
}

// Normalize validates the request and returns the canonical form.
func (u ProviderUpdate) Normalize() (ProviderUpdate, error) {
	domains, err := NormalizeDomains(u.AllowedDomains)
	if err != nil {
		return ProviderUpdate{}, err
	}

	if err = validateClient(u.Issuer, u.ClientID); err != nil {
		return ProviderUpdate{}, err
	}

	if u.ClientSecret != "" {
		if err = validateSecret(u.ClientSecret); err != nil {
			return ProviderUpdate{}, err
		}
	}

	u.AllowedDomains = domains

	return u, nil
}

// ValidateListLimit bounds administrative pages.
func ValidateListLimit(limit int) error {
	if limit < 1 || limit > maxListLimit {
		return ErrInvalidProvider
	}

	return nil
}
