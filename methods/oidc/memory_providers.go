package oidc

import (
	"context"
	"crypto/rand"
	"slices"
	"sort"
	"sync"
	"time"
)

// MemoryProviders is an in-process ProviderAdmin and ProviderResolver for
// tests, examples and single-process development. Secrets are sealed with the
// protector in memory just as a durable store seals them. Nothing survives
// restart; use stores/postgres/oidc ProviderStore in production.
type MemoryProviders struct {
	protector SecretProtector
	clock     func() time.Time

	mu      sync.Mutex
	records map[string]*memoryProvider
}

type memoryProvider struct {
	Provider
	sealed []byte
}

var (
	_ ProviderAdmin    = (*MemoryProviders)(nil)
	_ ProviderResolver = (*MemoryProviders)(nil)
)

func NewMemoryProviders(
	protector SecretProtector,
	clock func() time.Time,
) (*MemoryProviders, error) {
	if protector == nil {
		return nil, ErrConfig
	}

	if clock == nil {
		clock = time.Now
	}

	return &MemoryProviders{
		protector: protector, clock: clock,
		records: make(map[string]*memoryProvider),
	}, nil
}

func (p Provider) clone() Provider {
	p.AllowedDomains = slices.Clone(p.AllowedDomains)

	return p
}

func (m *MemoryProviders) now() time.Time {
	return m.clock().UTC().Truncate(time.Microsecond)
}

func (m *MemoryProviders) CreateProvider(
	ctx context.Context,
	input NewProvider,
) (Provider, error) {
	input, err := input.Normalize()
	if err != nil {
		return Provider{}, err
	}

	sealed, err := m.protector.Seal(
		ctx, SecretBinding(input.TenantKey), []byte(input.ClientSecret))
	if err != nil {
		return Provider{}, ErrConfig
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	if m.records[input.TenantKey] != nil {
		return Provider{}, ErrProviderExists
	}

	now := m.now()
	record := &memoryProvider{
		Provider: Provider{
			ID: "oidcp_" + rand.Text(), TenantKey: input.TenantKey,
			Issuer: input.Issuer, ClientID: input.ClientID,
			AllowedDomains: input.AllowedDomains, Version: 1,
			CreatedAt: now, UpdatedAt: now, SecretRotatedAt: now,
		},
		sealed: sealed,
	}
	m.records[input.TenantKey] = record

	return record.clone(), nil
}

func (m *MemoryProviders) UpdateProvider(
	ctx context.Context,
	tenantKey string,
	update ProviderUpdate,
) (Provider, error) {
	update, err := update.Normalize()
	if err != nil {
		return Provider{}, err
	}

	var sealed []byte

	if update.ClientSecret != "" {
		sealed, err = m.protector.Seal(
			ctx, SecretBinding(tenantKey), []byte(update.ClientSecret))
		if err != nil {
			return Provider{}, ErrConfig
		}
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	record := m.records[tenantKey]
	if record == nil {
		return Provider{}, ErrProviderNotFound
	}

	if sealed == nil && (update.Issuer != record.Issuer ||
		update.ClientID != record.ClientID) {
		return Provider{}, ErrSecretRequired
	}

	now := m.now()
	record.Issuer, record.ClientID = update.Issuer, update.ClientID
	record.AllowedDomains = update.AllowedDomains

	if sealed != nil {
		record.sealed, record.SecretRotatedAt = sealed, now
	}

	record.Version++
	record.UpdatedAt = now

	return record.clone(), nil
}

func (m *MemoryProviders) RotateProviderSecret(
	ctx context.Context,
	tenantKey string,
	secret Secret,
) (Provider, error) {
	if err := validateSecret(secret); err != nil {
		return Provider{}, err
	}

	sealed, err := m.protector.Seal(
		ctx, SecretBinding(tenantKey), []byte(secret))
	if err != nil {
		return Provider{}, ErrConfig
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	record := m.records[tenantKey]
	if record == nil {
		return Provider{}, ErrProviderNotFound
	}

	now := m.now()
	record.sealed, record.SecretRotatedAt = sealed, now
	record.Version++
	record.UpdatedAt = now

	return record.clone(), nil
}

func (m *MemoryProviders) setDisabled(
	tenantKey string,
	disabled bool,
) (Provider, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	record := m.records[tenantKey]
	if record == nil {
		return Provider{}, ErrProviderNotFound
	}

	record.Disabled = disabled
	record.Version++
	record.UpdatedAt = m.now()

	return record.clone(), nil
}

func (m *MemoryProviders) DisableProvider(
	_ context.Context,
	tenantKey string,
) (Provider, error) {
	return m.setDisabled(tenantKey, true)
}

func (m *MemoryProviders) EnableProvider(
	_ context.Context,
	tenantKey string,
) (Provider, error) {
	return m.setDisabled(tenantKey, false)
}

func (m *MemoryProviders) GetProvider(
	_ context.Context,
	tenantKey string,
) (Provider, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	record := m.records[tenantKey]
	if record == nil {
		return Provider{}, ErrProviderNotFound
	}

	return record.clone(), nil
}

func (m *MemoryProviders) DeleteProvider(
	_ context.Context,
	tenantKey string,
) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	if m.records[tenantKey] == nil {
		return ErrProviderNotFound
	}

	delete(m.records, tenantKey)

	return nil
}

func (m *MemoryProviders) ListProviders(
	_ context.Context,
	after string,
	limit int,
) ([]Provider, error) {
	if err := ValidateListLimit(limit); err != nil {
		return nil, err
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	keys := make([]string, 0, len(m.records))

	for key := range m.records {
		if key > after {
			keys = append(keys, key)
		}
	}

	sort.Strings(keys)

	if len(keys) > limit {
		keys = keys[:limit]
	}

	out := make([]Provider, 0, len(keys))
	for _, key := range keys {
		out = append(out, m.records[key].clone())
	}

	return out, nil
}

func (m *MemoryProviders) ResolveProvider(
	ctx context.Context,
	tenantKey string,
) (ProviderCredentials, error) {
	m.mu.Lock()

	record := m.records[tenantKey]

	var (
		provider Provider
		sealed   []byte
	)

	if record != nil {
		provider, sealed = record.clone(), slices.Clone(record.sealed)
	}

	m.mu.Unlock()

	if record == nil {
		return ProviderCredentials{}, ErrProviderNotFound
	}

	secret, err := m.protector.Open(ctx, SecretBinding(tenantKey), sealed)
	if err != nil {
		return ProviderCredentials{}, ErrConfig
	}

	return ProviderCredentials{
		Provider: provider, ClientSecret: Secret(secret),
	}, nil
}
