package oidcpostgres

import (
	"context"
	"crypto/rand"
	"errors"
	"slices"
	"time"

	"github.com/plutoframework/pluto-auth/methods/oidc"
	"github.com/plutoframework/pluto-auth/stores/postgres"
	"github.com/plutoframework/pluto-auth/stores/postgres/internal/db"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// ProviderStore persists per-tenant OIDC providers. It implements
// oidc.ProviderAdmin and oidc.ProviderResolver on migration 007 (see
// postgres.OIDCProvidersSchema). Client secrets are sealed with the
// host-managed protector before they reach the database; list/read queries
// never select the sealed column. No DDL runs at construction, and the sealed
// column is only read by ResolveProvider at sign-in.
type ProviderStore struct {
	queries   *db.Queries
	protector oidc.SecretProtector
	clock     func() time.Time
}

var (
	_ oidc.ProviderAdmin    = (*ProviderStore)(nil)
	_ oidc.ProviderResolver = (*ProviderStore)(nil)
)

// NewProviders requires a secret protector whose keys live outside the
// database (see oidc.NewAESProtector). All replicas must share its key ring.
func NewProviders(
	database postgres.DBTX,
	protector oidc.SecretProtector,
) (*ProviderStore, error) {
	if database == nil || protector == nil {
		return nil, oidc.ErrConfig
	}

	return &ProviderStore{
		queries: db.New(database), protector: protector, clock: time.Now,
	}, nil
}

func (s *ProviderStore) now() time.Time {
	return s.clock().UTC().Truncate(time.Microsecond)
}

func providerFrom(row db.GetOIDCProviderRow) oidc.Provider {
	return oidc.Provider{
		ID:              row.ID,
		TenantKey:       row.TenantKey,
		Issuer:          row.Issuer,
		ClientID:        row.ClientID,
		AllowedDomains:  slices.Clone(row.AllowedDomains),
		Disabled:        row.Disabled,
		Version:         row.Version,
		CreatedAt:       row.CreatedAt.UTC(),
		UpdatedAt:       row.UpdatedAt.UTC(),
		SecretRotatedAt: row.SecretRotatedAt.UTC(),
	}
}

func (s *ProviderStore) seal(
	ctx context.Context,
	tenantKey string,
	secret oidc.Secret,
) ([]byte, error) {
	sealed, err := s.protector.Seal(
		ctx, oidc.SecretBinding(tenantKey), []byte(secret.Reveal()))
	if err != nil {
		return nil, oidc.ErrConfig
	}

	return sealed, nil
}

func notFound(err error) error {
	if errors.Is(err, pgx.ErrNoRows) {
		return oidc.ErrProviderNotFound
	}

	return err
}

func (s *ProviderStore) CreateProvider(
	ctx context.Context,
	input oidc.NewProvider,
) (oidc.Provider, error) {
	input, err := input.Normalize()
	if err != nil {
		return oidc.Provider{}, err
	}

	sealed, err := s.seal(ctx, input.TenantKey, input.ClientSecret)
	if err != nil {
		return oidc.Provider{}, err
	}

	row, err := s.queries.CreateOIDCProvider(ctx, db.CreateOIDCProviderParams{
		ID: "oidcp_" + rand.Text(), TenantKey: input.TenantKey,
		Issuer: input.Issuer, ClientID: input.ClientID, SealedSecret: sealed,
		AllowedDomains: input.AllowedDomains, CreatedAt: s.now(),
	})

	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) && pgErr.Code == "23505" {
		return oidc.Provider{}, oidc.ErrProviderExists
	}

	if err != nil {
		return oidc.Provider{}, err
	}

	return providerFrom(db.GetOIDCProviderRow(row)), nil
}

func (s *ProviderStore) UpdateProvider(
	ctx context.Context,
	tenantKey string,
	update oidc.ProviderUpdate,
) (oidc.Provider, error) {
	update, err := update.Normalize()
	if err != nil {
		return oidc.Provider{}, err
	}

	var sealed []byte

	if update.ClientSecret != "" {
		sealed, err = s.seal(ctx, tenantKey, update.ClientSecret)
		if err != nil {
			return oidc.Provider{}, err
		}
	}

	row, err := s.queries.UpdateOIDCProvider(ctx, db.UpdateOIDCProviderParams{
		Issuer: update.Issuer, ClientID: update.ClientID,
		AllowedDomains: update.AllowedDomains, SealedSecret: sealed,
		NowAt: s.now(), TenantKey: tenantKey,
	})
	if errors.Is(err, pgx.ErrNoRows) {

		// The guarded statement matched nothing: unknown tenant, or an
		// issuer/client change without a replacement secret.
		if _, getErr := s.queries.GetOIDCProvider(
			ctx, tenantKey); getErr == nil {
			return oidc.Provider{}, oidc.ErrSecretRequired
		}

		return oidc.Provider{}, oidc.ErrProviderNotFound
	}

	if err != nil {
		return oidc.Provider{}, err
	}

	return providerFrom(db.GetOIDCProviderRow(row)), nil
}

func (s *ProviderStore) RotateProviderSecret(
	ctx context.Context,
	tenantKey string,
	secret oidc.Secret,
) (oidc.Provider, error) {
	if err := oidc.ValidateTenantKey(tenantKey); err != nil {
		return oidc.Provider{}, err
	}

	if secret == "" || len(secret) > 1024 {
		return oidc.Provider{}, oidc.ErrInvalidProvider
	}

	sealed, err := s.seal(ctx, tenantKey, secret)
	if err != nil {
		return oidc.Provider{}, err
	}

	row, err := s.queries.RotateOIDCProviderSecret(
		ctx, db.RotateOIDCProviderSecretParams{
			SealedSecret: sealed, NowAt: s.now(), TenantKey: tenantKey,
		})
	if err != nil {
		return oidc.Provider{}, notFound(err)
	}

	return providerFrom(db.GetOIDCProviderRow(row)), nil
}

func (s *ProviderStore) setDisabled(
	ctx context.Context,
	tenantKey string,
	disabled bool,
) (oidc.Provider, error) {
	row, err := s.queries.SetOIDCProviderDisabled(
		ctx, db.SetOIDCProviderDisabledParams{
			Disabled: disabled, NowAt: s.now(), TenantKey: tenantKey,
		})
	if err != nil {
		return oidc.Provider{}, notFound(err)
	}

	return providerFrom(db.GetOIDCProviderRow(row)), nil
}

func (s *ProviderStore) DisableProvider(
	ctx context.Context,
	tenantKey string,
) (oidc.Provider, error) {
	return s.setDisabled(ctx, tenantKey, true)
}

func (s *ProviderStore) EnableProvider(
	ctx context.Context,
	tenantKey string,
) (oidc.Provider, error) {
	return s.setDisabled(ctx, tenantKey, false)
}

func (s *ProviderStore) DeleteProvider(
	ctx context.Context,
	tenantKey string,
) error {
	if err := oidc.ValidateTenantKey(tenantKey); err != nil {
		return err
	}

	deleted, err := s.queries.DeleteOIDCProvider(ctx, tenantKey)
	if err != nil {
		return err
	}

	if deleted == 0 {
		return oidc.ErrProviderNotFound
	}

	return nil
}

func (s *ProviderStore) GetProvider(
	ctx context.Context,
	tenantKey string,
) (oidc.Provider, error) {
	row, err := s.queries.GetOIDCProvider(ctx, tenantKey)
	if err != nil {
		return oidc.Provider{}, notFound(err)
	}

	return providerFrom(row), nil
}

func (s *ProviderStore) ListProviders(
	ctx context.Context,
	after string,
	limit int,
) ([]oidc.Provider, error) {
	if err := oidc.ValidateListLimit(limit); err != nil {
		return nil, err
	}

	rows, err := s.queries.ListOIDCProviders(ctx, db.ListOIDCProvidersParams{
		After: after, MaxRows: int32(limit),
	})
	if err != nil {
		return nil, err
	}

	out := make([]oidc.Provider, 0, len(rows))
	for _, row := range rows {
		out = append(out, providerFrom(db.GetOIDCProviderRow(row)))
	}

	return out, nil
}

// ResolveProvider is the only read that opens the sealed secret. Disabled
// providers are returned with Disabled set so the sign-in service can reject
// them with a typed error.
func (s *ProviderStore) ResolveProvider(
	ctx context.Context,
	tenantKey string,
) (oidc.ProviderCredentials, error) {
	row, err := s.queries.ResolveOIDCProviderSecret(ctx, tenantKey)
	if err != nil {
		return oidc.ProviderCredentials{}, notFound(err)
	}

	secret, err := s.protector.Open(
		ctx, oidc.SecretBinding(tenantKey), row.SealedSecret)
	if err != nil {
		return oidc.ProviderCredentials{}, oidc.ErrConfig
	}

	return oidc.ProviderCredentials{
		Provider: providerFrom(db.GetOIDCProviderRow{
			ID: row.ID, TenantKey: row.TenantKey, Issuer: row.Issuer,
			ClientID: row.ClientID, AllowedDomains: row.AllowedDomains,
			Disabled: row.Disabled, Version: row.Version,
			CreatedAt: row.CreatedAt, UpdatedAt: row.UpdatedAt,
			SecretRotatedAt: row.SecretRotatedAt,
		}),
		ClientSecret: oidc.Secret(secret),
	}, nil
}
